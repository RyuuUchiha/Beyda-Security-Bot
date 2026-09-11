"""
Beyda Security Bot — Webhook Edition (Khmer + English UI)
==========================================================
- Silent on clean content
- Bilingual Khmer/English for all user-facing messages
- Suspicious URLs: warning sent, sleep 15s, then deleted
- Malicious: delete message + permanent threat alert
- URL shorteners / suspicious TLDs / raw IPs always scanned
- Waits for 50+ VT engines before trusting result
- Bots ignored
- Admin private alert (optional)
- Vercel KV (Upstash Redis) for persistent cache haha
- /rescan command: reply to any stuck file to force rescan
"""

import os
import re
import json
import time
import hashlib
import logging
import asyncio
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse
from typing import Optional

import requests

# Pyrogram is optional — only needed for files above the 20MB Bot API limit.
# If it's not installed / not configured, the bot still works exactly as before
# for files up to 20MB; big files just fall back to the "too large" notice.
try:
    from pyrogram import Client as PyroClient
    PYROGRAM_AVAILABLE = True
except ImportError:
    PYROGRAM_AVAILABLE = False

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("BeydaBot")

# ──────────────────────────────────────────────
# Environment Variables
# ──────────────────────────────────────────────
BOT_TOKEN     = os.environ.get("BOT_TOKEN", "")
VT_API_KEY    = os.environ.get("VT_API_KEY", "")
ADMIN_CHAT_ID = os.environ.get("ADMIN_CHAT_ID", "")

# my.telegram.org credentials — required only for MTProto downloads (files >20MB).
TG_API_ID   = os.environ.get("TELEGRAM_API_ID", "")
TG_API_HASH = os.environ.get("TELEGRAM_API_HASH", "")

# Vercel KV — auto-injected when KV is connected in Vercel dashboard
KV_REST_API_URL   = os.environ.get("KV_REST_API_URL", "")
KV_REST_API_TOKEN = os.environ.get("KV_REST_API_TOKEN", "")

if not BOT_TOKEN:
    logger.critical("BOT_TOKEN is not set.")
if not VT_API_KEY:
    logger.critical("VT_API_KEY is not set.")
if not KV_REST_API_URL:
    logger.warning("KV_REST_API_URL is not set — cache disabled, will use memory only.")
if not (PYROGRAM_AVAILABLE and TG_API_ID and TG_API_HASH):
    logger.warning("MTProto large-file download unavailable — files 20-50MB will be rejected. "
                    "Set TELEGRAM_API_ID / TELEGRAM_API_HASH and install pyrogram to enable.")

TELEGRAM_API = f"https://api.telegram.org/bot{BOT_TOKEN}"
VT_BASE_URL  = "https://www.virustotal.com/api/v3"
VT_HEADERS   = {"x-apikey": VT_API_KEY}

# ──────────────────────────────────────────────
# Allowed Groups
# ──────────────────────────────────────────────
_raw = os.environ.get("ALLOWED_GROUP_IDS", "")
ALLOWED_GROUPS: set[int] = set()
for _g in _raw.split(","):
    _g = _g.strip()
    if _g:
        try:
            ALLOWED_GROUPS.add(int(_g))
        except ValueError:
            logger.warning("Bad group ID: %s", _g)

logger.info("Allowed groups: %s", ALLOWED_GROUPS)

# ──────────────────────────────────────────────
# Allowed private users (optional — empty means anyone can DM the bot)
# ──────────────────────────────────────────────
_raw_users = os.environ.get("ALLOWED_USER_IDS", "")
ALLOWED_USER_IDS: set[int] = set()
for _u in _raw_users.split(","):
    _u = _u.strip()
    if _u:
        try:
            ALLOWED_USER_IDS.add(int(_u))
        except ValueError:
            logger.warning("Bad user ID: %s", _u)

logger.info("Allowed private users: %s", ALLOWED_USER_IDS or "ANYONE")

# ──────────────────────────────────────────────
# VirusTotal settings
# ──────────────────────────────────────────────
VT_MIN_ENGINES         = 50
VT_MALICIOUS_THRESHOLD = int(os.environ.get("VT_MALICIOUS_THRESHOLD", "3"))
KV_TTL                 = 24 * 3600         # 24 hours

# Telegram Bot API's HTTP getFile/download endpoint refuses anything above this —
# it's enforced server-side by Telegram and cannot be raised via config.
BOT_API_FILE_LIMIT     = 20 * 1024 * 1024  # 20 MB
# Above 20MB we switch to MTProto (Pyrogram) to fetch the file, which supports
# up to 2GB. This is our own ceiling, chosen to match VT's paid-tier headroom
# and keep function runtime/memory reasonable — raise if you need more.
MTPROTO_FILE_LIMIT     = 50 * 1024 * 1024  # 50 MB
# Above this we still refuse and show MSG_TOO_LARGE, same as before.
TELEGRAM_MAX_FILE_SIZE = MTPROTO_FILE_LIMIT  # kept for backward-compat references

# VirusTotal's plain /files endpoint only accepts direct uploads up to this size;
# bigger files need the /files/upload_url flow instead.
VT_DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024  # 32 MB

# ──────────────────────────────────────────────
# File extensions
# ──────────────────────────────────────────────
HIGH_RISK_EXTENSIONS: set[str] = {
    ".exe", ".dll", ".scr", ".bat", ".cmd",
    ".ps1", ".js",  ".vbs", ".jar", ".msi",
    ".apk", ".com", ".pif", ".hta", ".wsf",
    ".reg", ".rar", ".zip", ".7z", ".tar",
    ".gz",  ".eml", ".xlsm", ".crt", ".z", ".lz", ".lzma", ".xz", ".bz2",
}

# ──────────────────────────────────────────────
# Domain lists
# ──────────────────────────────────────────────
WHITELIST_DOMAINS: list[str] = [
    "google.com", "docs.google.com", "drive.google.com",
    "youtube.com", "github.com", "microsoft.com",
    "office.com", "live.com", "outlook.com",
    "wikipedia.org", "stackoverflow.com",
    "telegram.org", "t.me",
    "maps.google.com",
    "gov.kh", "moeys.gov.kh", "tms.moeys.gov.kh",
    "plp-tms.moeys.gov.kh", "openplp.org", "kru.openplp.org",
]

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "cutt.ly", "t.co",
    "goo.gl", "ow.ly", "buff.ly", "is.gd",
    "rb.gy", "short.io", "tiny.cc",
}

SUSPICIOUS_TLDS: tuple[str, ...] = (
    ".xyz", ".top", ".click", ".zip", ".review",
    ".tk",  ".ml",  ".ga",    ".cf",  ".gq",
    ".work", ".date", ".download", ".stream",
)

# ──────────────────────────────────────────────
# Messages — Bilingual Khmer / English
# ──────────────────────────────────────────────
MSG_SCANNING = (
    "🔍 <i>កំពុងស្កែនមាតិកា សូមរង់ចាំ...</i>\n"
)

MSG_THREAT = (
    "🚨 <b>រកឃើញមាតិកាគ្រោះថ្នាក់ | Threat Detection</b>\n\n"
    "🔹 <b>អ្នកផ្ញើ / Sender :</b> {user}\n"
    "🔹 <b>ទីតាំង / Location :</b> {location}\n"
    "🔹 <b>សារ​ :</b> {flag}\n"
    "🔹 <b>ករណីរកឃើញ : </b>{count} security engines មាតិកានេះមានគ្រោះថ្នាក់\n"
    "🔹 <b>សកម្មភាព : </b>{action_kh}\n"
)

MSG_SUSPICIOUS = (
    "⚠️ <b>រកឃើញតំណភ្ជាប់គួរឱ្យសង្ស័យ | Suspicious Link Detected</b>\n\n"
    "🔹 <b>អ្នកផ្ញើ / Sender :</b> {user}\n"
    "🔹 <b>ទីតាំង / Location :</b> {location}\n"
    "🔹 <b>សារ :</b> {domain}\n"
    "🔹 <b>ករណីរកឃើញ : </b>{count} engine(s) បានរកឃើញថាគួរឱ្យសង្ស័យ\n"
    "⏳ <i>សារនេះនឹងលុបដោយស្វ័យប្រវត្តិក្នុង 15 វិនាទី</i>\n"
)

MSG_TOO_LARGE = (
    "🚨 <b>ព្រមាន! ឯកសារអាចមានគ្រោះថ្នាក់ | SECURITY ALERT</b>\n\n"
    "🫣 <b>អ្នកផ្ញើ :</b> {user}\n"
    "👾 <b>ឯកសារ :</b> {filename}\n"
    "📦 <b>ទំហំ :</b> {size_mb} MB\n\n"
    "⚠️ <b>សូមប្រុងប្រយ័ត្ន!</b>\n"
    " - ឯកសារដែលមានឈ្មោះមិនប្រក្រតី គួរឱ្យសង្ស័យ អាចផ្ទុកមេរោគ ឬកម្មវិធីបង្កគ្រោះថ្នាក់\n"
    " - ឯកសារគ្រប់ប្រភេទដែលមានកន្ទុយខាងក្រោយដូចជា: (.exe, .zip, .rar, .iso, .js, .bat, .cmd, .scr, .msi, .vbs, .dll, .docm, .xlsm, .pptm, .apk, .z និងឯកសារផ្សេងៗទៀត)\n\n"
    "👉 <b>សូមអនុវត្ត៖</b>\n"
    "❌ ហាមបើក / ពន្លា (extract)\n"
    "❌ ហាមចុច (Run ឬ Install)\n"
    "❌ ហាមបញ្ជូនបន្ត (forward)\n"
    "🗑️ លុបចោលភ្លាមៗ រួមទាំង Trash\n\n"
    "🙈 <b>បើបានបើកឯកសាររួចហើយ៖</b>\n"
    "<b>1️⃣</b> ផ្ដាច់ Wi-Fi/LAN ភ្លាមៗ\n"
    "<b>2️⃣</b> ប្តូរពាក្យសម្ងាត់ពីឧបករណ៍ផ្សេងៗ\n\n"
    "🤖 <b>ក្រុមការងារ PLP / DPE, MoEYS</b>\n"
)

MSG_RESCAN_USAGE = (
    "ℹ️ <b>របៀបប្រើ /rescan</b>\n\n"
    "សូម Reply ទៅឯកសារដែលត្រូវស្កែន រួចហើយវាយ /rescan\n"
    "Reply to the file message you want to rescan, then type /rescan"
)

MSG_RESCAN_NO_FILE = (
    "⚠️ សារដែល Reply មិនមែនជាឯកសារ\n"
    "The replied message does not contain a file."
)

MSG_RESCAN_CLEAN = (
    "✅ <b>ស្កែនបានជោគជ័យ | Rescan Complete</b>\n\n"
    "🔹 <b>ឯកសារ :</b> {filename}\n"
    "🔹 <b>លទ្ធផល :</b> មិនរកឃើញការគំរាមកំហែង\n"
    "     Result: No threats detected\n"
    "🔹 <b>ម៉ាស៊ីន :</b> {engines} engines checked"
)

# ──────────────────────────────────────────────
# Vercel KV cache — persistent across cold starts
# Falls back to in-memory if KV is not configured
# ──────────────────────────────────────────────
_mem_cache: dict[str, tuple[float, dict]] = {}


def _make_cache_key(raw: str) -> str:
    """Normalize URL/hash into a consistent cache key."""
    normalized = raw.lower()
    normalized = re.sub(r'^https?://', '', normalized)
    normalized = normalized.rstrip("/").split("?")[0].split("#")[0]
    return hashlib.sha256(normalized.encode()).hexdigest()[:32]


def cache_get(key: str) -> Optional[dict]:
    """Get from KV first, fall back to in-memory."""
    if KV_REST_API_URL and KV_REST_API_TOKEN:
        try:
            r = requests.get(
                f"{KV_REST_API_URL}/get/{key}",
                headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
                timeout=3,
            )
            if r.status_code == 200:
                val = r.json().get("result")
                if val:
                    data = json.loads(val)
                    if isinstance(data, dict) and "malicious" in data:
                        logger.info("KV cache hit | key=%s | mal=%d",
                                    key[:16], data.get("malicious", 0))
                        return data
                    logger.warning("KV cache entry malformed, ignoring | key=%s", key[:16])
        except Exception as exc:
            logger.error("KV get error: %s", exc)

    entry = _mem_cache.get(key)
    if entry and (time.time() - entry[0]) < KV_TTL:
        logger.info("Memory cache hit | key=%s", key[:16])
        return entry[1]

    return None


def cache_set(key: str, value: dict) -> None:
    """Store in KV and in-memory."""
    _mem_cache[key] = (time.time(), value)

    if KV_REST_API_URL and KV_REST_API_TOKEN:
        try:
            r = requests.post(
                f"{KV_REST_API_URL}/set/{key}",
                headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
                params={"EX": KV_TTL},
                data=json.dumps(value),
                timeout=3,
            )
            if r.status_code == 200:
                logger.info("KV cache set | key=%s | mal=%d",
                            key[:16], value.get("malicious", 0))
            else:
                logger.warning("KV set non-200 | key=%s | status=%d",
                               key[:16], r.status_code)
        except Exception as exc:
            logger.error("KV set error: %s", exc)


# ──────────────────────────────────────────────
# Stats counters — feed the Mini App dashboard
# Best-effort only: never blocks or breaks scanning if KV is unavailable.
# ──────────────────────────────────────────────

def stat_incr(key: str) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        requests.post(
            f"{KV_REST_API_URL}/incr/stats:{key}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=3,
        )
    except Exception as exc:
        logger.error("stat_incr error (%s): %s", key, exc)


def stat_touch_last_activity(kind: str, detail: str) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        payload = json.dumps({"kind": kind, "detail": detail, "ts": int(time.time())})
        requests.post(
            f"{KV_REST_API_URL}/set/stats:last_activity",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            data=payload,
            timeout=3,
        )
    except Exception as exc:
        logger.error("stat_touch_last_activity error: %s", exc)


# ──────────────────────────────────────────────
# URL helpers
# ──────────────────────────────────────────────

def extract_domain(url: str) -> str:
    try:
        if not url.startswith("http"):
            url = "https://" + url
        parsed = urlparse(url)
        domain = (parsed.netloc or parsed.path).split(":")[0].lower()
        if domain.startswith("www."):
            domain = domain[4:]
        return domain or url[:60]
    except Exception:
        return url[:60]


def extract_urls(text: str) -> list[str]:
    if not text:
        return []

    full_urls = re.compile(r'https?://[^\s]+').findall(text)

    bare_domains = re.compile(
        r'(?<![/@\w])'
        r'('
        r'(?:[a-zA-Z0-9-]+\.)+'
        r'(?:com|net|org|io|co|app|dev|xyz|top|tk|ml|ga|cf|gq|me|info|biz|'
        r'online|site|web|shop|click|zip|review|work|date|download|stream|'
        r'live|tv|cc|pw|su|ru|cn|vn|kh)'
        r'(?:/[^\s]*)?'
        r')'
    ).findall(text)

    normalized = [
        u if u.startswith("http") else "https://" + u
        for u in full_urls + bare_domains
    ]

    seen: set[str] = set()
    result: list[str] = []
    for u in normalized:
        if u not in seen:
            seen.add(u)
            result.append(u)
    return result


def is_whitelisted(url: str) -> bool:
    domain = extract_domain(url)

    for s in URL_SHORTENERS:
        if domain == s or domain.endswith("." + s):
            return False

    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            return False

    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        return False

    for trusted in WHITELIST_DOMAINS:
        trusted = trusted.lower()
        if domain == trusted or domain.endswith("." + trusted):
            return True

    return False


def is_high_risk_file(filename: str) -> bool:
    if not filename or "." not in filename:
        return False
    ext = "." + filename.lower().rsplit(".", 1)[-1]
    return ext in HIGH_RISK_EXTENSIONS


def mask_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


# ──────────────────────────────────────────────
# Telegram helpers
# ──────────────────────────────────────────────

def tg_post(endpoint: str, payload: dict) -> dict:
    try:
        r = requests.post(f"{TELEGRAM_API}/{endpoint}", json=payload, timeout=10)
        data = r.json()
        if not data.get("ok"):
            logger.warning("%s failed: %s", endpoint, data)
        return data
    except Exception as exc:
        logger.error("%s error: %s", endpoint, exc)
        return {"ok": False}


def tg_send(chat_id: int, text: str, business_connection_id: Optional[str] = None) -> Optional[int]:
    payload: dict = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if business_connection_id:
        payload["business_connection_id"] = business_connection_id
    data = tg_post("sendMessage", payload)
    if data.get("ok"):
        return data["result"]["message_id"]
    return None


def tg_delete(chat_id: int, message_id: int) -> bool:
    data = tg_post("deleteMessage", {"chat_id": chat_id, "message_id": message_id})
    return data.get("ok", False)


def tg_delete_business(business_connection_id: str, message_id: int) -> bool:
    """Delete a message inside a Business-managed chat. Requires the bot to have
    been granted 'Manage Messages' permission by the connected account."""
    data = tg_post("deleteBusinessMessages", {
        "business_connection_id": business_connection_id,
        "message_ids": [message_id],
    })
    return data.get("ok", False)


def tg_delete_any(chat_id: int, message_id: int, business_connection_id: Optional[str] = None) -> bool:
    """Route deletion through the Business-aware endpoint when applicable, else the normal one."""
    if business_connection_id:
        return tg_delete_business(business_connection_id, message_id)
    return tg_delete(chat_id, message_id)


def tg_get_file_url(file_id: str) -> Optional[str]:
    try:
        r = requests.get(f"{TELEGRAM_API}/getFile", params={"file_id": file_id}, timeout=10)
        d = r.json()
        if d.get("ok"):
            return f"https://api.telegram.org/file/bot{BOT_TOKEN}/{d['result']['file_path']}"
        logger.error("getFile failed: %s", d)
    except Exception as exc:
        logger.error("getFile error: %s", exc)
    return None


# ──────────────────────────────────────────────
# MTProto fallback for files above the 20MB Bot API limit
# ──────────────────────────────────────────────

async def _mtproto_download(file_id: str) -> Optional[bytes]:
    async with PyroClient(
        name="beyda_mtproto",
        api_id=int(TG_API_ID),
        api_hash=TG_API_HASH,
        bot_token=BOT_TOKEN,
        in_memory=True,   # no session file written to disk — needed on Vercel's read-only FS
    ) as app:
        buf = await app.download_media(file_id, in_memory=True)
        return buf.getvalue() if buf else None


def download_large_file(file_id: str) -> Optional[bytes]:
    """
    Download a file too big for the plain Bot API (>20MB) via MTProto.
    Requires TELEGRAM_API_ID / TELEGRAM_API_HASH and the pyrogram package.
    """
    if not (PYROGRAM_AVAILABLE and TG_API_ID and TG_API_HASH):
        logger.error("MTProto download requested but unavailable (missing pyrogram or credentials)")
        return None
    try:
        return asyncio.run(_mtproto_download(file_id))
    except Exception as exc:
        logger.error("MTProto download failed: %s", exc)
        return None


def download_file_bytes(file_id: str, filesize: int) -> Optional[bytes]:
    """Route to the right download path based on size."""
    if filesize <= BOT_API_FILE_LIMIT:
        download_url = tg_get_file_url(file_id)
        if not download_url:
            return None
        try:
            return requests.get(download_url, timeout=30).content
        except Exception as exc:
            logger.error("Bot API download failed: %s", exc)
            return None
    else:
        logger.info("File %d bytes exceeds Bot API limit — using MTProto", filesize)
        return download_large_file(file_id)


# ──────────────────────────────────────────────
# Alert senders
# ──────────────────────────────────────────────

def send_threat_alert(chat_id: int, user_display: str, flag: str,
                      malicious: int, deleted: bool,
                      location: str = "Unknown",
                      business_connection_id: Optional[str] = None) -> None:
    action_kh = "សារត្រូវបានលុប" if deleted else "មិនអាចលុបសារ, ពិនិត្យសិទ្ធិ Admin របស់ Bot"

    text = MSG_THREAT.format(
        user=user_display,
        location=location,
        flag=flag,
        count=malicious,
        action_kh=action_kh,
    )
    tg_send(chat_id, text, business_connection_id)

    if ADMIN_CHAT_ID:
        try:
            tg_send(int(ADMIN_CHAT_ID), text)
        except Exception as exc:
            logger.error("Admin alert failed: %s", exc)


def send_suspicious_warning(chat_id: int, user_display: str,
                            domain: str, suspicious: int,
                            location: str = "Unknown",
                            business_connection_id: Optional[str] = None) -> Optional[int]:
    text = MSG_SUSPICIOUS.format(
        user=user_display,
        location=location,
        domain=mask_domain(domain),
        count=suspicious,
    )
    return tg_send(chat_id, text, business_connection_id)


# ──────────────────────────────────────────────
# VirusTotal — URL scan
# ──────────────────────────────────────────────

def vt_scan_url(url: str) -> dict:
    key = _make_cache_key(url)
    cached = cache_get(key)
    if cached:
        return cached

    try:
        resp = requests.post(
            f"{VT_BASE_URL}/urls",
            headers=VT_HEADERS,
            data={"url": url},
            timeout=10,
        )
        if resp.status_code == 429:
            return {"error": "VT rate limit"}
        if resp.status_code != 200:
            return {"error": f"VT submit HTTP {resp.status_code}"}

        analysis_id = resp.json()["data"]["id"]

        for attempt in range(24):
            time.sleep(5)
            r     = requests.get(f"{VT_BASE_URL}/analyses/{analysis_id}",
                                 headers=VT_HEADERS, timeout=10)
            attrs = r.json()["data"]["attributes"]

            if attrs.get("status") == "completed":
                stats = attrs["stats"]
                total = (stats.get("malicious", 0) + stats.get("suspicious", 0)
                         + stats.get("harmless", 0) + stats.get("undetected", 0))

                if total >= VT_MIN_ENGINES:
                    result = {
                        "malicious":  stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless":   stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                    }
                    cache_set(key, result)
                    logger.info("VT URL done | engines=%d | attempt=%d | malicious=%d",
                                total, attempt + 1, result["malicious"])
                    return result

                logger.info("VT URL waiting | engines=%d | attempt=%d", total, attempt + 1)

        return {"error": "VT URL timed out"}

    except Exception as exc:
        logger.error("vt_scan_url: %s", exc)
        return {"error": str(exc)}


# ──────────────────────────────────────────────
# VirusTotal — file scan
# ──────────────────────────────────────────────

def vt_scan_file(file_bytes: bytes, filename: str) -> dict:
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    key    = f"file-{sha256[:32]}"
    cached = cache_get(key)
    if cached:
        return cached

    try:
        check = requests.get(f"{VT_BASE_URL}/files/{sha256}",
                             headers=VT_HEADERS, timeout=10)
        if check.status_code == 200:
            stats  = check.json()["data"]["attributes"]["last_analysis_stats"]
            result = {
                "malicious":  stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless":   stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "cached": True,
            }
            cache_set(key, result)
            logger.info("VT file hash hit | malicious=%d | %s", result["malicious"], filename)
            return result

        if check.status_code == 429:
            return {"error": "VT rate limit"}

        logger.info("Uploading to VT | %s | %d bytes", filename, len(file_bytes))

        if len(file_bytes) > VT_DIRECT_UPLOAD_LIMIT:
            # VT's plain /files endpoint caps at 32MB — for bigger files, request
            # a special upload URL first, then POST the file there instead.
            url_resp = requests.get(f"{VT_BASE_URL}/files/upload_url",
                                     headers=VT_HEADERS, timeout=10)
            if url_resp.status_code == 429:
                return {"error": "VT rate limit on upload_url"}
            if url_resp.status_code != 200:
                return {"error": f"VT upload_url HTTP {url_resp.status_code}"}
            upload_target = url_resp.json()["data"]
            up = requests.post(
                upload_target,
                headers=VT_HEADERS,
                files={"file": (filename, file_bytes)},
                timeout=120,
            )
        else:
            up = requests.post(
                f"{VT_BASE_URL}/files",
                headers=VT_HEADERS,
                files={"file": (filename, file_bytes)},
                timeout=60,
            )

        if up.status_code == 429:
            return {"error": "VT rate limit on upload"}
        if up.status_code != 200:
            return {"error": f"VT upload HTTP {up.status_code}"}

        analysis_id = up.json()["data"]["id"]

        for attempt in range(24):
            time.sleep(5)
            r     = requests.get(f"{VT_BASE_URL}/analyses/{analysis_id}",
                                 headers=VT_HEADERS, timeout=10)
            attrs = r.json()["data"]["attributes"]

            if attrs.get("status") == "completed":
                stats = attrs["stats"]
                total = (stats.get("malicious", 0) + stats.get("suspicious", 0)
                         + stats.get("harmless", 0) + stats.get("undetected", 0))

                if total >= VT_MIN_ENGINES:
                    result = {
                        "malicious":  stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless":   stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "sha256": sha256,
                        "cached": False,
                    }
                    cache_set(key, result)
                    logger.info("VT file done | engines=%d | attempt=%d | malicious=%d",
                                total, attempt + 1, result["malicious"])
                    return result

                logger.info("VT file waiting | engines=%d | attempt=%d", total, attempt + 1)

        return {"error": "VT file timed out"}

    except Exception as exc:
        logger.error("vt_scan_file: %s", exc)
        return {"error": str(exc)}


# ──────────────────────────────────────────────
# Core processor
# ──────────────────────────────────────────────

def get_user_display(sender: dict) -> str:
    username = sender.get("username")
    if username:
        return f"@{username}"
    first = sender.get("first_name", "")
    last  = sender.get("last_name", "")
    return f"{first} {last}".strip() or "Unknown"


def get_chat_display(chat: dict, business_connection_id: Optional[str] = None) -> str:
    """Human-readable description of WHERE a threat was found — which group,
    which user's DM, or which Business-managed chat — for use in alerts."""
    chat_id   = chat.get("id", "?")
    chat_type = chat.get("type", "")

    if business_connection_id:
        who = chat.get("title") or chat.get("username") or \
              f"{chat.get('first_name', '')} {chat.get('last_name', '')}".strip() or "Unknown"
        return f"🏢 {who} — Business chat (id: {chat_id})"

    if chat_type == "private":
        username = chat.get("username")
        name = f"@{username}" if username else \
               f"{chat.get('first_name', '')} {chat.get('last_name', '')}".strip()
        return f"👤 {name or 'Unknown'} — private DM (id: {chat_id})"

    title = chat.get("title", "Unknown group")
    kind  = "Channel" if chat_type == "channel" else "Group"
    return f"👥 {title} — {kind} (id: {chat_id})"


def handle_rescan(message: dict) -> None:
    """
    /rescan command handler.
    Admin must reply to the stuck file message and send /rescan.
    Bot downloads the file, checks VT by hash, deletes if malicious.
    """
    chat_id    = message.get("chat", {}).get("id", 0)
    cmd_msg_id = message.get("message_id", 0)
    reply      = message.get("reply_to_message")

    # Delete the /rescan command message immediately to keep chat clean
    tg_delete(chat_id, cmd_msg_id)

    if not reply:
        tg_send(chat_id, MSG_RESCAN_USAGE)
        return

    doc      = reply.get("document") or {}
    file_id  = doc.get("file_id", "")
    filename = doc.get("file_name", "unknown")
    filesize = doc.get("file_size", 0)
    orig_msg_id = reply.get("message_id", 0)

    # Get original sender display
    orig_sender  = reply.get("from") or {}
    orig_forward = reply.get("forward_origin") or reply.get("forward_from") or {}
    if orig_forward:
        user_display = orig_forward.get("name") or orig_forward.get("first_name") or get_user_display(orig_sender)
    else:
        user_display = get_user_display(orig_sender)

    if not file_id:
        tg_send(chat_id, MSG_RESCAN_NO_FILE)
        return

    notice_id = tg_send(chat_id, MSG_SCANNING)

    def delete_notice():
        if notice_id:
            tg_delete(chat_id, notice_id)

    # File too large — cannot rescan
    if filesize > MTPROTO_FILE_LIMIT:
        size_mb = filesize // (1024 * 1024)
        delete_notice()
        tg_send(chat_id, MSG_TOO_LARGE.format(
            user=user_display, filename=filename, size_mb=size_mb))
        return

    file_bytes = download_file_bytes(file_id, filesize)
    if file_bytes is None:
        delete_notice()
        tg_send(chat_id, "❌ មិនអាចទាញយកឯកសារបាន | Could not download file.")
        return

    # Force fresh check from VT (bypass local cache — VT may have updated)
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    result = {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}
    try:
        check = requests.get(f"{VT_BASE_URL}/files/{sha256}",
                             headers=VT_HEADERS, timeout=10)
        if check.status_code == 200:
            stats  = check.json()["data"]["attributes"]["last_analysis_stats"]
            result = {
                "malicious":  stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless":   stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
            # Update cache with fresh result
            cache_set(f"file-{sha256[:32]}", result)
            logger.info("Rescan VT hash check | %s | mal=%d", filename, result["malicious"])
        elif check.status_code == 404:
            # VT doesn't know this file yet — run full scan
            result = vt_scan_file(file_bytes, filename)
    except Exception as exc:
        logger.error("Rescan VT check: %s", exc)
        result = vt_scan_file(file_bytes, filename)

    if "error" in result:
        delete_notice()
        tg_send(chat_id, f"❌ ស្កែនមានបញ្ហា | Scan error: {result['error']}")
        return

    malicious = result.get("malicious", 0)
    total     = sum(v for k, v in result.items() if k in ("malicious","suspicious","harmless","undetected"))

    if malicious == 0:
        delete_notice()
        tg_send(chat_id, MSG_RESCAN_CLEAN.format(
            filename=filename, engines=total))
        logger.info("Rescan clean | %s | engines=%d", filename, total)
        return

    # Malicious — delete the original file message and alert
    deleted = tg_delete(chat_id, orig_msg_id)
    delete_notice()
    send_threat_alert(chat_id, user_display, filename, malicious, deleted,
                      get_chat_display(message.get("chat", {})))
    logger.warning("Rescan THREAT | %s | mal=%d | deleted=%s", filename, malicious, deleted)


def process_update(update: dict) -> None:
    business_connection_id: Optional[str] = None

    if update.get("business_message"):
        message = update["business_message"]
        business_connection_id = message.get("business_connection_id")
    elif update.get("edited_business_message"):
        message = update["edited_business_message"]
        business_connection_id = message.get("business_connection_id")
    else:
        message = update.get("message") or update.get("edited_message")

    if not message:
        return

    sender = message.get("from") or {}

    if sender.get("is_bot"):
        return

    chat      = message.get("chat", {})
    chat_id   = chat.get("id", 0)
    chat_type = chat.get("type", "")
    msg_id    = message.get("message_id", 0)

    # Business-connected chats are always authorized (the Telegram connection
    # itself is the authorization). Otherwise apply the normal group/DM allow-lists.
    if not business_connection_id:
        if chat_type == "private":
            if ALLOWED_USER_IDS and sender.get("id") not in ALLOWED_USER_IDS:
                logger.info("Unauthorized private user %s — ignored", sender.get("id"))
                return
        elif ALLOWED_GROUPS and chat_id not in ALLOWED_GROUPS:
            logger.info("Unauthorized group %d — ignored", chat_id)
            return

    user_display = get_user_display(sender)
    location = get_chat_display(chat, business_connection_id)
    logger.info("DEBUG chat=%s | from=%s | business_connection_id=%s",
                chat, sender, business_connection_id)

    # ── /rescan command ───────────────────────────────────────────────────
    text_content = (message.get("text") or "").strip()
    if text_content.startswith("/rescan"):
        handle_rescan(message)
        return

    content = text_content + " " + (message.get("caption") or "")
    urls    = extract_urls(content)

    doc      = message.get("document") or {}
    filename = doc.get("file_name", "")
    file_id  = doc.get("file_id", "")
    filesize = doc.get("file_size", 0)

    has_scannable_url  = any(not is_whitelisted(u) for u in urls)
    has_scannable_file = bool(file_id and is_high_risk_file(filename))

    if not has_scannable_url and not has_scannable_file:
        return

    notice_id = tg_send(chat_id, MSG_SCANNING, business_connection_id)

    def delete_notice():
        if notice_id:
            tg_delete_any(chat_id, notice_id, business_connection_id)

    # ── URL scanning ──────────────────────────────────────────────────────
    for url in urls:
        domain = extract_domain(url)

        if is_whitelisted(url):
            logger.info("Whitelisted | domain=%s", domain)
            continue

        logger.info("Scanning URL | domain=%s | user=%s", domain, user_display)
        result = vt_scan_url(url)

        if "error" in result:
            logger.error("URL scan error | domain=%s | %s", domain, result["error"])
            continue

        malicious  = result.get("malicious", 0)
        suspicious = result.get("suspicious", 0)
        stat_incr("urls_scanned")

        if malicious == 0 and suspicious == 0:
            logger.info("URL clean | domain=%s", domain)
            continue

        if malicious == 0 and suspicious > 0:
            stat_incr("urls_suspicious")
            stat_touch_last_activity("url_suspicious", domain)
            delete_notice()
            warn_id = send_suspicious_warning(chat_id, user_display, domain, suspicious,
                                               location, business_connection_id)
            logger.info("Suspicious URL | domain=%s | suspicious=%d", domain, suspicious)
            if warn_id:
                time.sleep(15)
                tg_delete_any(chat_id, warn_id, business_connection_id)
            return

        stat_incr("urls_blocked")
        stat_touch_last_activity("url_blocked", domain)
        delete_notice()
        deleted = tg_delete_any(chat_id, msg_id, business_connection_id)
        send_threat_alert(chat_id, user_display, mask_domain(domain), malicious, deleted,
                          location, business_connection_id)
        logger.warning("URL THREAT | domain=%s | malicious=%d | deleted=%s",
                       domain, malicious, deleted)
        return

    # ── File scanning ─────────────────────────────────────────────────────
    if not has_scannable_file:
        delete_notice()
        return

    if filesize > MTPROTO_FILE_LIMIT:
        size_mb = filesize // (1024 * 1024)
        logger.warning("File too large to scan | %s | %d MB", filename, size_mb)
        delete_notice()
        tg_send(chat_id, MSG_TOO_LARGE.format(user=user_display, filename=filename, size_mb=size_mb),
                business_connection_id)
        return

    logger.info("Scanning file | %s | user=%s | %d bytes", filename, user_display, filesize)

    file_bytes = download_file_bytes(file_id, filesize)
    if file_bytes is None:
        logger.error("File download failed | %s", filename)
        delete_notice()
        return

    result = vt_scan_file(file_bytes, filename)

    if "error" in result:
        logger.error("File scan error | %s | %s", filename, result["error"])
        delete_notice()
        return

    malicious  = result.get("malicious", 0)
    suspicious = result.get("suspicious", 0)
    stat_incr("files_scanned")

    if malicious == 0:
        logger.info("File clean | %s | suspicious=%d", filename, suspicious)
        delete_notice()
        return

    stat_incr("files_blocked")
    stat_touch_last_activity("file_blocked", filename)
    delete_notice()
    deleted = tg_delete_any(chat_id, msg_id, business_connection_id)
    send_threat_alert(chat_id, user_display, filename, malicious, deleted, location, business_connection_id)
    logger.warning("FILE THREAT | %s | malicious=%d | deleted=%s", filename, malicious, deleted)


# ──────────────────────────────────────────────
# Vercel entry point
# ──────────────────────────────────────────────

class handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        kv_status  = "connected" if KV_REST_API_URL else "not configured"
        big_status = "enabled (up to 50MB)" if (PYROGRAM_AVAILABLE and TG_API_ID and TG_API_HASH) else "disabled (20MB cap)"
        self.wfile.write(
            f"Beyda Security Bot កំពុងដំណើរការ។ | KV: {kv_status} | Large files: {big_status}".encode("utf-8")
        )

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            self._respond(400, "No body")
            return

        body = self.rfile.read(length)
        try:
            update = json.loads(body)
        except json.JSONDecodeError as exc:
            logger.error("Bad JSON: %s", exc)
            self._respond(400, "Invalid JSON")
            return

        try:
            process_update(update)
        except Exception as exc:
            logger.exception("Unhandled error: %s", exc)

        self._respond(200, "OK")

    def _respond(self, status: int, body: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body.encode())