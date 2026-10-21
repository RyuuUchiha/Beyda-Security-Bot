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
"""

import os
import re
import json
import time
import hashlib
import logging
import asyncio
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, quote
import html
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
    ".gz",  ".eml", ".xlsm", ".crt", ".z", ".lz", ".lzma", ".xz", ".bz2", ".png"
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
    "🚨 <b>រកឃើញមេរោគ | Threat Detected</b>\n\n"
    "🔹 <b>ប្រភេទ :</b> {kind}\n"
    "🔹 <b>ឈ្មោះ :</b> {flag}\n"
    "🔹 <b>អ្នកផ្ញើ :</b> {user}\n"
    "🔹 <b>ការរកឃើញ :</b> {count} security engines\n"
    "🔹 <b>សកម្មភាព :</b> {action_kh}\n"
)

MSG_SUSPICIOUS = (
    "⚠️ <b>រកឃើញតំណភ្ជាប់គួរឱ្យសង្ស័យ | Suspicious Link Detected</b>\n\n"
    "🔹 <b>អ្នកផ្ញើ :</b> {user}\n"
    "🔹 <b>សារ :</b> {domain}\n"
    "🔹 <b>ករណីរកឃើញ : </b>{count} engine(s) បានរកឃើញថាគួរឱ្យសង្ស័យ\n"
    "⏳ <i>សារនេះនឹងលុបដោយស្វ័យប្រវត្តិក្នុង 15 វិនាទី</i>\n"
)

MSG_TOO_LARGE = (
    "🚨 <b>ព្រមាន! ឯកសារអាចមានគ្រោះថ្នាក់ | SECURITY ALERT</b>\n\n"
    "🫣 <b>អ្នកផ្ញើ :</b> {user}\n"
    "👾 <b>ឯកសារ :</b> {filename}\n"
    "📦 <b>ទំហំ :</b> {size_mb} MB លើសពីទំហំកំណត់​ ដែលបតមិនអាចស្កែនបាន\n\n"
    "⚠️ <b>សូមប្រុងប្រយ័ត្ន!</b>\n"
    " - ពិនិត្យមើលឯកសារដែលមានឈ្មោះ<b>មិនប្រក្រតី</b> គួរឱ្យសង្ស័យ អាចផ្ទុកមេរោគ ឬកម្មវិធីបង្កគ្រោះថ្នាក់</b>\n"
    " - ឯកសារគ្រប់ប្រភេទដែលមានកន្ទុយខាងក្រោយដូចជា: <b>(.exe, .zip, .rar, .iso, .js, .bat, .cmd, .scr, .msi, .vbs, .dll, .docm, .xlsm, .pptm, .apk, .z និងឯកសារផ្សេងៗទៀត)</b>\n\n"
    "👉 <b>សូមអនុវត្ត៖</b>\n"
    "❌ ហាមបើក / ពន្លា (extract)\n"
    "❌ ហាមចុច (Run ឬ Install)\n"
    "❌ ហាមបញ្ជូនបន្ត (forward)\n"
    "🗑️ លុបចោលភ្លាមៗ រួមទាំង Trash\n\n"
    "🙈 <b>បើបានបើកឯកសាររួចហើយ៖</b>\n"
    "<b>1️⃣</b> ផ្ដាច់ Wi-Fi/LAN ភ្លាមៗ\n"
    "<b>2️⃣</b> ប្តូរពាក្យសម្ងាត់ពីឧបករណ៍ផ្សេងៗ\n\n"
)

ADMIN_MSG_THREAT = (
    "🚨 <b>ការជូនដំណឹងសុវត្ថិភាព | Security Alert</b> <i>(ADMIN)</i>\n\n"
    "📍 <b>ទីតាំង :</b>\n{chat_context}\n\n"
    "🔹 <b>ប្រភេទ :</b> {kind}\n"
    "🔹 <b>ឈ្មោះ :</b> {flag}\n"
    "🔹 <b>អ្នកផ្ញើ :</b> {user} (ID: <code>{sender_id}</code>)\n"
    "🔹 <b>ការរកឃើញ :</b> {count} security engines\n"
    "🔹 <b>សកម្មភាព :</b> {action_kh}\n\n"
    "🕐 {timestamp}"
)

# ──────────────────────────────────────────────
# Private-chat menu — /start, persistent keyboard, and its buttons
# ──────────────────────────────────────────────

MENU_ITEMS = {
    "scan":         ("🔍 ស្កែន",              "🔍 Scan"),
    "my_plan":      ("📊 គម្រោង",              "📊 My Plan"),
    "daily_report": ("📈 របាយការណ៍ថ្ងៃនេះ",     "📈 Daily Report"),
    "guide":        ("📖 របៀបប្រើប្រាស់",         "📖 Guide"),
    "privacy":      ("🔒 ឯកជនភាព",             "🔒 Privacy"),
    "terms":        ("📜 លក្ខខណ្ឌ",             "📜 Terms"),
    "language":     ("🌐 ភាសា",                "🌐 Language"),
}

def render_lines(pairs: list, lang: str) -> str:
    """pairs: list of (khmer_line, english_line) tuples — an empty tuple ("","")
    renders as a blank spacer line. lang: 'km', 'en', or 'both' (interleaved with |)."""
    out = []
    for km, en in pairs:
        if not km and not en:
            out.append("")
        elif lang == "km":
            out.append(km or en)
        elif lang == "en":
            out.append(en or km)
        else:
            out.append(f"{km} | {en}" if (km and en) else (km or en))
    return "\n".join(out)


def bi(km: str, en: str, lang: str) -> str:
    """Single-line bilingual helper for button labels etc."""
    return render_lines([(km, en)], lang)


MSG_START_LINES = [
    ("🛡️ <b>Beyda Security Bot</b>", "<b>សូមស្វាគមន៍!</b>"),
    ("", ""),
    ("ខ្ញុំការពារអ្នក និងគ្រុបរបស់អ្នកពីមេរោគ ឯកសារគ្រោះថ្នាក់ និងតំណភ្ជាប់បន្លំ។",""),
    ("I protect you and your groups from malware, dangerous files, and phishing links.",""),
    ("", ""),
    ("👇 សូមប្រើប៊ូតុងខាងក្រោមដើម្បីចាប់ផ្ដើម", " Use the buttons below to get started"),
]

MSG_SCAN_PROMPT_LINES = [
    ("🔍 <b>ស្កែនឥឡូវនេះ</b>", "🔍 <b>Scan Now</b>"),
    ("", ""),
    ("គ្រាន់តែផ្ញើតំណភ្ជាប់ ឬឯកសារមកខ្ញុំដោយផ្ទាល់ ខ្ញុំនឹងចាប់ផ្ដើមស្កែនភ្លាមៗ។",
     "Just send me a link or a file directly — I'll start scanning right away."),
]

MSG_MY_PLAN_LINES = [
    ("📊 <b>គម្រោងរបស់អ្នក</b>", "📊 <b>Your Plan</b>"),
    ("", ""),
    ("🔹 <b>ប្រភេទ:</b> ឯកជន / មិនកំណត់", "🔹 <b>Type:</b> Private / Unlimited"),
    ("🔹 <b>ទំហំឯកសារអតិបរមា:</b> 50MB", "🔹 <b>Max file size:</b> 50MB"),
    ("🔹 <b>ដែនកំណត់ស្កែន:</b> គ្មាន (កំណត់ដោយកូតា VirusTotal ដោយឡែក)",
     "🔹 <b>Scan limit:</b> None (bounded only by shared VirusTotal quota)"),
    ("", ""),
    ("<i>Bot នេះជាកម្មសិទ្ធិឯកជន — មិនមានការគិតលុយទេ។</i>",
     "<i>This is a private bot — there's no billing here.</i>"),
]

MSG_GUIDE_LINES = [
    ("📖 <b>របៀបប្រើប្រាស់</b>", "📖 <b>How to use</b>"),
    ("", ""),
    ("1️⃣ បន្ថែម Bot ទៅក្រុមរបស់អ្នក ហើយតែងតាំងជា Admin ដែលមានសិទ្ធិលុបសារ",
     "1️⃣ Add the bot to your group and make it an admin with delete-message rights"),
    ("", ""),
    ("2️⃣ Bot នឹងស្កែនតំណភ្ជាប់ និងឯកសារហានិភ័យខ្ពស់ដោយស្វ័យប្រវត្តិ",
     "2️⃣ The bot automatically scans links and high-risk files"),
    ("", ""),
    ("3️⃣ មាតិកាស្អាតនឹងមិនមានការឆ្លើយតបទេ — Bot ស្ងាត់ស្ងៀម លុះត្រាតែមានគ្រោះថ្នាក់",
     "3️⃣ Clean content gets no response — the bot stays silent unless there's a threat"),
    ("", ""),
    ("4️⃣ ចែកចាយសារឯកជនមកកាន់ខ្ញុំដើម្បីស្កែនដោយផ្ទាល់ (បើអ្នកមានសិទ្ធិ)",
     "4️⃣ DM me directly to scan something privately (if you're authorized)"),
]

MSG_PRIVACY_LINES = [
    ("🔒 <b>គោលការណ៍ឯកជនភាព</b>", "🔒 <b>Privacy Policy</b>"),
    ("", ""),
    ("🔹 ខ្ញុំមិនរក្សាទុកមាតិកាឯកសារ ឬតំណភ្ជាប់អ្នកទេ លើសពីអំឡុងពេលស្កែន",
     "🔹 File contents and links aren't retained beyond the scan itself"),
    ("", ""),
    ("🔹 លទ្ធផលស្កែន (hash/domain) ត្រូវបានរក្សាទុកបណ្ដោះអាសន្នរយៈពេល 24 ម៉ោង ដើម្បីជៀសវាងការស្កែនស្ទួន",
     "🔹 Scan results (hash/domain only) are cached for 24h to avoid duplicate scans"),
    ("", ""),
    ("🔹 ស្ថិតិសរុប (ចំនួនស្កែន/ការទប់ស្កាត់) ត្រូវបានរក្សាទុកសម្រាប់ផ្ទាំងគ្រប់គ្រង",
     "🔹 Aggregate stats (scan/block counts) are kept for the dashboard"),
    ("", ""),
    ("🔹 ឯកសារ/តំណត្រូវផ្ញើទៅ VirusTotal សម្រាប់ស្កែន — សូមមើលគោលការណ៍របស់ពួកគេផងដែរ",
     "🔹 Files/links are sent to VirusTotal for scanning — see their policy too"),
]

MSG_TERMS_LINES = [
    ("📜 <b>លក្ខខណ្ឌប្រើប្រាស់</b>", "📜 <b>Terms of Use</b>"),
    ("", ""),
    ("🔹 Bot នេះសម្រាប់តែអ្នកប្រើប្រាស់ដែលបានអនុញ្ញាតប៉ុណ្ណោះ",
     "🔹 This bot is restricted to authorized users only"),
    ("", ""),
    ("🔹 លទ្ធផលស្កែនផ្ដល់ជាព័ត៌មានប៉ុណ្ណោះ មិនមែនជាការធានា 100% ទេ",
     "🔹 Scan results are informational, not a 100% guarantee"),
    ("", ""),
    ("🔹 ការប្រើប្រាស់ខុសគោលបំណង (spam ការស្កែន) អាចនាំឱ្យត្រូវដកសិទ្ធិ",
     "🔹 Misuse (spamming scans) may result in access being revoked"),
]

def get_msg_start(lang: str) -> str:       return render_lines(MSG_START_LINES, lang)
def get_msg_scan_prompt(lang: str) -> str: return render_lines(MSG_SCAN_PROMPT_LINES, lang)
def get_msg_my_plan(lang: str) -> str:     return render_lines(MSG_MY_PLAN_LINES, lang)
def get_msg_guide(lang: str) -> str:       return render_lines(MSG_GUIDE_LINES, lang)
def get_msg_privacy(lang: str) -> str:     return render_lines(MSG_PRIVACY_LINES, lang)
def get_msg_terms(lang: str) -> str:       return render_lines(MSG_TERMS_LINES, lang)

MSG_RESCAN_USAGE = (
    "ℹ️ <b>របៀបប្រើ /rescan</b>\n"
    "Reply /rescan ទៅសារឯកសារដែលចង់ស្កែនម្ដងទៀត។\n"
    "Reply with /rescan on the file message you want re-checked."
)

MSG_RESCAN_NO_FILE = (
    "❌ សារដែលឆ្លើយតបមិនមានឯកសារទេ | The replied-to message has no file."
)

MSG_RESCAN_CLEAN = (
    "✅ <b>លទ្ធផល Rescan | Rescan Result</b>\n"
    "ឯកសារ <b>{filename}</b> គ្មានគ្រោះថ្នាក់ | This file came back clean."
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
        r = requests.post(
            f"{KV_REST_API_URL}/incr/stats:{key}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=3,
        )
        if r.status_code != 200:
            logger.warning("stat_incr non-200 | key=%s | status=%d | body=%s",
                           key, r.status_code, r.text[:200])
    except Exception as exc:
        logger.error("stat_incr error (%s): %s", key, exc)


def vt_track_call() -> None:
    """Self-tracked count of actual outbound VT API requests (submissions,
    uploads, and each polling GET). VT's free tier doesn't expose a queryable
    quota endpoint, so this is our own best estimate against the known
    4/min, 500/day limits — shown in the Mini App's Manage tab."""
    today = time.strftime("%Y-%m-%d", time.gmtime())
    stat_incr(f"vt_calls:{today}")


def stat_touch_last_activity(kind: str, detail: str) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        payload = json.dumps({"kind": kind, "detail": detail, "ts": int(time.time())})
        r = requests.post(
            f"{KV_REST_API_URL}/set/stats:last_activity",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            data=payload,
            timeout=3,
        )
        if r.status_code != 200:
            logger.warning("stat_touch_last_activity non-200 | status=%d | body=%s",
                           r.status_code, r.text[:200])
    except Exception as exc:
        logger.error("stat_touch_last_activity error: %s", exc)


def stat_group_incr(chat_id: int, key: str) -> None:
    """Per-group counters, powers the Mini App Groups tab."""
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    today = time.strftime("%Y-%m-%d", time.gmtime())
    for full_key in (f"group:{chat_id}:{key}", f"daily:{today}:{key}"):
        try:
            requests.post(
                f"{KV_REST_API_URL}/incr/stats:{full_key}",
                headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
                timeout=3,
            )
        except Exception as exc:
            logger.error("stat_group_incr error (%s): %s", full_key, exc)


def kv_get_raw(key: str) -> Optional[str]:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return None
    try:
        r = requests.get(
            f"{KV_REST_API_URL}/get/{key}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=5,
        )
        if r.status_code == 200:
            return r.json().get("result")
    except Exception as exc:
        logger.error("kv_get_raw(%s) error: %s", key, exc)
    return None


def kv_set_raw(key: str, value: str, ttl: Optional[int] = None) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        params = {"EX": ttl} if ttl else {}
        requests.post(
            f"{KV_REST_API_URL}/set/{key}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            params=params,
            data=value,
            timeout=5,
        )
    except Exception as exc:
        logger.error("kv_set_raw(%s) error: %s", key, exc)


# ──────────────────────────────────────────────
# Dynamic authorized-users list (Mini App "Manage" tab)
# ALLOWED_USER_IDS (env var) stays as a permanent bootstrap list that always
# works even if KV is down; this KV-backed list lets you add/remove people
# from the Mini App without touching Vercel env vars or redeploying.
# ──────────────────────────────────────────────

def get_dynamic_allowed_users() -> set[int]:
    raw = kv_get_raw("allowed_users:index")
    if not raw:
        return set()
    try:
        return set(json.loads(raw))
    except (json.JSONDecodeError, TypeError):
        return set()


def is_user_allowed(user_id: Optional[int]) -> bool:
    if not ALLOWED_USER_IDS and not get_dynamic_allowed_users():
        return True  # no restriction configured at all — open to anyone
    return user_id in ALLOWED_USER_IDS or user_id in get_dynamic_allowed_users()


def add_allowed_user(user_id: int) -> None:
    users = get_dynamic_allowed_users()
    users.add(user_id)
    kv_set_raw("allowed_users:index", json.dumps(sorted(users)))


def remove_allowed_user(user_id: int) -> bool:
    """Only removes from the KV-backed dynamic list — a user added via the
    ALLOWED_USER_IDS env var can't be removed here, only by redeploying,
    since that list isn't something the app can rewrite."""
    users = get_dynamic_allowed_users()
    if user_id not in users:
        return False
    users.discard(user_id)
    kv_set_raw("allowed_users:index", json.dumps(sorted(users)))
    return True


# ──────────────────────────────────────────────
# Dynamic group registry (Mini App "Groups" tab)
# A group ends up here either because it's in ALLOWED_GROUP_IDS (bootstrap),
# or because it was auto-registered when an allowed user added the bot.
# "active": false means unlinked from the Mini App — bot ignores it again.
# ──────────────────────────────────────────────

def get_known_group_ids() -> list[int]:
    raw = kv_get_raw("groups:index")
    if not raw:
        return []
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return []


def register_group(chat: dict, added_by: Optional[dict] = None) -> None:
    chat_id = chat.get("id")
    if not chat_id:
        return

    existing_raw = kv_get_raw(f"group:{chat_id}")
    existing = json.loads(existing_raw) if existing_raw else {}

    record = {
        "chat_id": chat_id,
        "title": chat.get("title") or existing.get("title") or "Unknown group",
        "username": chat.get("username") or existing.get("username"),
        "active": existing.get("active", True),
        "added_by": existing.get("added_by") or (added_by.get("id") if added_by else None),
        "added_at": existing.get("added_at") or int(time.time()),
    }
    kv_set_raw(f"group:{chat_id}", json.dumps(record))

    ids = get_known_group_ids()
    if chat_id not in ids:
        ids.append(chat_id)
        kv_set_raw("groups:index", json.dumps(ids))


def is_group_active(chat_id: int) -> bool:
    raw = kv_get_raw(f"group:{chat_id}")
    if not raw:
        # Not in KV registry at all — fall back to the env var bootstrap list.
        return chat_id in ALLOWED_GROUPS
    try:
        return json.loads(raw).get("active", True)
    except json.JSONDecodeError:
        return chat_id in ALLOWED_GROUPS


def set_group_active(chat_id: int, active: bool) -> bool:
    raw = kv_get_raw(f"group:{chat_id}")
    if not raw:
        return False
    try:
        record = json.loads(raw)
    except json.JSONDecodeError:
        return False
    record["active"] = active
    kv_set_raw(f"group:{chat_id}", json.dumps(record))
    return True


# ──────────────────────────────────────────────
# Threat log (Mini App "Threats" / "History" tabs)
# ──────────────────────────────────────────────

def log_threat(entry: dict) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        encoded_value = quote(json.dumps(entry), safe="")
        r = requests.post(
            f"{KV_REST_API_URL}/lpush/threats:log/{encoded_value}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=3,
        )
        if r.status_code != 200:
            logger.error("log_threat LPUSH failed: %s %s", r.status_code, r.text)
        requests.post(
            f"{KV_REST_API_URL}/ltrim/threats:log/0/199",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=3,
        )
    except Exception as exc:
        logger.error("log_threat error: %s", exc)


def get_recent_threats(limit: int = 50) -> list[dict]:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return []
    try:
        r = requests.get(
            f"{KV_REST_API_URL}/lrange/threats:log/0/{limit - 1}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=5,
        )
        if r.status_code == 200:
            out = []
            for item in r.json().get("result", []):
                try:
                    out.append(json.loads(item))
                except (json.JSONDecodeError, TypeError):
                    pass
            return out
    except Exception as exc:
        logger.error("get_recent_threats error: %s", exc)
    return []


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


def tg_answer_callback(callback_query_id: str, text: str = "", show_alert: bool = False) -> None:
    payload = {"callback_query_id": callback_query_id}
    if text:
        payload["text"] = text
        payload["show_alert"] = show_alert
    tg_post("answerCallbackQuery", payload)


def tg_edit_reply_markup(chat_id: int, message_id: int, reply_markup: dict) -> None:
    tg_post("editMessageReplyMarkup", {
        "chat_id": chat_id,
        "message_id": message_id,
        "reply_markup": reply_markup,
    })


def tg_edit_text(chat_id: int, message_id: int, text: str,
                 reply_markup: Optional[dict] = None) -> None:
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    tg_post("editMessageText", payload)


def tg_send(chat_id: int, text: str, business_connection_id: Optional[str] = None,
           reply_markup: Optional[dict] = None) -> Optional[int]:
    payload: dict = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if business_connection_id:
        payload["business_connection_id"] = business_connection_id
    if reply_markup:
        payload["reply_markup"] = reply_markup
    data = tg_post("sendMessage", payload)

    if not data.get("ok"):
        description = str(data.get("description", "")).lower()

        if "can't parse entities" in description:
            # Safety net: something slipped past HTML-escaping upstream.
            # Resend as plain text rather than silently losing the alert.
            logger.warning("HTML parse failed, retrying as plain text | chat=%s", chat_id)
            payload.pop("parse_mode", None)
            payload["text"] = re.sub(r"<[^>]+>", "", text)
            data = tg_post("sendMessage", payload)

        elif "reply_markup" in description or "keyboard" in description or "web app" in description:
            # A bad button/keyboard (e.g. malformed URL) makes Telegram reject
            # the WHOLE message. Resend without the keyboard rather than
            # losing the message entirely — better a reply with no buttons
            # than total silence.
            logger.warning("reply_markup rejected, retrying without it | chat=%s | %s",
                          chat_id, data.get("description"))
            payload.pop("reply_markup", None)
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


def format_chat_context(chat: dict, business_owner: Optional[dict] = None) -> str:
    """Human-readable 'where this happened' block for the admin copy."""
    if business_owner:
        owner_display = f"@{business_owner['username']}" if business_owner.get("username") else \
                         business_owner.get("first_name", "Unknown")
        return (f"💼 <b>Business Chat</b>\n"
                f"Victims: {html.escape(owner_display)} "
                f"(ID: <code>{business_owner.get('user_id', 'unknown')}</code>)")

    chat_type = chat.get("type", "")
    chat_id   = chat.get("id", 0)

    if chat_type == "private":
        return f"👤 <b>Private DM</b>\nUser ID: <code>{chat_id}</code>"

    title    = html.escape(chat.get("title", "Unknown group"))
    username = chat.get("username")
    lines = [f"👥 <b>{title}</b>", f"Group ID: <code>{chat_id}</code>"]
    if username:
        lines.append(f"🔗 https://t.me/{username}")
    return "\n".join(lines)


def register_business_connection(conn: dict) -> None:
    """Fires when a business account owner connects/reconfigures/disconnects the bot.
    Stores who the connection belongs to, so business_message alerts can show the
    actual business account (the potential victim) instead of just the customer."""
    conn_id = conn.get("id")
    if not conn_id:
        return
    user = conn.get("user", {})
    record = {
        "user_id": user.get("id"),
        "username": user.get("username"),
        "first_name": user.get("first_name", ""),
        "is_enabled": conn.get("is_enabled", True),
    }
    kv_set_raw(f"bizconn:{conn_id}", json.dumps(record))
    logger.info("Business connection registered | id=%s | owner=%s", conn_id, record.get("username"))


def get_business_owner(connection_id: Optional[str]) -> Optional[dict]:
    if not connection_id:
        return None

    raw = kv_get_raw(f"bizconn:{connection_id}")
    if raw:
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            pass

    # Cache miss — connection may predate this feature, or KV isn't configured.
    # Fetch live from Telegram instead of requiring a manual reconnect.
    data = tg_post("getBusinessConnection", {"business_connection_id": connection_id})
    if data.get("ok"):
        result = data["result"]
        register_business_connection(result)  # best-effort cache for next time
        user = result.get("user", {})
        return {
            "user_id": user.get("id"),
            "username": user.get("username"),
            "first_name": user.get("first_name", ""),
            "is_enabled": result.get("is_enabled", True),
        }

    logger.warning("Could not resolve business connection %s", connection_id)
    return None


def _now_str() -> str:
    ict_time = time.gmtime(time.time() + 7 * 3600)  # Cambodia is UTC+7, no DST
    return time.strftime("%Y-%m-%d %H:%M:%S ICT", ict_time)


MINI_APP_URL = os.environ.get("MINI_APP_URL", "")


def menu_label(key: str, lang: str) -> str:
    km, en = MENU_ITEMS[key]
    return bi(km, en, lang)


# Reverse lookup: whatever single-language label the user actually tapped
# (km OR en — never both, since the reply keyboard is single-language)
# maps back to the canonical action key.
MENU_LOOKUP = {}
for _key, (_km, _en) in MENU_ITEMS.items():
    MENU_LOOKUP[_km] = _key
    MENU_LOOKUP[_en] = _key


def build_main_menu_keyboard(lang: str) -> dict:
    """Persistent reply keyboard shown in private chats (Scan / My Plan /
    Daily Report / Guide / Privacy / Terms / Language layout).
    Renders in a single language (whichever the user has selected) so
    labels stay short and the keyboard fits on a phone screen — no more
    bilingual 'ស្កែន | Scan' style labels here.
    No separate 'Mini App' row — the Dashboard menu button already opens it,
    so a duplicate button here would be redundant."""
    rows = [
        [{"text": menu_label("scan", lang)}],
        [{"text": menu_label("my_plan", lang)}, {"text": menu_label("daily_report", lang)}],
        [{"text": menu_label("guide", lang)}, {"text": menu_label("privacy", lang)}, {"text": menu_label("terms", lang)}],
        [{"text": menu_label("language", lang)}],
    ]
    return {"keyboard": rows, "resize_keyboard": True}


LANG_OPTIONS = {
    "km": "🇰🇭 ខ្មែរ",
    "en": "🇬🇧 English",
}


def get_user_lang(user: Optional[dict]) -> str:
    """Returns the user's single-language preference ('km' or 'en').

    Once they've explicitly picked one via the Language menu it's read from
    KV. Before that, we infer a sensible default from Telegram's own
    language_code on their account rather than falling back to a bilingual
    mode — bilingual labels are reserved for the one-time /start welcome
    only (see get_msg_start's caller), never for buttons or replies."""
    user = user or {}
    user_id = user.get("id")
    if user_id is not None:
        lang = kv_get_raw(f"pref:lang:{user_id}")
        if lang in LANG_OPTIONS:
            return lang
    code = (user.get("language_code") or "").lower()
    return "km" if code.startswith("km") else "en"


def set_user_lang(user_id: int, lang: str) -> None:
    kv_set_raw(f"pref:lang:{user_id}", lang)


def build_language_inline_keyboard(current: str) -> dict:
    buttons = []
    for code, label in LANG_OPTIONS.items():
        text = f"Selected · {label}" if code == current else label
        buttons.append({"text": text, "callback_data": f"lang:{code}"})
    return {"inline_keyboard": [buttons]}


INFO_TOPICS = {
    "files": {
        "title": ("📁 ស្កែនឯកសារ", "📁 File Scanning"),
        "lines": [
            ("ផ្ញើ ឬបញ្ជូនបន្តឯកសារប្រភេទហានិភ័យខ្ពស់ (.exe, .zip, .docm, .iso ជាដើម) មកកាន់ក្រុម ឬឯកជនរបស់អ្នក "
             "— Bot នឹងទាញយក ហើយផ្ញើទៅ VirusTotal ដោយស្វ័យប្រវត្តិ។",
             "Send or forward high-risk files (.exe, .zip, .docm, .iso, etc.) into your group or a private chat "
             "— the bot automatically downloads and submits them to VirusTotal."),
            ("", ""),
            ("🔹 ទំហំអតិបរមា: 50MB តាម Bot API, ធំជាងនេះប្រើ MTProto",
             "🔹 Max size: 50MB via Bot API, larger uses MTProto"),
            ("🔹 លទ្ធផល: លុបដោយស្វ័យប្រវត្តិប្រសិនបើមានគ្រោះថ្នាក់",
             "🔹 Result: Auto-deleted if malicious"),
        ],
    },
    "links": {
        "title": ("🔗 ស្កែនតំណភ្ជាប់", "🔗 Link Scanning"),
        "lines": [
            ("គ្រប់តំណភ្ជាប់ដែលផ្ញើក្នុងក្រុម ឬឯកជននឹងត្រូវបានពិនិត្យតាម VirusTotal ដោយស្វ័យប្រវត្តិ។",
             "Every link sent in a group or private chat is automatically checked against VirusTotal."),
            ("", ""),
            ("🔹 ស្អាត: គ្មានការឆ្លើយតប", "🔹 Clean: No response"),
            ("🔹 គួរឱ្យសង្ស័យ: ព្រមាន រួចលុបស្វ័យប្រវត្តិក្នុង 15 វិនាទី",
             "🔹 Suspicious: Warned, auto-deleted after 15s"),
            ("🔹 គ្រោះថ្នាក់: លុបភ្លាមៗ + ជូនដំណឹង", "🔹 Malicious: Deleted immediately + alerted"),
        ],
    },
    "groups": {
        "title": ("👥 ដំឡើងក្នុងក្រុម", "👥 Group Setup"),
        "lines": [
            ("1️⃣ បន្ថែម Bot ទៅក្រុមរបស់អ្នក", "1️⃣ Add the bot to your group"),
            ("2️⃣ តែងតាំងជា Admin ដែលមានសិទ្ធិ 'Delete Messages'",
             "2️⃣ Make it admin with 'Delete Messages' rights"),
            ("3️⃣ Bot ចុះឈ្មោះក្រុមដោយស្វ័យប្រវត្តិ ហើយចាប់ផ្ដើមការពារភ្លាមៗ",
             "3️⃣ It auto-registers and starts protecting immediately"),
        ],
    },
    "business": {
        "title": ("🏢 ដំឡើង Business Chat", "🏢 Business Chat Setup"),
        "lines": [
            ("1️⃣ បើក Telegram Business លើគណនីរបស់អ្នក", "1️⃣ Enable Telegram Business on your account"),
            ("2️⃣ Settings → Telegram Business → Chat Automation",
             "2️⃣ Settings → Telegram Business → Chat Automation"),
            ("3️⃣ បន្ថែម Bot នេះ ហើយបើក 'Manage Messages'", "3️⃣ Add this bot and turn on 'Manage Messages'"),
            ("4️⃣ រាល់ file/link ដែលផ្ញើទៅ chat ដែល Bot គ្រប់គ្រង នឹងស្កែនស្វ័យប្រវត្តិ",
             "4️⃣ Any file/link sent into chats the bot manages gets scanned automatically"),
        ],
    },
}


def render_info_topic(topic: str, lang: str) -> Optional[str]:
    entry = INFO_TOPICS.get(topic)
    if not entry:
        return None
    title = bi(entry["title"][0], entry["title"][1], lang)
    body = render_lines(entry["lines"], lang)
    return f"<b>{title}</b>\n\n{body}"


def build_guide_menu_keyboard(lang: str) -> dict:
    return {"inline_keyboard": [
        [{"text": bi("📁 ស្កែនឯកសារ", "📁 File Scanning", lang), "callback_data": "info:files:guide"}],
        [{"text": bi("🔗 ស្កែនតំណ", "🔗 Link Scanning", lang), "callback_data": "info:links:guide"}],
        [{"text": bi("👥 ដំឡើងក្នុងក្រុម", "👥 Group Setup", lang), "callback_data": "info:groups:guide"}],
        [{"text": bi("🏢 ដំឡើង Business", "🏢 Business Setup", lang), "callback_data": "info:business:guide"}],
    ]}


def build_scan_keyboard(lang: str) -> dict:
    return {"inline_keyboard": [
        [{"text": bi("📁 ប្រភេទឯកសារ", "📁 File types", lang), "callback_data": "info:files:scan"}],
        [{"text": bi("🔗 របៀបស្កែនតំណ", "🔗 How link scanning works", lang), "callback_data": "info:links:scan"}],
    ]}


def build_info_back_keyboard(origin: str, lang: str) -> dict:
    back_cb = "guide:menu" if origin == "guide" else "scan:menu"
    return {"inline_keyboard": [[{"text": bi("◀ ត្រឡប់", "◀ Back", lang), "callback_data": back_cb}]]}


def build_my_plan_keyboard(lang: str) -> Optional[dict]:
    if not MINI_APP_URL:
        return None
    url = MINI_APP_URL if MINI_APP_URL.startswith("https://") else f"https://{MINI_APP_URL}"
    return {"inline_keyboard": [[{"text": bi("📊 បើក Dashboard", "📊 Open Dashboard", lang),
                                  "web_app": {"url": url}}]]}


def build_ack_keyboard(topic: str, lang: str) -> dict:
    return {"inline_keyboard": [[{"text": bi("✅ យល់ព្រម", "✅ Got it", lang), "callback_data": f"ack:{topic}"}]]}


def get_daily_report_text(date_str: Optional[str] = None, lang: str = "both") -> str:
    date_str = date_str or datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def d(key: str) -> int:
        raw = kv_get_raw(f"stats:daily:{date_str}:{key}")
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 0

    header = bi("📈 <b>របាយការណ៍</b>", "📈 <b>Daily Report</b>", lang)
    stat_rows = [
        (f"🔹 ឯកសារបានស្កែន: <b>{d('files_scanned')}</b>", f"🔹 Files scanned: <b>{d('files_scanned')}</b>"),
        (f"🔹 ឯកសារបានទប់ស្កាត់: <b>{d('files_blocked')}</b>", f"🔹 Files blocked: <b>{d('files_blocked')}</b>"),
        (f"🔹 តំណបានស្កែន: <b>{d('urls_scanned')}</b>", f"🔹 URLs scanned: <b>{d('urls_scanned')}</b>"),
        (f"🔹 តំណបានទប់ស្កាត់: <b>{d('urls_blocked')}</b>", f"🔹 URLs blocked: <b>{d('urls_blocked')}</b>"),
        (f"🔹 តំណគួរឱ្យសង្ស័យ: <b>{d('urls_suspicious')}</b>", f"🔹 URLs suspicious: <b>{d('urls_suspicious')}</b>"),
    ]
    return f"{header}\n<i>{date_str} UTC</i>\n\n" + render_lines(stat_rows, lang)


def build_report_keyboard(date_str: str, lang: str) -> dict:
    d = datetime.strptime(date_str, "%Y-%m-%d")
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    prev_str = (d - timedelta(days=1)).strftime("%Y-%m-%d")

    buttons = [{"text": bi("◀ ម្សិលមិញ", "◀ Yesterday", lang), "callback_data": f"report:{prev_str}"}]
    if date_str < today_str:
        next_str = (d + timedelta(days=1)).strftime("%Y-%m-%d")
        buttons.append({"text": bi("បន្ទាប់ ▶", "Next ▶", lang), "callback_data": f"report:{next_str}"})
    buttons.append({"text": bi("🔄 ថ្ងៃនេះ", "🔄 Today", lang), "callback_data": f"report:{today_str}"})
    return {"inline_keyboard": [buttons]}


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

def send_threat_alert(chat: dict, sender: dict, user_display: str, kind: str, flag: str,
                      malicious: int, deleted: bool,
                      business_connection_id: Optional[str] = None) -> None:
    chat_id = chat.get("id", 0)
    safe_flag = html.escape(flag)
    action_kh = "សារត្រូវបានលុប" if deleted else \
                "មិនអាចលុបសារ, ពិនិត្យសិទ្ធិ Admin របស់ Bot"
    timestamp = _now_str()

    try:
        user_text = MSG_THREAT.format(kind=kind, user=user_display, flag=safe_flag,
                                      count=malicious, action_kh=action_kh)
    except Exception as exc:
        # Never let a template bug swallow the alert entirely — the file is
        # already deleted at this point, so silence here is the worst outcome.
        logger.error("MSG_THREAT format failed: %s — sending fallback text", exc)
        user_text = f"🚨 Threat detected & removed: {safe_flag} (sent by {user_display}, {malicious} detections)"
    tg_send(chat_id, user_text, business_connection_id)

    try:
        business_owner = get_business_owner(business_connection_id)
    except Exception as exc:
        logger.error("get_business_owner failed: %s", exc)
        business_owner = None
    location_label = (f"@{business_owner['username']}" if business_owner and business_owner.get("username")
                       else chat.get("title", "Private DM"))

    try:
        log_threat({
            "kind": kind, "flag": flag, "malicious": malicious, "deleted": deleted,
            "chat_id": chat_id, "chat_title": location_label,
            "sender": user_display, "sender_id": sender.get("id"),
            "ts": int(time.time()),
        })
    except Exception as exc:
        logger.error("log_threat failed: %s", exc)

    if ADMIN_CHAT_ID:
        try:
            admin_text = ADMIN_MSG_THREAT.format(
                chat_context=format_chat_context(chat, business_owner),
                kind=kind, flag=safe_flag, user=user_display,
                sender_id=sender.get("id", "unknown"),
                count=malicious, action_kh=action_kh, timestamp=timestamp,
            )
            tg_send(int(ADMIN_CHAT_ID), admin_text)
        except Exception as exc:
            logger.error("Admin alert failed: %s", exc)


def send_suspicious_warning(chat_id: int, user_display: str,
                            domain: str, suspicious: int,
                            business_connection_id: Optional[str] = None,
                            chat: Optional[dict] = None, sender: Optional[dict] = None) -> Optional[int]:
    text = MSG_SUSPICIOUS.format(
        user=user_display,
        domain=mask_domain(domain),
        count=suspicious,
    )
    msg_id = tg_send(chat_id, text, business_connection_id)

    business_owner = get_business_owner(business_connection_id)
    location_label = (f"@{business_owner['username']}" if business_owner and business_owner.get("username")
                       else (chat or {}).get("title", "Private DM"))

    log_threat({
        "kind": "តំណភ្ជាប់ | URL (suspicious)", "flag": mask_domain(domain),
        "malicious": suspicious, "deleted": False, "suspicious_only": True,
        "chat_id": chat_id, "chat_title": location_label,
        "sender": user_display, "sender_id": (sender or {}).get("id"),
        "ts": int(time.time()),
    })
    return msg_id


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
        vt_track_call()
        if resp.status_code == 429:
            return {"error": "VT rate limit"}
        if resp.status_code != 200:
            return {"error": f"VT submit HTTP {resp.status_code}"}

        analysis_id = resp.json()["data"]["id"]

        for attempt in range(24):
            time.sleep(5)
            r     = requests.get(f"{VT_BASE_URL}/analyses/{analysis_id}",
                                 headers=VT_HEADERS, timeout=10)
            vt_track_call()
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
        vt_track_call()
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
            vt_track_call()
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
            vt_track_call()
        else:
            up = requests.post(
                f"{VT_BASE_URL}/files",
                headers=VT_HEADERS,
                files={"file": (filename, file_bytes)},
                timeout=60,
            )
            vt_track_call()

        if up.status_code == 429:
            return {"error": "VT rate limit on upload"}
        if up.status_code != 200:
            return {"error": f"VT upload HTTP {up.status_code}"}

        analysis_id = up.json()["data"]["id"]

        for attempt in range(24):
            time.sleep(5)
            r     = requests.get(f"{VT_BASE_URL}/analyses/{analysis_id}",
                                 headers=VT_HEADERS, timeout=10)
            vt_track_call()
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
        return html.escape(f"@{username}")
    first = sender.get("first_name", "")
    last  = sender.get("last_name", "")
    return html.escape(f"{first} {last}".strip()) or "Unknown"


def handle_rescan(message: dict) -> None:
    chat    = message.get("chat", {})
    chat_id = chat.get("id", 0)

    reply = message.get("reply_to_message")
    if not reply:
        tg_send(chat_id, MSG_RESCAN_USAGE)
        return

    orig_sender  = reply.get("from") or {}
    orig_msg_id  = reply.get("message_id", 0)
    doc          = reply.get("document") or {}
    filename     = doc.get("file_name", "")
    file_id      = doc.get("file_id", "")
    filesize     = doc.get("file_size", 0)

    if not file_id:
        tg_send(chat_id, MSG_RESCAN_NO_FILE)
        return

    orig_display = get_user_display(orig_sender)

    if filesize > MTPROTO_FILE_LIMIT:
        size_mb = filesize // (1024 * 1024)
        tg_send(chat_id, MSG_TOO_LARGE.format(user=orig_display, filename=html.escape(filename), size_mb=size_mb))
        return

    notice_id = tg_send(chat_id, MSG_SCANNING)

    def delete_notice():
        if notice_id:
            tg_delete_any(chat_id, notice_id)

    file_bytes = download_file_bytes(file_id, filesize)
    if file_bytes is None:
        delete_notice()
        tg_send(chat_id, "❌ មិនអាចទាញយកឯកសារបាន | Could not download file.")
        return

    result = vt_scan_file(file_bytes, filename)
    if "error" in result:
        delete_notice()
        tg_send(chat_id, "❌ មានបញ្ហាស្កែន | Scan error, try again later.")
        return

    malicious = result.get("malicious", 0)
    delete_notice()

    if malicious == 0:
        tg_send(chat_id, MSG_RESCAN_CLEAN.format(filename=html.escape(filename)))
        return

    deleted = tg_delete_any(chat_id, orig_msg_id)
    send_threat_alert(chat, orig_sender, orig_display, "ឯកសារ | File", filename, malicious, deleted)
    logger.warning("Rescan THREAT | %s | mal=%d | deleted=%s", filename, malicious, deleted)


def is_duplicate_update(update_id) -> bool:
    """Telegram retries webhook delivery if our response is slow (VT scans can
    take a while). Without this check, a single slow scan gets fully reprocessed
    on every retry — rescanned, and a fresh alert sent each time, even though the
    message was already deleted on the first pass."""
    if update_id is None or not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return False  # can't dedupe without an id or KV — process anyway (fail-open)
    key = f"seen_update:{update_id}"
    if kv_get_raw(key):
        return True
    kv_set_raw_with_ttl(key, "1", 3600)
    return False


def kv_set_raw_with_ttl(key: str, value: str, ttl: int) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        requests.post(
            f"{KV_REST_API_URL}/set/{key}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            params={"EX": ttl},
            data=value,
            timeout=3,
        )
    except Exception as exc:
        logger.error("kv_set_raw_with_ttl(%s) error: %s", key, exc)


def handle_callback_query(cq: dict) -> None:
    cq_id   = cq.get("id", "")
    data    = cq.get("data", "")
    user    = cq.get("from", {})
    message = cq.get("message") or {}
    chat_id = message.get("chat", {}).get("id")
    msg_id  = message.get("message_id")
    lang    = get_user_lang(user)

    if data.startswith("lang:"):
        new_lang = data.split(":", 1)[1]
        if new_lang not in LANG_OPTIONS:
            tg_answer_callback(cq_id)
            return
        set_user_lang(user.get("id"), new_lang)
        tg_answer_callback(cq_id, text=f"✅ {LANG_OPTIONS[new_lang]} selected")
        if chat_id is not None and msg_id is not None:
            tg_edit_reply_markup(chat_id, msg_id, build_language_inline_keyboard(new_lang))
        # The bottom persistent keyboard can't be edited in place like the
        # inline one — it only updates when a new reply_markup is attached
        # to a fresh message — so send a short confirmation that carries
        # the refreshed, single-language main menu.
        if chat_id is not None:
            tg_send(chat_id, bi("✅ បានប្ដូរភាសារួចរាល់", "✅ Language updated", new_lang),
                    reply_markup=build_main_menu_keyboard(new_lang))
        return

    if data.startswith("info:"):
        parts = data.split(":", 2)
        if len(parts) == 3:
            _, topic, origin = parts
            text = render_info_topic(topic, lang)
            if text and chat_id is not None and msg_id is not None:
                tg_edit_text(chat_id, msg_id, text, build_info_back_keyboard(origin, lang))
        tg_answer_callback(cq_id)
        return

    if data == "guide:menu":
        if chat_id is not None and msg_id is not None:
            tg_edit_text(chat_id, msg_id, get_msg_guide(lang), build_guide_menu_keyboard(lang))
        tg_answer_callback(cq_id)
        return

    if data == "scan:menu":
        if chat_id is not None and msg_id is not None:
            tg_edit_text(chat_id, msg_id, get_msg_scan_prompt(lang), build_scan_keyboard(lang))
        tg_answer_callback(cq_id)
        return

    if data.startswith("report:"):
        date_str = data.split(":", 1)[1]
        if chat_id is not None and msg_id is not None:
            tg_edit_text(chat_id, msg_id, get_daily_report_text(date_str, lang),
                        build_report_keyboard(date_str, lang))
        tg_answer_callback(cq_id)
        return

    if data.startswith("ack:"):
        topic = data.split(":", 1)[1]
        kv_set_raw(f"pref:ack:{topic}:{user.get('id')}", str(int(time.time())))
        tg_answer_callback(cq_id, text=bi("✅ អរគុណ, ទទួលបានហើយ", "✅ Thanks, acknowledged", lang))
        if chat_id is not None and msg_id is not None:
            tg_edit_reply_markup(chat_id, msg_id, {"inline_keyboard": []})
        return

    tg_answer_callback(cq_id)


def process_update(update: dict) -> None:
    if is_duplicate_update(update.get("update_id")):
        logger.info("Duplicate update %s — Telegram retried delivery, skipping",
                    update.get("update_id"))
        return

    # ── Bot added to / removed from a group ──────────────────────────────
    if update.get("my_chat_member"):
        handle_my_chat_member(update["my_chat_member"])
        return

    # ── Inline button presses (e.g. language picker) ─────────────────────
    if update.get("callback_query"):
        handle_callback_query(update["callback_query"])
        return

    # ── Business account owner connects/reconfigures/disconnects the bot ──
    if update.get("business_connection"):
        register_business_connection(update["business_connection"])
        return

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
            if not is_user_allowed(sender.get("id")):
                logger.info("Unauthorized private user %s — ignored", sender.get("id"))
                return
        elif not is_group_active(chat_id):
            logger.info("Unauthorized/unlinked group %d — ignored", chat_id)
            return
        else:
            register_group(chat)  # keep title/username fresh for the dashboard

    user_display = get_user_display(sender)
    text_content = (message.get("text") or "").strip()

    # ── Private-chat commands & persistent menu buttons ──────────────────
    if chat_type == "private":
        user_lang = get_user_lang(sender)

        if text_content.startswith("/start"):
            # The welcome message is the one deliberate exception: it's always
            # bilingual so a first-time user can recognize either language
            # and knows to tap 🌐 Language to switch the buttons below.
            tg_send(chat_id, get_msg_start("both"), reply_markup=build_main_menu_keyboard(user_lang))
            return

        # Persistent reply-keyboard buttons are single-language (km OR en),
        # so match whichever label the user actually tapped back to its
        # canonical action.
        menu_action = MENU_LOOKUP.get(text_content)
        if menu_action == "scan":
            tg_send(chat_id, get_msg_scan_prompt(user_lang), reply_markup=build_scan_keyboard(user_lang))
            return
        if menu_action == "my_plan":
            tg_send(chat_id, get_msg_my_plan(user_lang), reply_markup=build_my_plan_keyboard(user_lang))
            return
        if menu_action == "daily_report":
            today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            tg_send(chat_id, get_daily_report_text(today_str, user_lang),
                    reply_markup=build_report_keyboard(today_str, user_lang))
            return
        if menu_action == "guide":
            tg_send(chat_id, get_msg_guide(user_lang), reply_markup=build_guide_menu_keyboard(user_lang))
            return
        if menu_action == "privacy":
            tg_send(chat_id, get_msg_privacy(user_lang), reply_markup=build_ack_keyboard("privacy", user_lang))
            return
        if menu_action == "terms":
            tg_send(chat_id, get_msg_terms(user_lang), reply_markup=build_ack_keyboard("terms", user_lang))
            return
        if menu_action == "language":
            tg_send(chat_id, bi("🌐 ជ្រើសរើសភាសា", "🌐 Select your chat language:", user_lang),
                    reply_markup=build_language_inline_keyboard(user_lang))
            return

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

    notice_id = tg_send(chat_id, MSG_SCANNING, business_connection_id=business_connection_id)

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
        stat_group_incr(chat_id, "urls_scanned")

        if malicious == 0 and suspicious == 0:
            logger.info("URL clean | domain=%s", domain)
            continue

        if malicious == 0 and suspicious > 0:
            stat_incr("urls_suspicious")
            stat_group_incr(chat_id, "urls_suspicious")
            stat_touch_last_activity("url_suspicious", domain)
            delete_notice()
            warn_id = send_suspicious_warning(chat_id, user_display, domain, suspicious,
                                               business_connection_id, chat, sender)
            logger.info("Suspicious URL | domain=%s | suspicious=%d", domain, suspicious)
            if warn_id:
                time.sleep(15)
                tg_delete_any(chat_id, warn_id, business_connection_id)
            return

        stat_incr("urls_blocked")
        stat_group_incr(chat_id, "urls_blocked")
        stat_touch_last_activity("url_blocked", domain)
        delete_notice()
        deleted = tg_delete_any(chat_id, msg_id, business_connection_id)
        send_threat_alert(chat, sender, user_display, "តំណភ្ជាប់ | URL", mask_domain(domain),
                          malicious, deleted, business_connection_id)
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
        tg_send(chat_id, MSG_TOO_LARGE.format(user=user_display, filename=html.escape(filename), size_mb=size_mb),
                business_connection_id=business_connection_id)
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
    stat_group_incr(chat_id, "files_scanned")

    if malicious == 0:
        logger.info("File clean | %s | suspicious=%d", filename, suspicious)
        delete_notice()
        return

    stat_incr("files_blocked")
    stat_group_incr(chat_id, "files_blocked")
    stat_touch_last_activity("file_blocked", filename)
    delete_notice()
    deleted = tg_delete_any(chat_id, msg_id, business_connection_id)
    send_threat_alert(chat, sender, user_display, "ឯកសារ | File", filename,
                      malicious, deleted, business_connection_id)
    logger.warning("FILE THREAT | %s | malicious=%d | deleted=%s", filename, malicious, deleted)


def handle_my_chat_member(update: dict) -> None:
    """Fires when the bot's own membership status changes in a chat
    (added, promoted to admin, kicked, or left)."""
    chat = update.get("chat", {})
    if chat.get("type") not in ("group", "supergroup"):
        return

    new_status = update.get("new_chat_member", {}).get("status", "")
    added_by   = update.get("from", {})

    if new_status in ("member", "administrator"):
        if not is_user_allowed(added_by.get("id")):
            logger.info("Bot added to group %s by unauthorized user %s — leaving",
                        chat.get("id"), added_by.get("id"))
            tg_post("leaveChat", {"chat_id": chat.get("id")})
            return

        register_group(chat, added_by)
        logger.info("Registered new group %s (added by %s)", chat.get("id"), added_by.get("id"))
        tg_send(chat.get("id"),
                "🛡️ <b>Beyda Security Bot</b> ត្រូវបានបើកដំណើរការសម្រាប់ក្រុមនេះ។\n"
                "This group is now protected. Give me admin rights with "
                "<b>Delete Messages</b> so I can remove threats automatically.")

    elif new_status in ("left", "kicked"):
        set_group_active(chat.get("id"), False)
        logger.info("Bot removed from group %s — marked inactive", chat.get("id"))


# ──────────────────────────────────────────────
# Vercel entry point
# ──────────────────────────────────────────────

class handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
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