"""
Beyda Security Bot — Mini App backend
======================================
Serves the dashboard data shown by /app (the Telegram Mini App).

Security model:
- Every request must include Telegram's `initData` string, which Telegram
  itself signs when the Mini App is opened.
- We verify that signature (HMAC-SHA256 using the bot token) exactly per
  Telegram's documented algorithm, so a request can only be valid if it
  really came from Telegram's client opening this bot's Mini App.
- We ALSO check the Telegram user id against ALLOWED_USER_IDS, because the
  Mini App URL is a public HTTPS URL — signature verification alone only
  proves "this really is a Telegram user opening this bot", not that they
  are someone you want reading your bot's stats.
- auth_date must be recent (default: within 24h) to reduce replay risk.
"""

import os
import json
import time
import hmac
import hashlib
import logging
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl
from typing import Optional

import requests

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("BeydaMiniApp")

BOT_TOKEN = os.environ.get("BOT_TOKEN", "")

KV_REST_API_URL   = os.environ.get("KV_REST_API_URL", "")
KV_REST_API_TOKEN = os.environ.get("KV_REST_API_TOKEN", "")

# Comma-separated Telegram numeric user IDs allowed to view the dashboard.
# Get your own numeric id from @userinfobot on Telegram.
_raw_users = os.environ.get("ALLOWED_USER_IDS", "")
ALLOWED_USER_IDS: set[int] = set()
for _u in _raw_users.split(","):
    _u = _u.strip()
    if _u:
        try:
            ALLOWED_USER_IDS.add(int(_u))
        except ValueError:
            logger.warning("Bad user ID in ALLOWED_USER_IDS: %s", _u)

# Of the users above, only these can add/remove other users — everyone else
# in ALLOWED_USER_IDS (and anyone added dynamically) gets dashboard-only
# access. Optional env override (ADMIN_USER_IDS, comma-separated); falls
# back to a single hardcoded admin so no Vercel env change is required.
_raw_admins = os.environ.get("ADMIN_USER_IDS", "")
ADMIN_USER_IDS: set[int] = set()
for _a in _raw_admins.split(","):
    _a = _a.strip()
    if _a:
        try:
            ADMIN_USER_IDS.add(int(_a))
        except ValueError:
            logger.warning("Bad user ID in ADMIN_USER_IDS: %s", _a)
if not ADMIN_USER_IDS:
    ADMIN_USER_IDS = {845483431}

MAX_AUTH_AGE_SECONDS = 24 * 3600


def verify_init_data(init_data: str) -> Optional[dict]:
    """
    Verify Telegram Mini App initData per Telegram's documented algorithm.
    Returns the parsed data dict (including 'user') if valid, else None.
    """
    if not init_data or not BOT_TOKEN:
        return None

    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    except Exception:
        return None

    received_hash = pairs.pop("hash", None)
    if not received_hash:
        return None

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))

    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    computed_hash = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(computed_hash, received_hash):
        logger.warning("initData signature mismatch")
        return None

    auth_date = int(pairs.get("auth_date", "0"))
    if time.time() - auth_date > MAX_AUTH_AGE_SECONDS:
        logger.warning("initData too old")
        return None

    return pairs


def get_dynamic_allowed_users() -> set:
    raw = kv_get_raw("allowed_users:index")
    if not raw:
        return set()
    try:
        return set(json.loads(raw))
    except (json.JSONDecodeError, TypeError):
        return set()


def add_allowed_user(user_id: int) -> None:
    users = get_dynamic_allowed_users()
    users.add(user_id)
    kv_set_raw("allowed_users:index", json.dumps(sorted(users)))


def remove_allowed_user(user_id: int) -> bool:
    users = get_dynamic_allowed_users()
    if user_id not in users:
        return False
    users.discard(user_id)
    kv_set_raw("allowed_users:index", json.dumps(sorted(users)))
    return True


def is_admin_user(user_id) -> bool:
    """Only the designated admin ID(s) may manage other users."""
    try:
        return int(user_id) in ADMIN_USER_IDS
    except (TypeError, ValueError):
        return False


def get_authorized_user(init_data: str) -> Optional[dict]:
    pairs = verify_init_data(init_data)
    if not pairs:
        return None

    try:
        user = json.loads(pairs.get("user", "{}"))
    except json.JSONDecodeError:
        return None

    user_id = user.get("id")
    dynamic = get_dynamic_allowed_users()
    if (ALLOWED_USER_IDS or dynamic) and user_id not in ALLOWED_USER_IDS and user_id not in dynamic:
        logger.warning("Unauthorized Mini App access attempt | user_id=%s", user_id)
        return None

    return user


def kv_get_raw(key: str):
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


def kv_set_raw(key: str, value: str) -> None:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return
    try:
        requests.post(
            f"{KV_REST_API_URL}/set/{key}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            data=value,
            timeout=5,
        )
    except Exception as exc:
        logger.error("kv_set_raw(%s) error: %s", key, exc)


def kv_lrange(key: str, count: int) -> list:
    if not (KV_REST_API_URL and KV_REST_API_TOKEN):
        return []
    try:
        r = requests.get(
            f"{KV_REST_API_URL}/lrange/{key}/0/{count - 1}",
            headers={"Authorization": f"Bearer {KV_REST_API_TOKEN}"},
            timeout=5,
        )
        if r.status_code == 200:
            return r.json().get("result", [])
    except Exception as exc:
        logger.error("kv_lrange(%s) error: %s", key, exc)
    return []


def as_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def build_dashboard_payload() -> dict:
    last_activity_raw = kv_get_raw("stats:last_activity")
    last_activity = None
    if last_activity_raw:
        try:
            last_activity = json.loads(last_activity_raw)
        except json.JSONDecodeError:
            last_activity = None

    return {
        "kv_connected": bool(KV_REST_API_URL),
        "files_scanned":   as_int(kv_get_raw("stats:files_scanned")),
        "files_blocked":   as_int(kv_get_raw("stats:files_blocked")),
        "urls_scanned":    as_int(kv_get_raw("stats:urls_scanned")),
        "urls_blocked":    as_int(kv_get_raw("stats:urls_blocked")),
        "urls_suspicious": as_int(kv_get_raw("stats:urls_suspicious")),
        "last_activity":   last_activity,
    }


def build_groups_payload(requesting_user_id=None) -> dict:
    index_raw = kv_get_raw("groups:index")
    try:
        chat_ids = json.loads(index_raw) if index_raw else []
    except json.JSONDecodeError:
        chat_ids = []

    groups = []
    for chat_id in chat_ids:
        raw = kv_get_raw(f"group:{chat_id}")
        if not raw:
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            continue

        record["scanned"]    = (as_int(kv_get_raw(f"stats:group:{chat_id}:files_scanned")) +
                                 as_int(kv_get_raw(f"stats:group:{chat_id}:urls_scanned")))
        record["malicious"]  = (as_int(kv_get_raw(f"stats:group:{chat_id}:files_blocked")) +
                                 as_int(kv_get_raw(f"stats:group:{chat_id}:urls_blocked")))
        record["suspicious"] = as_int(kv_get_raw(f"stats:group:{chat_id}:urls_suspicious"))
        groups.append(record)

    groups.sort(key=lambda g: g.get("scanned", 0), reverse=True)
    return {"groups": groups, "is_admin": is_admin_user(requesting_user_id)}


def build_threats_payload(limit: int = 50, malicious_only: bool = False) -> dict:
    raw_items = kv_lrange("threats:log", limit)
    threats = []
    for item in raw_items:
        try:
            entry = json.loads(item)
        except (json.JSONDecodeError, TypeError):
            continue
        if malicious_only and entry.get("suspicious_only"):
            continue
        threats.append(entry)
    return {"threats": threats}


def build_account_payload(user: dict) -> dict:
    user_id = user.get("id")
    lang = kv_get_raw(f"pref:lang:{user_id}") or "both"
    privacy_ack = kv_get_raw(f"pref:ack:privacy:{user_id}")
    terms_ack = kv_get_raw(f"pref:ack:terms:{user_id}")
    return {
        "user": {
            "id": user_id,
            "first_name": user.get("first_name", ""),
            "username": user.get("username", ""),
        },
        "kv_connected": bool(KV_REST_API_URL),
        "allowed_user_count": len(ALLOWED_USER_IDS) + len(get_dynamic_allowed_users()),
        "language": lang,
        "privacy_acknowledged": bool(privacy_ack),
        "terms_acknowledged": bool(terms_ack),
    }


VT_DAILY_LIMIT = 500  # VirusTotal free-tier daily request limit


def build_manage_payload(requesting_user_id=None) -> dict:
    index_raw = kv_get_raw("groups:index")
    try:
        group_count = len(json.loads(index_raw)) if index_raw else 0
    except json.JSONDecodeError:
        group_count = 0

    dynamic_users = get_dynamic_allowed_users()
    users = (
        [{"id": uid, "removable": False} for uid in sorted(ALLOWED_USER_IDS)] +
        [{"id": uid, "removable": True} for uid in sorted(dynamic_users) if uid not in ALLOWED_USER_IDS]
    )

    today = time.strftime("%Y-%m-%d", time.gmtime())
    vt_calls_today = as_int(kv_get_raw(f"stats:vt_calls:{today}"))

    return {
        "kv_connected": bool(KV_REST_API_URL),
        "mtproto_enabled": bool(os.environ.get("TELEGRAM_API_ID") and os.environ.get("TELEGRAM_API_HASH")),
        "allowed_users": users,
        "is_admin": is_admin_user(requesting_user_id),
        "group_count": group_count,
        "vt_calls_today": vt_calls_today,
        "vt_daily_limit": VT_DAILY_LIMIT,
    }


def add_user_action(user_id) -> bool:
    try:
        add_allowed_user(int(user_id))
        return True
    except (TypeError, ValueError):
        return False


def remove_user_action(user_id) -> bool:
    try:
        return remove_allowed_user(int(user_id))
    except (TypeError, ValueError):
        return False


def unlink_group(chat_id) -> bool:
    raw = kv_get_raw(f"group:{chat_id}")
    if not raw:
        return False
    try:
        record = json.loads(raw)
    except json.JSONDecodeError:
        return False
    record["active"] = False
    kv_set_raw(f"group:{chat_id}", json.dumps(record))
    return True


class handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b"{}"

        try:
            req = json.loads(body)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON"})
            return

        init_data = req.get("initData", "")
        user = get_authorized_user(init_data)
        if not user:
            self._send_json(401, {"error": "Unauthorized"})
            return

        action = req.get("action", "dashboard")

        try:
            if action == "dashboard":
                payload = build_dashboard_payload()
            elif action == "groups":
                payload = build_groups_payload(user.get("id"))
            elif action == "threats":
                # Recent, confirmed threats only — a short actionable list.
                payload = build_threats_payload(limit=20, malicious_only=True)
            elif action == "history":
                # Full audit trail — threats AND suspicious-link warnings, further back.
                payload = build_threats_payload(limit=100, malicious_only=False)
            elif action == "account":
                payload = build_account_payload(user)
            elif action == "manage":
                payload = build_manage_payload(user.get("id"))
            elif action == "add_user":
                if not is_admin_user(user.get("id")):
                    self._send_json(403, {"error": "Only admins can add users"})
                    return
                ok = add_user_action(req.get("user_id"))
                payload = {"ok": ok} if ok else {"ok": False, "error": "Invalid user ID"}
            elif action == "remove_user":
                if not is_admin_user(user.get("id")):
                    self._send_json(403, {"error": "Only admins can remove users"})
                    return
                ok = remove_user_action(req.get("user_id"))
                payload = {"ok": ok}
            elif action == "unlink_group":
                if not is_admin_user(user.get("id")):
                    self._send_json(403, {"error": "Only admins can unlink groups"})
                    return
                ok = unlink_group(req.get("chat_id"))
                payload = {"ok": ok}
            else:
                self._send_json(400, {"error": f"Unknown action: {action}"})
                return
        except Exception as exc:
            logger.exception("Mini App action '%s' error: %s", action, exc)
            self._send_json(500, {"error": "Internal error"})
            return

        self._send_json(200, payload)
