# 🛡️ Telegram Security Bot

A private, serverless Telegram security bot that automatically scans URLs and files shared in your organization's Telegram groups using the **VirusTotal API**. Hosted on **Vercel** as a Python serverless function.

---

## Architecture Overview

```
Telegram Group
     │
     │  User shares URL or File
     ▼
Telegram Servers
     │
     │  POST /api/webhook  (Webhook)
     ▼
Vercel Serverless Function (api/webhook.py)
     │
     ├─── URL in message? ─── Whitelisted? ──── YES ──► Skip (save quota)
     │                            │
     │                           NO
     │                            │
     │                            ▼
     │                    VirusTotal /urls API
     │                            │
     │                    Malicious ≥ threshold?
     │                      YES ──► Delete Message + Alert Group
     │                       NO ──► No action
     │
     └─── Dangerous file? ── NO ──► Skip
                │
               YES
                │
                ▼
         Download from Telegram
                │
                ▼
         SHA-256 Hash Check (cache)
                │
                ▼
         VirusTotal /files API
                │
         Malicious ≥ threshold?
           YES ──► Delete Message + Alert Group
            NO ──► No action
```

---

## Project Structure

```
telegram-security-bot/
├── api/
│   └── webhook.py        # Main bot logic (Vercel serverless function)
├── requirements.txt      # Python dependencies
├── vercel.json           # Vercel deployment configuration
├── setup_webhook.py      # One-time webhook registration helper
├── .gitignore            # Prevents secrets from being committed
└── README.md             # This file
```

### File Descriptions

| File | Purpose |
|------|---------|
| `api/webhook.py` | Core bot logic. Handles Telegram updates, scans URLs/files, deletes threats, sends alerts. |
| `vercel.json` | Tells Vercel how to build and route requests to `webhook.py`. |
| `requirements.txt` | Lists `requests` as the only dependency. |
| `setup_webhook.py` | Run once after deployment to register your Vercel URL with Telegram. |
| `.gitignore` | Prevents `.env`, secrets, and cache files from being committed to Git. |

---

## Step-by-Step Deployment Guide

### Step 1 — Create a Telegram Bot

1. Open Telegram and search for **@BotFather**
2. Send `/newbot`
3. Enter a display name (e.g. `Org Security Bot`)
4. Enter a username ending in `bot` (e.g. `OrgSecurityBot`)
5. BotFather sends you a **Bot Token** — save it securely

> ⚠️ Never share your Bot Token. Treat it like a password.

### Step 2 — Add Bot to Your Groups

1. Add the bot to each Telegram group you want to protect
2. Promote the bot to **Admin** with the following permissions:
   - ✅ Delete messages
   - ✅ Read messages (enabled by default)
3. Note the **group Chat ID** (see Step 8)

#### How to get a Group Chat ID

Send any message to the group, then visit:
```
https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates
```
Look for `"chat":{"id": -1001234567890}` — the negative number is your group ID.

Alternatively, add `@userinfobot` to the group temporarily.

### Step 3 — Create VirusTotal Account

1. Go to [virustotal.com](https://www.virustotal.com)
2. Click **Sign Up** → create a free account
3. Navigate to your profile → **API Key**
4. Copy your API key

> ℹ️ Free tier: 4 requests/minute, 500/day. Upgrade for higher limits.

### Step 4 — Create GitHub Repository

```bash
git init telegram-security-bot
cd telegram-security-bot
# Copy all project files here
git add .
git commit -m "Initial commit"
# Create repo on github.com, then:
git remote add origin https://github.com/YOUR_ORG/telegram-security-bot.git
git push -u origin main
```

### Step 5 — Create Vercel Account & Deploy

1. Go to [vercel.com](https://vercel.com) → **Sign Up** (use GitHub)
2. Click **Add New Project**
3. Import your `telegram-security-bot` GitHub repository
4. Vercel auto-detects Python. Click **Deploy**.

> ℹ️ The first deploy will fail because environment variables aren't set yet. That's expected.

### Step 6 — Configure Environment Variables in Vercel

In your Vercel project dashboard → **Settings** → **Environment Variables**, add:

| Variable | Value | Example |
|----------|-------|---------|
| `BOT_TOKEN` | Your Telegram bot token | `123456789:ABC-DEFgh...` |
| `VT_API_KEY` | Your VirusTotal API key | `abcdef1234567890...` |
| `ALLOWED_GROUP_IDS` | Comma-separated group IDs | `-1001234567890,-1009876543210` |
| `VT_MALICIOUS_THRESHOLD` | Min detections to act (default: 3) | `3` |
| `MAX_FILE_SIZE_MB` | Max file size to scan in MB (default: 32) | `32` |

After adding variables, click **Redeploy** → **Redeploy** (use existing build).

### Step 7 — Register Telegram Webhook

After successful deployment, register your Vercel URL with Telegram:

```bash
# Option A: use the helper script
BOT_TOKEN="your_token" VERCEL_URL="https://your-bot.vercel.app" python setup_webhook.py

# Option B: call the Telegram API directly with curl
curl -X POST "https://api.telegram.org/bot<TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://your-bot.vercel.app/api/webhook", "allowed_updates": ["message","edited_message"], "drop_pending_updates": true}'
```

Expected response:
```json
{"ok": true, "result": true, "description": "Webhook was set"}
```

### Step 8 — Verify Deployment

```bash
# Check webhook status
curl "https://api.telegram.org/bot<TOKEN>/getWebhookInfo"

# Health check
curl "https://your-bot.vercel.app/api/webhook"
# Expected: "Telegram Security Bot is running."
```

---

## Configuration Reference

### Environment Variables

```bash
# Required
BOT_TOKEN=123456789:ABC...          # From BotFather
VT_API_KEY=abcdef1234...            # From VirusTotal

# Required for group restriction
ALLOWED_GROUP_IDS=-1001234567890,-1009876543210

# Optional tuning
VT_MALICIOUS_THRESHOLD=3            # Default: 3 engines = threat
MAX_FILE_SIZE_MB=32                 # Default: 32 MB
```

### Customizing the URL Whitelist

Edit `TRUSTED_DOMAINS` in `api/webhook.py`:

```python
URL_WHITELIST: set[str] = {
    "google.com",
    "github.com",
    "yourcompany.com",       # ← add your domains
    "intranet.corp.local",   # ← internal domains
}

TRUSTED_SUFFIXES: tuple = (
    ".gov",
    ".edu",
    ".yourcompany.com",      # ← trust all subdomains
)
```

**How whitelisting works:**

1. Bot receives a message with a URL
2. Domain is extracted: `https://evil.example.com/malware` → `evil.example.com`
3. Domain checked against `URL_WHITELIST` (exact match)
4. Domain checked against `TRUSTED_SUFFIXES` (suffix match)
5. If any match: **skip scanning** (no API call made)
6. If no match: **scan with VirusTotal**

---

## Alert Message Format

When a threat is detected and the message is deleted:

```
🚨 Threat Detection

👤 User: @username
🚩 Flag: evil-domain.com  (or filename.exe)
🔴 Detections: 47 security engines flagged this content
⚡ Action: Message Deleted
```

Full URLs are **never** shown — only the domain name or filename.

---

## File Scanning Rules

### Scanned (Dangerous Extensions)
`.exe` `.scr` `.bat` `.cmd` `.js` `.vbs` `.ps1` `.msi` `.jar` `.com` `.pif` `.dll` `.hta` `.wsf` `.reg`

### Skipped (Safe Extensions)
`.jpg` `.jpeg` `.png` `.gif` `.webp` `.bmp` `.pdf` `.docx` `.xlsx` `.pptx` `.txt` `.csv` `.mp3` `.mp4` `.zip`

### Skipped (Unknown Extensions)
Any extension not in either list is ignored to avoid unnecessary API calls.

---

## Security Best Practices

| Practice | Implementation |
|----------|---------------|
| No hardcoded secrets | All secrets via environment variables |
| Group allowlist | `ALLOWED_GROUP_IDS` — ignores all other groups |
| Private chat block | Private messages are silently ignored |
| File size limit | Configurable `MAX_FILE_SIZE_MB` (default 32 MB) |
| Extension filtering | Only dangerous file types are scanned |
| URL whitelisting | Trusted domains skip VirusTotal entirely |
| API quota protection | In-memory cache (1h TTL) + hash dedup |
| Rate limit handling | Returns `None` on 429; does not crash |
| Telegram retry safety | Always returns HTTP 200 to Telegram |
| SHA-256 dedup | Known files checked by hash before re-uploading |

---

## Testing Checklist

- [ ] Bot responds to health check: `GET /api/webhook` → 200
- [ ] Webhook registered: `getWebhookInfo` shows your URL
- [ ] Bot is admin in test group
- [ ] Test group ID is in `ALLOWED_GROUP_IDS`
- [ ] Bot ignores DMs (send it a private message — should be silent)
- [ ] Bot ignores unknown groups (add to random group — should be silent)
- [ ] Send a safe URL (e.g. google.com) → no action, check logs
- [ ] Send a known safe file (.jpg) → no action
- [ ] Send a safe `.exe` (e.g. a clean file) → check VirusTotal result in logs
- [ ] Use VirusTotal's test hash `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` (EICAR test file) — should trigger deletion

---

## Troubleshooting

### Bot not responding
- Check Vercel function logs (Vercel dashboard → Deployments → Functions)
- Verify webhook: `getWebhookInfo` → check `last_error_message`
- Confirm `BOT_TOKEN` is set correctly in Vercel env vars

### "Unauthorized" errors
- Bot must be **admin** with "Delete messages" permission in the group

### VirusTotal 429 errors
- Free tier allows 4 requests/minute
- URL whitelist reduces calls significantly
- Cache prevents re-scanning same content
- Consider upgrading VirusTotal plan for busy groups

### Bot scanning wrong groups / all groups
- Set `ALLOWED_GROUP_IDS` environment variable
- Format: `-1001234567890,-1009876543210` (negative IDs for groups)

### File not being scanned
- Check the file extension is in `DANGEROUS_EXTENSIONS`
- Check file size is under `MAX_FILE_SIZE_MB`
- Check Vercel function timeout (set to 60s in `vercel.json`)

### Webhook returning errors
- Ensure Vercel URL is HTTPS (required by Telegram)
- Telegram requires a valid SSL certificate (Vercel provides this automatically)

---

## VirusTotal API Quota Management

| Tier | Requests/min | Requests/day | File size |
|------|-------------|-------------|-----------|
| Free | 4 | 500 | 32 MB |
| Premium | 1000+ | Unlimited | 650 MB |

**Quota-saving strategies implemented:**
1. URL whitelist (most trusted domains never hit VT)
2. Extension filtering (only dangerous files scanned)
3. SHA-256 hash dedup (known files not re-uploaded)
4. In-memory result cache (1-hour TTL)

---
