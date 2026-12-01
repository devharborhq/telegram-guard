"""Telegram Guard: an anti-spam and safety bot for a single Telegram group.

Fail-closed design: the group uses "join requests" and members cannot post files to the group
directly (a Telegram group setting). If the bot is offline, requests simply wait and no files get
in; everything resumes when the bot comes back.

What it does:
  - Join requests: when a request arrives the bot sends a picture check in private and approves
    those who pass. Old requests that arrived while the bot was offline are approved and, if the
    in-group check is enabled, tested inside the group.
  - Private file submission: a member sends a file to the bot in private, the bot scans it and
    posts it to the group if it is clean.
  - Join check (CAPTCHA, optional in-group variant): newcomers who don't solve a simple picture
    match in time are removed.
  - CAS blacklist: known spammers are banned as soon as they join.
  - Raid protection: many joins in a short time temporarily lock the group.
  - Flood protection: members who post too fast are temporarily muted.
  - New-member restriction: no links or files during the first 24 hours.
  - Link scanning: shortened links are removed; other links are checked on VirusTotal.
  - File scanning: executables are removed outright, everything else is scanned on VirusTotal;
    if clean, the bot reposts the file with a "scanned" note.
  - Learning filter: a small Naive Bayes classifier, taught by the admins with /spam and with
    "spam / not spam" buttons in the log channel, catches spam the fixed rules miss.
  - Evasion checks: duplicate messages, reaction spam, letter-spaced words and words that mix
    Latin with lookalike Cyrillic/Greek letters; trusted ("approved") members skip the
    false-positive-prone text checks.
  - Dry-run mode ("dry_run": true): the bot only reports what it would have done.
  - Optional /param command: ArduPilot parameter lookup for drone and autopilot groups.
  - Every action is written to a private admin log channel.

Run:     python guard.py
Config:  config.json (secret; see config.example.json)
Data:    guard.db, events.jsonl, heartbeat.json and the logs go to the folder named by the
         GUARD_DATA_DIR environment variable or the "data_dir" config key (default: this folder)
"""
from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import html
import io
import json
import logging
import math
import os
import random
import re
import sqlite3
import sys
import time
import unicodedata
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx

import ardupilot_params
from telegram import (
    ChatMember,
    ChatPermissions,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InputMediaPhoto,
    Message,
    MessageEntity,
    Update,
)
from telegram.constants import ParseMode
from telegram.error import BadRequest, NetworkError, TelegramError, TimedOut
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    ChatJoinRequestHandler,
    ChatMemberHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    MessageReactionHandler,
    TypeHandler,
    filters,
)

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
# Every file the bot writes at runtime lives in DATA_DIR (see set_data_dir). The environment
# variable is read here already so the log file lands in the right place from the start.
DATA_DIR_ENV = "GUARD_DATA_DIR"
DATA_DIR = Path(os.environ[DATA_DIR_ENV]).expanduser().resolve() if os.environ.get(DATA_DIR_ENV) else BASE_DIR
DB_PATH = DATA_DIR / "guard.db"
EVENTS_PATH = DATA_DIR / "events.jsonl"
HEARTBEAT_PATH = DATA_DIR / "heartbeat.json"

# --- Tunable thresholds --------------------------------------------------------
# Visible in-group join check (picture match) for members who joined without the private check.
# Off by default: in practice a visible test also turned away real people who missed it. While it is
# off, the blacklist, impersonation and raid checks and the 24-hour link/file ban still apply.
# If spam grows, set "group_captcha": true in config.json and keep "join requests" enabled.
GROUP_CAPTCHA = False
WELCOME_DELAY = 180           # newcomers are collected for 3 minutes and greeted in one message
CAPTCHA_TIMEOUT = 300         # in-group check timeout (seconds)
DM_CAPTCHA_TIMEOUT = 600      # private check: 10 minutes (people often don't notice the bot's message right away)
DM_REMINDER_DELAY = 150       # remind after 2.5 minutes without an answer (Telegram only allows messaging during the first 5 minutes)
NEW_MEMBER_PERIOD = 24 * 3600  # new-member restriction (seconds)
RAID_JOINS = 10               # this many joins...
RAID_WINDOW = 60              # ...within this many seconds counts as a raid
RAID_LOCK = 10 * 60           # how long the group stays locked during a raid
FLOOD_MESSAGES = 5            # this many messages...
FLOOD_WINDOW = 10             # ...within this many seconds counts as flooding
FLOOD_MUTE = 10 * 60
VT_MALICIOUS_THRESHOLD = 2    # treat as malicious if at least this many engines say so
VT_MIN_ENGINES = 20           # to call something "clean", at least this many engines must actually have scanned it
VT_INTERVAL = 16              # free VirusTotal tier: 4 requests per minute
MAX_FILE_SIZE = 20 * 1024 * 1024  # Bot API download limit
NOTICE_TTL = 20               # seconds before warnings posted in the group are deleted

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe", ".wsf", ".wsh",
    ".hta", ".lnk", ".msi", ".msix", ".msp", ".jar", ".apk", ".xapk", ".dll", ".sys",
    ".ps1", ".psm1", ".reg", ".iso", ".img", ".vhd", ".vhdx", ".cpl", ".chm", ".appx",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "v.gd", "lnkd.in", "t.ly",
    "bl.ink", "short.io", "clck.ru", "qr.ae", "adf.ly", "shorte.st", "linktr.ee",
}


def _log_file_handler() -> logging.Handler:
    """Only the real bot process (guard.py run directly) gets a rotating log file: a new file every
    night, files older than 14 days are deleted. Scripts that import this module (such as tests)
    get a plain file handler so they don't lock or rotate the bot's own log."""
    if Path(sys.argv[0]).resolve() == Path(__file__).resolve():
        from logging.handlers import TimedRotatingFileHandler
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        return TimedRotatingFileHandler(DATA_DIR / "guard.log", when="midnight", backupCount=14, encoding="utf-8",
                                        delay=True)
    return logging.FileHandler(BASE_DIR / "guard_test.log", encoding="utf-8")


logging.basicConfig(
    format="%(asctime)s %(levelname)s %(message)s",
    level=logging.INFO,
    # When run in the background without a console there is no stdout; then log to the file only.
    handlers=([logging.StreamHandler(sys.stdout)] if sys.stdout else []) + [_log_file_handler()],
)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("guard")


def resolve_data_dir(cfg: dict) -> Path:
    """Where runtime files go: GUARD_DATA_DIR (set by the Docker image), else the "data_dir"
    config key, else the folder guard.py is in (so existing installations are unchanged).
    A relative path is taken relative to guard.py's folder."""
    raw = os.environ.get(DATA_DIR_ENV) or cfg.get("data_dir")
    if not raw:
        return BASE_DIR
    path = Path(raw).expanduser()
    return (path if path.is_absolute() else BASE_DIR / path).resolve()


def set_data_dir(path: Path) -> None:
    """Points every runtime file (database, event log, heartbeat, guard.log) at `path`."""
    global DATA_DIR, DB_PATH, EVENTS_PATH, HEARTBEAT_PATH
    path.mkdir(parents=True, exist_ok=True)
    if path == DATA_DIR:
        return
    DATA_DIR, DB_PATH, EVENTS_PATH, HEARTBEAT_PATH = (
        path, path / "guard.db", path / "events.jsonl", path / "heartbeat.json")
    root = logging.getLogger()
    for handler in list(root.handlers):  # move the bot's own log file (not the test log) along
        if isinstance(handler, logging.FileHandler) and Path(handler.baseFilename).name == "guard.log":
            root.removeHandler(handler)
            handler.close()
            moved = _log_file_handler()
            moved.setFormatter(handler.formatter)
            root.addHandler(moved)


# --- Helpers (testable without Telegram) ----------------------------------------
def _opt_int(data: dict, key: str) -> int | None:
    value = str(data.get(key, "")).strip()
    return int(value) if value else None


def _opt_str(data: dict, key: str) -> str | None:
    return str(data.get(key, "") or "").strip() or None


def _int_setting(data: dict, key: str, default: int, minimum: int = 0) -> int:
    """A whole-number setting; empty = default. Exits with a clear message if it is invalid."""
    value = str(data.get(key, "")).strip()
    try:
        number = int(value) if value else default
    except ValueError:
        number = minimum - 1
    if number < minimum:
        sys.exit(f"ERROR: {key} in config.json must be a whole number of at least {minimum}")
    return number


def load_config(path: Path = CONFIG_PATH) -> dict:
    if not path.exists():
        sys.exit(f"ERROR: {path.name} not found. Copy config.example.json to config.json and fill it in.")
    data = json.loads(path.read_text(encoding="utf-8-sig"), strict=False)

    def filled(k: str) -> bool:
        return bool(str(data.get(k, "")).strip()) and not str(data[k]).startswith("YOUR_")

    required = ["bot_token", "group_id", "log_channel_id"]
    missing = [k for k in required if not filled(k)]
    if missing:
        sys.exit("ERROR: these fields in config.json are not filled in: " + ", ".join(missing))
    try:
        threshold = float(str(data.get("classifier_threshold", "")).strip() or CLASSIFIER_THRESHOLD)
    except ValueError:
        threshold = -1.0
    if not 0.5 < threshold <= 1.0:
        sys.exit("ERROR: classifier_threshold in config.json must be a number above 0.5 and at most 1.0")
    duplicates_limit = _int_setting(data, "duplicates_limit", DUPLICATES_LIMIT)
    if duplicates_limit == 1:  # 1 would treat every message as its own duplicate
        sys.exit("ERROR: duplicates_limit in config.json must be 0 (off) or at least 2")
    return {
        "bot_token": str(data["bot_token"]).strip(),
        "group_id": int(str(data["group_id"]).strip()),
        "log_channel_id": int(str(data["log_channel_id"]).strip()),
        # Without a key: files are blocked without scanning and links are not scanned.
        "virustotal_api_key": str(data["virustotal_api_key"]).strip() if filled("virustotal_api_key") else None,
        # Shown in member-facing texts; its simplified form is also used for impersonation checks.
        "community_name": _opt_str(data, "community_name"),
        "group_username": (_opt_str(data, "group_username") or "").lstrip("@") or None,
        "bot_username": (_opt_str(data, "bot_username") or "").lstrip("@") or None,
        "rules_link": _opt_str(data, "rules_link"),
        "rules_summary": [str(x) for x in data.get("rules_summary", [])] or None,
        # Our own t.me paths that don't count as external invites (e.g. an announcement channel's "+..." invite code)
        "allowed_tme": [str(x).strip() for x in data.get("allowed_tme", [])],
        "intro_link": _opt_str(data, "intro_link"),
        "welcome_extra": _opt_str(data, "welcome_extra"),
        # Forum topic ids (optional; None = General)
        "resources_topic_id": _opt_int(data, "resources_topic_id"),
        "projects_topic_id": _opt_int(data, "projects_topic_id"),
        "offtopic_topic_id": _opt_int(data, "offtopic_topic_id"),
        # Optional features
        "group_captcha": bool(data.get("group_captcha", GROUP_CAPTCHA)),
        "heartbeat": bool(data.get("heartbeat", True)),
        "weekly_release_digest": bool(data.get("weekly_release_digest", True)),
        "dependency_check": bool(data.get("dependency_check", True)),
        "conversation_starters": bool(data.get("conversation_starters", True)),
        "emoji_font": _opt_str(data, "emoji_font"),
        "digest_logo": _opt_str(data, "digest_logo"),
        "learning_filter": bool(data.get("learning_filter", True)),
        # /param: ArduPilot parameter lookup for drone/autopilot communities
        "ardupilot_params": bool(data.get("ardupilot_params", False)),
        "classifier_threshold": threshold,
        # Report what would have happened instead of deleting, banning, muting or declining anything
        "dry_run": bool(data.get("dry_run", False)),
        # Folder for guard.db, events.jsonl, heartbeat.json and the logs (None = next to guard.py)
        "data_dir": _opt_str(data, "data_dir"),
        # Behaviour and evasion checks (0 turns a count-based check off)
        "approve_after": _int_setting(data, "approve_after", APPROVE_AFTER),
        "duplicates_limit": duplicates_limit,
        "duplicates_window": _int_setting(data, "duplicates_window", DUPLICATES_WINDOW, minimum=1),
        "reactions_limit": _int_setting(data, "reactions_limit", REACTIONS_LIMIT),
        "reactions_window": _int_setting(data, "reactions_window", REACTIONS_WINDOW, minimum=1),
        "short_probe_limit": _int_setting(data, "short_probe_limit", SHORT_PROBE_LIMIT),
        "letter_spacing_check": bool(data.get("letter_spacing_check", True)),
        "mixed_script_check": bool(data.get("mixed_script_check", True)),
    }


def extract_links(message: Message) -> list[str]:
    links: list[str] = []
    for text, entities in ((message.text, message.entities), (message.caption, message.caption_entities)):
        if not text or not entities:
            continue
        for e in entities:
            if e.type == MessageEntity.URL:
                links.append(message.parse_entity(e) if text is message.text else message.parse_caption_entity(e))
            elif e.type == MessageEntity.TEXT_LINK and e.url:
                links.append(e.url)
    # Links in inline buttons (button-based scam messages sent via bots)
    if message.reply_markup and getattr(message.reply_markup, "inline_keyboard", None):
        for row in message.reply_markup.inline_keyboard:
            for button in row:
                if button.url:
                    links.append(button.url)
    return links


# --- Current spam / scam signals -------------------------------------------------
# Scanning is skipped for well-known developer sites (saves VirusTotal quota).
# Subdomains count as trusted too, but domains where anyone can host content
# (github.io, pages.dev, vercel.app ...) are deliberately NOT on this list.
TRUSTED_DOMAINS = {
    "github.com", "gist.github.com", "gitlab.com", "bitbucket.org", "stackoverflow.com",
    "stackexchange.com", "superuser.com", "serverfault.com", "python.org", "pypi.org",
    "npmjs.com", "nodejs.org", "developer.mozilla.org", "mozilla.org", "rust-lang.org",
    "crates.io", "go.dev", "golang.org", "kotlinlang.org", "oracle.com", "java.com",
    "learn.microsoft.com", "microsoft.com", "visualstudio.com", "apple.com", "android.com",
    "developer.android.com", "kernel.org", "debian.org", "ubuntu.com", "archlinux.org",
    "docker.com", "kubernetes.io", "wikipedia.org", "w3.org", "youtube.com", "youtu.be",
    "medium.com", "dev.to", "hackernews.com", "news.ycombinator.com", "arxiv.org",
    "readthedocs.io", "readthedocs.org", "jetbrains.com", "postgresql.org", "mysql.com",
    "sqlite.org", "nginx.org", "apache.org", "cloudflare.com", "aws.amazon.com",
    "cloud.google.com", "developers.google.com", "google.com", "huggingface.co", "kaggle.com",
    "leetcode.com", "codeforces.com", "freecodecamp.org", "w3schools.com", "geeksforgeeks.org",
}
# Cheap TLDs often seen in abuse (they only raise suspicion together with a lure keyword)
SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "gift", "icu", "buzz", "rest", "cfd", "sbs", "cyou", "monster",
    "lol", "quest", "bond", "zip", "mov", "country", "kim", "work", "loan", "tk", "ml", "ga", "cf", "gq",
}
# Brand/theme words scammers imitate (suspicious when they appear in a domain name).
# The community's own name is added at runtime (see suspicious_domain_reason's `brand`).
LURE_KEYWORDS = (
    "telegram", "tgram", "teleqram", "premium", "airdrop", "giveaway", "claim", "wallet",
    "metamask", "trustwallet", "binance", "coinbase", "bybit", "okx", "usdt", "nft", "steam",
    "discord-nitro", "nitro", "verify", "support-", "recovery",
)
# Brands whose mere presence in a domain name is enough (no suspicious TLD needed)
IMPERSONATED_BRANDS = ("telegram", "tgram", "teleqram", "metamask", "trustwallet", "binance", "coinbase")
# Scam texts without links: (pattern, points). The message is deleted when the total reaches the threshold.
SPAM_PATTERNS = [
    (r"\b(dm|inbox|pm)\s+me\b", 1),
    (r"\b(text|contact|write)\s+me\s+(on|via|at)\s+(whats\s?app|telegram|signal|wechat)\b", 2),
    (r"\bwhats\s?app\b.{0,20}\+?\d[\d\s-]{7,}", 3),
    (r"\b(earn|make|making|earning)\s+\$?\d[\d,.]*\s*(k|usd|\$|dollars?)?\s*(daily|weekly|per\s+(day|week)|a\s+day)\b", 3),
    (r"\b(passive\s+income|financial\s+freedom|get\s+rich|easy\s+money)\b", 2),
    (r"\b(crypto|forex|binary\s+options?|trading)\s+(signals?|mentor|expert|account\s+manager|investment)\b", 3),
    # "returns" is deliberately missing so code sentences like "the function returns ..." don't match
    (r"\b(invest|investment|deposit)\b.{0,40}\b(profits?|roi|guaranteed)\b", 3),
    (r"\b(double|triple)\s+your\s+(money|crypto|btc|investment)\b", 3),
    (r"\b(free|claim)\s+(usdt|btc|eth|crypto|airdrop|telegram\s+premium|nitro)\b", 3),
    (r"\b(recovery\s+(expert|agent|specialist)|recover\s+(your\s+)?(scammed|lost)\s+funds?)\b", 3),
    (r"\b(hack|hacked|hacking)\s+(any\s+)?(account|whatsapp|instagram|facebook|phone)\b", 3),
    (r"\b(join|check)\s+(my|our)\s+(channel|group)\b", 1),
    (r"\b(limited\s+(spots?|offer)|act\s+now|hurry\s+up|100%\s+(legit|guaranteed))\b", 1),
    (r"\b(sugar\s+(daddy|mommy)|hot\s+(girls?|singles?)|onlyfans|18\+)\b", 3),
]
SPAM_THRESHOLD = 3          # messages at or above this score are deleted
SPAM_THRESHOLD_NEW = 2      # stricter for new members
MASS_MENTION_LIMIT = 5      # more @mentions than this = mass-mention spam
NEW_DOMAIN_DAYS = 14        # links to domains registered fewer days ago than this are deleted
VIOLATIONS_BEFORE_BAN = 3   # this many deleted messages within 24 hours = ban
CAPTCHA_MIN_SECONDS = 1.5   # answers faster than this = bot (a human can't look that fast)
WARN_LIMIT = 3              # this many warnings = automatic mute
WARN_EXPIRY = 30 * 86400    # warnings stay valid for 30 days
WARN_MUTE = 86400           # mute for 24 hours after reaching the limit
# Behaviour and evasion checks (defaults; most can be changed in config.json)
APPROVE_AFTER = 5           # clean messages after which a member is "approved" (0 = never automatically)
CLEAN_MIN_LENGTH = 15       # shorter messages don't count as clean, and count as "short" for probing
DUPLICATES_LIMIT = 3        # the same text this many times...
DUPLICATES_WINDOW = 3600    # ...within this many seconds: the repeats are deleted
REACTIONS_LIMIT = 10        # more reactions than this...
REACTIONS_WINDOW = 3600     # ...within this many seconds, from someone who never posted = bot
SHORT_PROBE_LIMIT = 4       # more short messages than this in the first 24 hours: admins are told
SPACED_LETTERS_MIN = 6      # this many single letters in a row ("f r e e m o") = evasion


def parse_duration(text: str | None, default: int = 3600) -> int | None:
    """'30m', '2h', '1d', '1w' -> seconds. Empty -> default, unparseable -> None."""
    if not text:
        return default
    m = re.fullmatch(r"(\d{1,4})\s*([mhdw])", text.strip().lower())
    if not m:
        return None
    return int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]


def format_duration(seconds: int) -> str:
    for unit, name in ((604800, "week"), (86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= unit and seconds % unit == 0:
            n = seconds // unit
            return f"{n} {name}{'s' if n > 1 else ''}"
    return f"{seconds // 60} minutes"

# Admin/support impersonation: non-admin accounts whose name contains these words.
# Words are matched as whole words ("Stafford" is not "staff"); substrings are matched anywhere.
# The community's own name is added as a substring at runtime (see is_impersonation's `brand`).
IMPERSONATION_WORDS = {"admin", "admins", "administrator", "moderator", "moderators", "support",
                       "official", "helpdesk", "staff"}
IMPERSONATION_SUBSTRINGS = ("customerservice", "customercare", "supportteam", "adminteam")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l"})
MIN_BRAND_LENGTH = 3        # a shorter community keyword would match far too many names


# --- Lookalike letters (homoglyphs) ------------------------------------------------
# Cyrillic and Greek letters that look like Latin ones. Spammers swap them into English words
# ("free" spelled with a Cyrillic "e") so word filters miss the word. Written as escapes on
# purpose: in the source they would look exactly like Latin letters.
HOMOGLYPHS = {
    # Cyrillic lowercase: a e o p c y x i j s d q w h l
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u051b": "q",
    "\u051d": "w", "\u04bb": "h", "\u04cf": "l",
    # Cyrillic uppercase: A B E K M H O P C T X Y S I J Q W
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u051a": "Q", "\u051c": "W",
    # Greek lowercase: o a e p i k v u x
    "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03c1": "p", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03c5": "u", "\u03c7": "x",
    # Greek uppercase: A B E Z H I K M N O P T Y X
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X",
    # Latin "script g" (IPA), used in place of a plain g
    "\u0261": "g",
}
_HOMOGLYPH_TABLE = str.maketrans(HOMOGLYPHS)
_WORD = re.compile(r"[^\W\d_]+")


def _script(ch: str) -> str:
    """'latin', 'cyrillic', 'greek' or 'other' for a letter (rough Unicode block check)."""
    o = ord(ch)
    if 0x0400 <= o <= 0x052F:
        return "cyrillic"
    if 0x0370 <= o <= 0x03FF:
        return "greek"
    if ch.isascii() or 0x00C0 <= o <= 0x024F or 0x1E00 <= o <= 0x1EFF or o == 0x0261:
        return "latin"
    return "other"


def _native_word(word: str) -> bool:
    """A real Cyrillic/Greek word: it has at least one Cyrillic/Greek letter without a Latin lookalike."""
    return any(_script(c) in ("cyrillic", "greek") and c not in HOMOGLYPHS for c in word)


def _lookalike_mix(word: str) -> bool:
    """Latin letters mixed with Cyrillic/Greek letters that are all Latin lookalikes ("fr" + Cyrillic "ee")."""
    foreign = [c for c in word if _script(c) in ("cyrillic", "greek")]
    return bool(foreign) and any(_script(c) == "latin" for c in word) and all(c in HOMOGLYPHS for c in foreign)


def fold_homoglyphs(text: str | None) -> str:
    """Maps Cyrillic/Greek lookalike letters to Latin without damaging real Cyrillic or Greek text.
    In a message that contains a real Cyrillic/Greek word (Russian, Ukrainian, Greek ...), only
    words that mix Latin letters with lookalikes are changed; in a message without one, every
    lookalike is a disguise and is mapped."""
    text = text or ""
    if not any(c in HOMOGLYPHS for c in text):
        return text
    if not any(_native_word(w) for w in _WORD.findall(text)):
        return text.translate(_HOMOGLYPH_TABLE)
    return _WORD.sub(lambda m: m.group(0).translate(_HOMOGLYPH_TABLE) if _lookalike_mix(m.group(0))
                     else m.group(0), text)


def mixed_script_words(text: str | None) -> list[str]:
    """Words that hide lookalike Cyrillic/Greek letters among Latin ones ("free" with a Cyrillic
    "e"), a filter-evasion trick. A fully Cyrillic or Greek message and a sentence with separate Latin and Cyrillic words
    are not flagged, and neither is anything in a message that also has a real Cyrillic/Greek word
    (for example a Ukrainian member typing a Latin "i" inside a Cyrillic word)."""
    words = _WORD.findall(text or "")
    if any(_native_word(w) for w in words):
        return []
    return [w for w in words if len(w) >= 2 and _lookalike_mix(w)]


# Single letters separated by spaces or dots: "f r e e  m o n e y", "D M  m e", "f.r.e.e"
_SPACED_RUN = re.compile(r"(?<!\w)[^\W\d_](?:[ .\u00a0]{1,3}[^\W\d_](?!\w))+")
_SPACED_WORD = re.compile(r"(?<!\w)[^\W\d_](?:[ .][^\W\d_](?!\w))+")


def spaced_letter_run(text: str | None, minimum: int = SPACED_LETTERS_MIN) -> str | None:
    """The letters of the first run of at least `minimum` single letters in a row, else None."""
    for m in _SPACED_RUN.finditer(text or ""):
        letters = re.sub(r"\W", "", m.group(0))
        if len(letters) >= minimum:
            return letters
    return None


def join_spaced_letters(text: str | None) -> str:
    """Joins letter-spaced words back together for the text rules: a single space or dot joins
    letters, a wider gap separates words ("D M  m e" -> "DM  me", "f r e e  m o n e y" -> "free  money")."""
    return _SPACED_WORD.sub(lambda m: re.sub(r"[ .]", "", m.group(0)), text or "")


def duplicate_key(text: str | None) -> str | None:
    """The normalized form two messages share when they are "the same text" (case, spacing,
    punctuation and lookalike letters don't matter); None for texts too short to compare."""
    norm = join_spaced_letters(fold_homoglyphs(unicodedata.normalize("NFKC", text or ""))).lower()
    norm = " ".join(re.findall(r"\w+", norm))
    return norm if len(norm) >= CLEAN_MIN_LENGTH else None


def is_short_message(text: str | None) -> bool:
    """Short text, or media without a caption (used to spot accounts probing the filters)."""
    return len((text or "").strip()) < CLEAN_MIN_LENGTH


def should_approve(clean_count: int, approve_after: int, new: bool) -> bool:
    """Enough clean messages, and past the first 24 hours (so a fresh bot can't farm its way in)."""
    return approve_after > 0 and clean_count >= approve_after and not new


def _reaction_key(reaction) -> tuple:
    return reaction.type, getattr(reaction, "emoji", None) or getattr(reaction, "custom_emoji_id", None)


def added_reactions(old, new) -> int:
    """How many reactions one MessageReactionUpdated adds (removing a reaction adds nothing)."""
    before = {_reaction_key(r) for r in old or ()}
    return sum(1 for r in new or () if _reaction_key(r) not in before)


class SlidingCounter:
    """Counts events per key within a sliding time window (in memory)."""

    def __init__(self, window: float):
        self.window = window
        self.events: dict = defaultdict(deque)

    def add(self, key, now: float, n: int = 1) -> int:
        """Records n events at `now`; returns how many events `key` has within the window."""
        if len(self.events) > 10000:  # forget keys that have gone quiet
            for k in [k for k, q in self.events.items() if not q or now - q[-1] > self.window]:
                del self.events[k]
        q = self.events[key]
        q.extend([now] * n)
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q)

    def clear(self, key) -> None:
        self.events.pop(key, None)


class DuplicateTracker:
    """Remembers recent message texts per user and finds the repeats to delete."""

    def __init__(self, limit: int, window: float):
        self.limit = limit
        self.window = window
        self.seen: dict[tuple[int, str], list[list]] = {}

    def add(self, user_id: int, key: str | None, message_id: int, now: float) -> list[int]:
        """Records a message. Once the same text reaches `limit` copies within the window, returns
        the message ids to delete: every copy except the first, each id only once."""
        if not self.limit or key is None:
            return []
        if len(self.seen) > 10000:
            self.seen = {k: v for k, v in self.seen.items() if v and now - v[-1][0] <= self.window}
        entries = [e for e in self.seen.get((user_id, key), []) if now - e[0] <= self.window]
        entries.append([now, message_id, False])  # [time, message id, already deleted]
        self.seen[(user_id, key)] = entries
        if len(entries) < self.limit:
            return []
        doomed = [e for e in entries[1:] if not e[2]]
        for e in doomed:
            e[2] = True
        return [e[1] for e in doomed]


def _ascii(text: str) -> str:
    return unicodedata.normalize("NFKD", fold_homoglyphs(text)).encode("ascii", "ignore").decode()


def normalize_name(text: str) -> str:
    """For impersonation checks: lowercase, undo 'leet' spelling, drop non-letters (My_C0mmun1ty -> mycommunity)."""
    return re.sub(r"[^a-z]", "", _ascii(text).lower().translate(_LEET))


def brand_keyword(community_name: str | None) -> str | None:
    """The community name reduced to the form used in impersonation/lookalike checks."""
    keyword = normalize_name(community_name or "")
    return keyword if len(keyword) >= MIN_BRAND_LENGTH else None


# Typical display names and usernames of dating/adult/scam spam accounts.
# Kept narrow enough not to catch normal developer names.
SPAM_NAME_PATTERN = re.compile(
    r"fun\s*to\s*be\s*with|sexy|horny|naughty|lonely|hot\s*(girl|babe|lady|wife)|sugar\s*(daddy|baby|mommy)|"
    r"dating|onlyfans|18\s*\+|xxx|escort|nude|cam\s*girl|"
    r"crypto\s*(signal|profit|mentor)|forex|investment\s*manager|binary\s*option|airdrop|giveaway",
    re.IGNORECASE)


def is_spam_name(*names: str | None) -> bool:
    for name in names:
        if name and SPAM_NAME_PATTERN.search(re.sub(r"[_\.\-]", " ", _ascii(name))):
            return True
    return False


def is_impersonation(*names: str | None, brand: str | None = None) -> bool:
    words: set[str] = set()
    for name in names:
        if not name:
            continue
        split = re.sub(r"([a-z])([A-Z])", r"\1 \2", _ascii(name))  # MyGroupSupport -> My Group Support
        words |= set(re.split(r"[^a-z]+", split.lower().translate(_LEET)))
    if words & IMPERSONATION_WORDS:
        return True
    joined = normalize_name(" ".join(n for n in names if n))
    substrings = IMPERSONATION_SUBSTRINGS + ((brand,) if brand else ())
    return any(k in joined for k in substrings)


def spam_score(text: str | None) -> int:
    if not text:
        return 0
    lower = fold_homoglyphs(unicodedata.normalize("NFKC", text)).lower()
    return sum(p for pattern, p in SPAM_PATTERNS if re.search(pattern, lower))


# --- Learning spam filter (Naive Bayes, taught by the admins) ----------------------
CLASSIFIER_MIN_SAMPLES = 5      # the filter stays inactive until it has this many samples of each class
CLASSIFIER_MIN_LENGTH = 20      # shorter messages are not classified (too little to go on)
CLASSIFIER_THRESHOLD = 0.95     # messages at or above this spam probability are deleted
CLASSIFIER_THRESHOLD_NEW = 0.90  # stricter for new members (a custom threshold is lowered by the same 0.05)
SAMPLES_DIR = BASE_DIR / "samples"
SAMPLE_LABELS = ("spam", "ham")

_CLS_URL = re.compile(r"(?:https?://|www\.)\S+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}/\S*", re.IGNORECASE)
_CLS_TOKEN = re.compile(r"@\w{2,}|\d+(?:[.,:]\d+)*|[^\W\d_]+(?:['’][^\W\d_]+)*|[^\w\s]")


def _piece_tokens(piece: str) -> list[str]:
    tokens: list[str] = []
    letters: list[str] = []  # run of single letters ("F R E E" -> "free")

    def flush() -> None:
        if len(letters) >= 3:
            tokens.append("".join(letters))
        else:
            tokens.extend(letters)
        letters.clear()

    for t in _CLS_TOKEN.findall(piece):
        if len(t) == 1 and t.isalpha():
            letters.append(t)
            continue
        flush()
        if t[0] == "@":
            tokens.append("<mention>")
        elif t[0].isdigit():
            tokens.append("<num>")
        elif t[0].isalpha():
            tokens.append(t)
        elif t == "%" or unicodedata.category(t) in ("So", "Sc"):  # emoji, symbols, currency signs
            tokens.append(t)
    flush()
    return tokens


def tokenize(text: str | None) -> list[str]:
    """Normalized word unigrams plus adjacent bigrams: NFKC + lowercase, links -> <url>,
    numbers -> <num>, @handles -> <mention>; emoji and currency signs are kept as tokens."""
    text = fold_homoglyphs(unicodedata.normalize("NFKC", text or "")).lower()
    words: list[str] = []
    pos = 0
    for m in _CLS_URL.finditer(text):
        words += _piece_tokens(text[pos:m.start()]) + ["<url>"]
        pos = m.end()
    words += _piece_tokens(text[pos:])
    return words + [f"{a} {b}" for a, b in zip(words, words[1:])]


class SpamClassifier:
    """Multinomial Naive Bayes with Laplace smoothing, computed in log space.

    Each token counts once per sample ("binarized" multinomial NB, which works better on short
    chat messages). Class priors are uniform, so a pile of spam samples alone doesn't make normal
    messages look like spam. Tokens never seen in training are ignored."""

    def __init__(self, min_samples: int = CLASSIFIER_MIN_SAMPLES, min_length: int = CLASSIFIER_MIN_LENGTH):
        self.min_samples = min_samples
        self.min_length = min_length
        self.rebuild([])

    def rebuild(self, samples) -> None:
        """Starts over from an iterable of (text, label) pairs."""
        self.tokens: dict[str, Counter] = {label: Counter() for label in SAMPLE_LABELS}
        self.totals = {label: 0 for label in SAMPLE_LABELS}
        self.docs = {label: 0 for label in SAMPLE_LABELS}
        self.vocabulary: Counter = Counter()
        for text, label in samples:
            self.train(text, label)

    def _update(self, text: str, label: str, sign: int) -> None:
        if label not in SAMPLE_LABELS:
            raise ValueError(f"unknown label: {label}")
        counts = self.tokens[label]
        for t in set(tokenize(text)):
            counts[t] += sign
            self.vocabulary[t] += sign
            self.totals[label] += sign
            if counts[t] <= 0:
                del counts[t]
            if self.vocabulary[t] <= 0:
                del self.vocabulary[t]
        self.docs[label] += sign

    def train(self, text: str, label: str) -> None:
        self._update(text, label, 1)

    def forget(self, text: str, label: str) -> None:
        """Undoes an earlier train() with the same text and label."""
        if self.docs.get(label, 0) > 0:
            self._update(text, label, -1)

    @property
    def active(self) -> bool:
        return all(self.docs[label] >= self.min_samples for label in SAMPLE_LABELS)

    def spam_probability(self, text: str | None) -> float | None:
        """0..1, or None while the filter is inactive or the text is too short."""
        if not self.active or len((text or "").strip()) < self.min_length:
            return None
        v = len(self.vocabulary)
        score = {label: 0.0 for label in SAMPLE_LABELS}
        known = 0
        for t in set(tokenize(text)):
            if t not in self.vocabulary:
                continue
            known += 1
            for label in SAMPLE_LABELS:
                score[label] += math.log((self.tokens[label][t] + 1) / (self.totals[label] + v))
        if not known:
            return 0.5
        diff = max(-700.0, min(700.0, score["ham"] - score["spam"]))
        return 1 / (1 + math.exp(diff))


_LINK_PATTERN = re.compile(r"(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s]*)?", re.IGNORECASE)


def links_in_text(text: str | None) -> list[str]:
    """Links in plain text (e.g. a bio), for places where Telegram provides no entities."""
    return _LINK_PATTERN.findall(text or "")


def registered_domain(domain: str) -> str:
    """sub.example.co.uk -> example.co.uk (rough, but good enough for an RDAP lookup)."""
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "gov", "edu", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_trusted_domain(domain: str) -> bool:
    return any(domain == t or domain.endswith("." + t) for t in TRUSTED_DOMAINS)


def is_external_invite(link: str, allowed: set[str]) -> bool:
    """Is this an invite link to another Telegram group/channel? (the most common form of ad spam)"""
    domain = domain_of(link)
    if domain not in {"t.me", "telegram.me", "telegram.dog"}:
        return False
    path = urlparse(link if "://" in link else "http://" + link).path.strip("/")
    first = path.split("/")[0].lower() if path else ""
    return bool(first) and first not in allowed


def suspicious_domain_reason(domain: str, brand: str | None = None) -> str | None:
    if is_trusted_domain(domain):
        return None
    if "xn--" in domain:
        return "domain written with lookalike characters (punycode)"
    body = domain.rsplit(".", 1)[0]
    tld = domain.rsplit(".", 1)[-1]
    lures = LURE_KEYWORDS + ((brand,) if brand else ())
    lure = next((k for k in lures if k in body), None)
    if lure and tld in SUSPICIOUS_TLDS:
        return f"imitates '{lure}' + suspicious TLD (.{tld})"
    if lure and (lure in IMPERSONATED_BRANDS or lure == brand):
        return f"domain imitating the '{lure}' brand"
    return None


# Picture-match check: the image shows one big emoji, the buttons show 4 emojis; tap the same one.
# Trivial for a human and needs no language. Simple bots can't "see" the image, so they can't
# tell which button is right (the buttons carry only emojis, no text).
CAPTCHA_EMOJIS = ["🐳", "🍎", "🚗", "🐶", "🌵", "⚽", "🎸", "🚀", "🐱", "🍕", "🌙", "🔑", "🦊", "🍌",
                  "⏰", "🐢", "🌈", "🍩", "🚲", "🐝", "🎈", "🍉", "🐧", "📷"]
# Color emoji fonts and the pixel size each one supports (bitmap emoji fonts only render at fixed sizes).
_EMOJI_SIZES = (190, 160, 137, 109)


def _emoji_font_candidates(configured: str | None) -> list[str]:
    candidates = []
    if configured:
        candidates.append(configured)
    windir = os.environ.get("WINDIR")
    if windir:
        candidates.append(str(Path(windir) / "Fonts" / "seguiemj.ttf"))
    candidates += [
        "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf",
        "/usr/share/fonts/noto/NotoColorEmoji.ttf",
        "/System/Library/Fonts/Apple Color Emoji.ttc",
    ]
    return candidates


def _emoji_font(configured: str | None = None):
    """(font, size) of the first color emoji font that loads. Raises OSError if none is found."""
    from PIL import ImageFont
    for path in _emoji_font_candidates(configured):
        if not Path(path).exists():
            continue
        for size in _EMOJI_SIZES:
            try:
                return ImageFont.truetype(path, size), size
            except OSError:
                continue
    raise OSError("No color emoji font found; set \"emoji_font\" in config.json")


def captcha_image(emoji: str, font_path: str | None = None) -> bytes:
    from PIL import Image, ImageDraw, ImageFilter
    width, height = 520, 320
    img = Image.new("RGB", (width, height), (12, 27, 51))
    d = ImageDraw.Draw(img)
    for _ in range(10):  # soft background shapes
        x, y, r = random.randint(0, width), random.randint(0, height), random.randint(20, 70)
        d.ellipse((x - r, y - r, x + r, y + r), outline=(random.randint(30, 70), random.randint(70, 130), random.randint(110, 160)), width=3)
    font, size = _emoji_font(font_path)
    # The layout is designed for a 190 px emoji on a 260 px layer; other font sizes are drawn
    # on a proportionally sized layer and scaled to 260 px.
    k = size / 190
    side = int(260 * k)
    layer = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    ImageDraw.Draw(layer).text((int(20 * k), int(10 * k)), emoji, font=font, embedded_color=True)
    if side != 260:
        layer = layer.resize((260, 260), Image.LANCZOS)
    layer = layer.rotate(random.randint(-25, 25), resample=Image.BICUBIC)
    scale = random.uniform(0.85, 1.05)
    layer = layer.resize((int(260 * scale), int(260 * scale)), Image.LANCZOS)
    img.paste(layer, (random.randint(90, 170), random.randint(15, 50)), layer)
    for _ in range(300):  # light noise (makes pixel comparison harder without bothering humans)
        d.point((random.randint(0, width - 1), random.randint(0, height - 1)), fill=(160, 200, 210))
    img = img.filter(ImageFilter.SMOOTH)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_captcha(font_path: str | None = None) -> tuple[int, list[str], bytes]:
    """(index of the correct option, 4 shuffled emojis, image)"""
    options = random.sample(CAPTCHA_EMOJIS, 4)
    answer = random.randrange(4)
    return answer, options, captcha_image(options[answer], font_path)


CAPTCHA_ATTEMPTS = 2  # a wrong tap gets one more try (with a new image)


def is_encrypted_zip(data: bytes) -> bool:
    import zipfile
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return any(info.flag_bits & 0x1 for info in z.infolist())
    except zipfile.BadZipFile:
        return False


def domain_of(link: str) -> str:
    if "://" not in link:
        link = "http://" + link
    name = (urlparse(link).hostname or "").lower()
    return name[4:] if name.startswith("www.") else name


def is_shortener(link: str) -> bool:
    return domain_of(link) in URL_SHORTENERS


def is_dangerous_file(file_name: str | None) -> bool:
    if not file_name:
        return False
    name = file_name.lower().strip()
    # also catches double extensions like "invoice.pdf.exe"
    return any(name.endswith(ext) for ext in DANGEROUS_EXTENSIONS)


async def with_retry(call, *args, attempts: int = 3, **kwargs):
    """Retries a Telegram call on network timeouts (for slow connections).

    A timeout doesn't mean the request never reached Telegram, so the same call is
    repeated with the same values (for example the same captcha).
    """
    for i in range(attempts):
        try:
            return await call(*args, **kwargs)
        except (TimedOut, NetworkError) as e:
            if isinstance(e, BadRequest) or i == attempts - 1:
                raise
            log.warning("Network error, retrying (%s/%s): %s", i + 1, attempts, e)
            await asyncio.sleep(2 * (i + 1))


def already_done(error: Exception) -> bool:
    """Telegram returns these errors when the first attempt actually succeeded before a timeout."""
    text = str(error).lower()
    return any(k in text for k in ("user_already_participant", "hide_requester_missing", "already a member"))


def user_link(user) -> str:
    name = html.escape(user.full_name or str(user.id))
    return f'<a href="tg://user?id={user.id}">{name}</a>'


# --- VirusTotal ------------------------------------------------------------------
class VirusTotal:
    """Small client that respects the free key's limit of 4 requests per minute."""

    def __init__(self, api_key: str):
        self.http = httpx.AsyncClient(
            base_url="https://www.virustotal.com/api/v3",
            headers={"x-apikey": api_key},
            timeout=60,
        )
        self.lock = asyncio.Lock()
        self.last = 0.0
        self.url_cache: dict[str, tuple[float, int]] = {}

    async def _request(self, method: str, path: str, **kw) -> httpx.Response:
        async with self.lock:
            wait = VT_INTERVAL - (time.monotonic() - self.last)
            if wait > 0:
                await asyncio.sleep(wait)
            self.last = time.monotonic()
            return await self.http.request(method, path, **kw)

    @staticmethod
    def _malicious(stats: dict) -> int:
        return int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0) > 2)

    async def check_url(self, link: str) -> int | None:
        """Number of engines flagging the link as malicious; None if unknown."""
        now = time.time()
        cached = self.url_cache.get(link)
        if cached and now - cached[0] < 6 * 3600:
            return cached[1]
        url_id = base64.urlsafe_b64encode(link.encode()).decode().strip("=")
        r = await self._request("GET", f"/urls/{url_id}")
        if r.status_code == 404:
            await self._request("POST", "/urls", data={"url": link})  # get it scanned for next time
            return None
        r.raise_for_status()
        result = self._malicious(r.json()["data"]["attributes"]["last_analysis_stats"])
        self.url_cache[link] = (now, result)
        return result

    @staticmethod
    def _engine_count(stats: dict) -> int:
        # Only engines that actually reached a verdict (timeouts / unsupported types don't count)
        return sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "undetected", "harmless"))

    async def check_file(self, data: bytes, name: str) -> tuple[int, int] | None:
        """(malicious count, number of engines with a verdict); None if the scan is insufficient.

        Safety rule: if no (or too few) engines scanned the file, it is NOT considered clean.
        """
        digest = hashlib.sha256(data).hexdigest()
        r = await self._request("GET", f"/files/{digest}")
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
            total = self._engine_count(stats)
            if self._malicious(stats) >= VT_MALICIOUS_THRESHOLD or total >= VT_MIN_ENGINES:
                return self._malicious(stats), total
            # Known but with no/incomplete results: rescan and wait
        elif r.status_code != 404:
            r.raise_for_status()
        r = await self._request("POST", "/files", files={"file": (name, data)})
        r.raise_for_status()
        analysis = r.json()["data"]["id"]
        # On the free tier new files may sit in a queue: poll for up to ~10 minutes
        # (not too often, to stay within the daily limit of 500 requests)
        for _ in range(20):
            await asyncio.sleep(15)
            r = await self._request("GET", f"/analyses/{analysis}")
            r.raise_for_status()
            attrs = r.json()["data"]["attributes"]
            if attrs.get("status") == "completed":
                stats = attrs["stats"]
                total = self._engine_count(stats)
                if self._malicious(stats) >= VT_MALICIOUS_THRESHOLD or total >= VT_MIN_ENGINES:
                    return self._malicious(stats), total
                return None  # completed, but too few engines reached a verdict: not verified
        return None

    async def tags(self, data: bytes) -> set[str]:
        """Tags VirusTotal put on the file (e.g. 'encrypted', 'macros')."""
        r = await self._request("GET", f"/files/{hashlib.sha256(data).hexdigest()}")
        if r.status_code != 200:
            return set()
        attrs = r.json()["data"]["attributes"]
        return {str(t).lower() for t in (attrs.get("tags", []) + attrs.get("type_tags", []))}


async def domain_age_days(domain: str, cache: dict) -> int | None:
    """How many days ago the domain was registered (RDAP); None if unknown."""
    root = registered_domain(domain)
    if root in cache:
        return cache[root]
    age = None
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as http:
            r = await http.get(f"https://rdap.org/domain/{root}")
            if r.status_code == 200:
                for event in r.json().get("events", []):
                    if event.get("eventAction") == "registration":
                        date = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                        age = (datetime.now(timezone.utc) - date).days
                        break
    except Exception as e:
        log.warning("RDAP lookup failed %s: %r", root, e)
    cache[root] = age
    return age


# --- Persistent storage -------------------------------------------------------------
class Store:
    def __init__(self, path: Path | None = None):
        self.db = sqlite3.connect(path or DB_PATH)
        self.db.execute("CREATE TABLE IF NOT EXISTS member (user_id INTEGER PRIMARY KEY, joined_at REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS warning (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        "user_id INTEGER, ts REAL, reason TEXT, issued_by INTEGER)")
        # Training samples for the learning filter; action_id links a sample to the log-channel
        # decision that created it, so pressing a button twice doesn't add it twice
        self.db.execute("CREATE TABLE IF NOT EXISTS sample (id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, "
                        "label TEXT NOT NULL CHECK(label IN ('spam', 'ham')), added_by INTEGER, ts INTEGER, "
                        "action_id INTEGER UNIQUE)")
        # Recent moderation actions that log-channel buttons refer to
        self.db.execute("CREATE TABLE IF NOT EXISTS action (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, "
                        "chat_id INTEGER, text TEXT, reason TEXT, ts INTEGER)")
        # Trusted members (enough clean messages, or an admin said "not spam"), their progress
        # towards it, and who has ever posted (reaction-only accounts are typical bots)
        self.db.execute("CREATE TABLE IF NOT EXISTS approved (user_id INTEGER PRIMARY KEY, ts REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS clean (user_id INTEGER PRIMARY KEY, count INTEGER)")
        self.db.execute("CREATE TABLE IF NOT EXISTS poster (user_id INTEGER PRIMARY KEY, ts REAL)")
        self.db.commit()
        self._posters: set[int] = set()

    def add_warning(self, user_id: int, reason: str, issued_by: int) -> int:
        """Adds a warning; returns the number of warnings within WARN_EXPIRY."""
        self.db.execute("INSERT INTO warning (user_id, ts, reason, issued_by) VALUES (?, ?, ?, ?)",
                        (user_id, time.time(), reason, issued_by))
        self.db.commit()
        return self.warning_count(user_id)

    def warning_count(self, user_id: int) -> int:
        return self.db.execute("SELECT COUNT(*) FROM warning WHERE user_id = ? AND ts > ?",
                               (user_id, time.time() - WARN_EXPIRY)).fetchone()[0]

    def remove_warning(self, user_id: int) -> int:
        self.db.execute("DELETE FROM warning WHERE id = (SELECT MAX(id) FROM warning WHERE user_id = ?)", (user_id,))
        self.db.commit()
        return self.warning_count(user_id)

    def clear_warnings(self, user_id: int) -> None:
        self.db.execute("DELETE FROM warning WHERE user_id = ?", (user_id,))
        self.db.commit()

    def mark_joined(self, user_id: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO member VALUES (?, ?)", (user_id, time.time()))
        self.db.commit()

    def is_new(self, user_id: int) -> bool:
        row = self.db.execute("SELECT joined_at FROM member WHERE user_id = ?", (user_id,)).fetchone()
        return bool(row) and time.time() - row[0] < NEW_MEMBER_PERIOD

    def joined_while_running(self, user_id: int) -> bool:
        """True if the bot saw this member join (older members are unknown to it)."""
        return self.db.execute("SELECT 1 FROM member WHERE user_id = ?", (user_id,)).fetchone() is not None

    # -- approved (trusted) members --
    def is_approved(self, user_id: int) -> bool:
        return self.db.execute("SELECT 1 FROM approved WHERE user_id = ?", (user_id,)).fetchone() is not None

    def approve(self, user_id: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO approved VALUES (?, ?)", (user_id, time.time()))
        self.db.execute("DELETE FROM clean WHERE user_id = ?", (user_id,))
        self.db.commit()

    def unapprove(self, user_id: int) -> None:
        """Removes the approval and the clean-message progress towards it."""
        self.db.execute("DELETE FROM approved WHERE user_id = ?", (user_id,))
        self.db.execute("DELETE FROM clean WHERE user_id = ?", (user_id,))
        self.db.commit()

    def add_clean(self, user_id: int) -> int:
        """Counts one clean message; returns the member's clean-message count."""
        self.db.execute("INSERT INTO clean VALUES (?, 1) ON CONFLICT(user_id) DO UPDATE SET count = count + 1",
                        (user_id,))
        self.db.commit()
        return self.db.execute("SELECT count FROM clean WHERE user_id = ?", (user_id,)).fetchone()[0]

    # -- members who have posted at least once --
    def mark_posted(self, user_id: int) -> None:
        if user_id in self._posters:
            return
        self._posters.add(user_id)
        self.db.execute("INSERT OR IGNORE INTO poster VALUES (?, ?)", (user_id, time.time()))
        self.db.commit()

    def has_posted(self, user_id: int) -> bool:
        if user_id in self._posters:
            return True
        found = self.db.execute("SELECT 1 FROM poster WHERE user_id = ?", (user_id,)).fetchone() is not None
        if found:
            self._posters.add(user_id)
        return found

    # -- learning filter samples --
    def add_sample(self, text: str, label: str, added_by: int | None = None, action_id: int | None = None) -> int | None:
        """Stores a sample; returns its id, or None if the same text already has this label."""
        if self.db.execute("SELECT 1 FROM sample WHERE text = ? AND label = ?", (text, label)).fetchone():
            return None
        cur = self.db.execute("INSERT INTO sample (text, label, added_by, ts, action_id) VALUES (?, ?, ?, ?, ?)",
                              (text, label, added_by, int(time.time()), action_id))
        self.db.commit()
        return cur.lastrowid

    def sample_by_action(self, action_id: int) -> tuple[int, str, str] | None:
        """(sample id, label, text) of the sample an action created, if any."""
        return self.db.execute("SELECT id, label, text FROM sample WHERE action_id = ?", (action_id,)).fetchone()

    def set_sample_label(self, sample_id: int, label: str) -> None:
        self.db.execute("UPDATE sample SET label = ? WHERE id = ?", (label, sample_id))
        self.db.commit()

    def samples(self) -> list[tuple[str, str]]:
        return self.db.execute("SELECT text, label FROM sample ORDER BY id").fetchall()

    def sample_counts(self) -> dict[str, int]:
        counts = dict.fromkeys(SAMPLE_LABELS, 0)
        counts.update(self.db.execute("SELECT label, COUNT(*) FROM sample GROUP BY label").fetchall())
        return counts

    # -- moderation actions referenced by log-channel buttons --
    def add_action(self, user_id: int, chat_id: int, text: str, reason: str) -> int:
        cur = self.db.execute("INSERT INTO action (user_id, chat_id, text, reason, ts) VALUES (?, ?, ?, ?, ?)",
                              (user_id, chat_id, text[:4000], reason, int(time.time())))
        self.db.commit()
        return cur.lastrowid

    def get_action(self, action_id: int) -> dict | None:
        row = self.db.execute("SELECT id, user_id, chat_id, text, reason, ts FROM action WHERE id = ?",
                              (action_id,)).fetchone()
        return dict(zip(("id", "user_id", "chat_id", "text", "reason", "ts"), row)) if row else None


def learn_sample(store: Store, classifier: SpamClassifier, text: str, label: str,
                 added_by: int | None = None, action_id: int | None = None) -> bool:
    """Adds a sample and updates the classifier. Idempotent per action: the same decision twice
    changes nothing, the opposite decision relabels the earlier sample. Returns True if anything changed."""
    text = (text or "").strip()
    if not text:
        return False
    if action_id is not None:
        previous = store.sample_by_action(action_id)
        if previous:
            sample_id, old_label, old_text = previous
            if old_label == label:
                return False
            store.set_sample_label(sample_id, label)
            classifier.forget(old_text, old_label)
            classifier.train(old_text, label)
            return True
    if store.add_sample(text, label, added_by, action_id) is None:
        return False
    classifier.train(text, label)
    return True


def load_seed_samples(store: Store, directory: Path = SAMPLES_DIR) -> int:
    """On first run (no samples yet) loads samples/spam.txt and samples/ham.txt, one sample per line.
    Empty lines and lines starting with # are skipped. Returns the number of samples added."""
    if any(store.sample_counts().values()):
        return 0
    added = 0
    for label in SAMPLE_LABELS:
        path = directory / f"{label}.txt"
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and store.add_sample(line, label) is not None:
                added += 1
    return added


# --- Bot ----------------------------------------------------------------------------
# Destructive actions skipped in dry-run mode, collected until the next log entry reports them.
# A context variable keeps concurrent handlers (and the tasks they start) from mixing notes.
_DRY_RUN_PENDING: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar("dry_run_pending", default=())
DRY_RUN_PREFIX = "🧪 DRY RUN — would have: "


def update_blockers(package: str, new_version: str) -> list[str]:
    """Installed packages whose requirements don't allow `package` at `new_version`
    (e.g. python-telegram-bot pinning httpx<0.29). Empty if `packaging` isn't available."""
    try:
        from importlib import metadata
        from packaging.requirements import Requirement
        from packaging.utils import canonicalize_name
        from packaging.version import Version
    except ImportError:
        return []
    target, version, blockers = canonicalize_name(package), Version(new_version), []
    for dist in metadata.distributions():
        for line in dist.requires or []:
            try:
                req = Requirement(line)
            except Exception:
                continue
            if canonicalize_name(req.name) != target or not req.specifier:
                continue
            if req.marker and not req.marker.evaluate({"extra": ""}):
                continue  # only required by an optional extra
            if not req.specifier.contains(version, prereleases=True):
                blockers.append(f"{dist.metadata['Name']} ({req.specifier})")
    return sorted(set(blockers))


class Guard:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.group = cfg["group_id"]
        self.vt = VirusTotal(cfg["virustotal_api_key"]) if cfg["virustotal_api_key"] else None
        self.store = Store()
        self.name = cfg.get("community_name") or "the group"
        self.title = f"{cfg['community_name']} Guard" if cfg.get("community_name") else "Guard bot"
        self.brand = brand_keyword(cfg.get("community_name"))
        self.admins: set[int] = set()
        self.captcha: dict[int, dict] = {}
        self.joins: deque[float] = deque()
        self.locked = False
        self.message_times: dict[int, deque[float]] = defaultdict(deque)
        self.dm_captcha: dict[int, dict] = {}   # join requests waiting for the private check
        self.passed_check: set[int] = set()     # passed the private check and were let in (skip the group check)
        self.dm_scanning: set[int] = set()      # members whose private file is being scanned
        self.domain_ages: dict[str, int | None] = {}
        self.last_report: dict[int, float] = {}
        self.last_param: dict[int, float] = {}
        self.params = ardupilot_params.ParamStore(DATA_DIR / "ardupilot") if cfg.get("ardupilot_params") else None
        self.newcomers: list = []
        self.welcome_job = None
        self.violations: dict[int, deque[float]] = defaultdict(deque)
        self.dry_run = bool(cfg.get("dry_run", False))
        self.duplicates = DuplicateTracker(cfg.get("duplicates_limit", DUPLICATES_LIMIT),
                                           cfg.get("duplicates_window", DUPLICATES_WINDOW))
        self.reactions = SlidingCounter(cfg.get("reactions_window", REACTIONS_WINDOW))
        self.short_probes = SlidingCounter(NEW_MEMBER_PERIOD)
        # Learning filter: rebuilt from the stored samples (seeded from samples/*.txt on first run)
        seeded = load_seed_samples(self.store)
        if seeded:
            log.info("Loaded %s seed samples for the learning filter", seeded)
        self.classifier = SpamClassifier()
        self.classifier.rebuild(self.store.samples())
        # Our own links don't count as external invites
        self.allowed_tme = {str(x).lower() for x in (cfg.get("group_username"), cfg.get("bot_username")) if x} | set(
            str(x).lower() for x in cfg.get("allowed_tme", []))

    # -- common --
    async def log_event(self, ctx: ContextTypes.DEFAULT_TYPE, text: str,
                        reply_markup: InlineKeyboardMarkup | None = None) -> None:
        pending = _DRY_RUN_PENDING.get()
        if pending:  # dry run: say what the bot would have done, then the usual details
            _DRY_RUN_PENDING.set(())
            text = DRY_RUN_PREFIX + html.escape(", ".join(dict.fromkeys(pending))) + "\n" + text
        log.info(re.sub(r"<[^>]+>", "", text))
        # Machine-readable event log for external monitoring (includes user ids)
        try:
            ids = [int(x) for x in re.findall(r"tg://user\?id=(\d+)", text)]
            line = json.dumps({"t": time.time(), "text": re.sub(r"<[^>]+>", "", text), "ids": ids},
                              ensure_ascii=False)
            with open(EVENTS_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as e:
            log.warning("Could not write event log: %s", e)
        try:
            await ctx.bot.send_message(self.cfg["log_channel_id"], text, parse_mode=ParseMode.HTML,
                                       disable_web_page_preview=True, reply_markup=reply_markup)
        except TelegramError as e:
            log.warning("Could not write to the log channel: %s", e)

    def learn_keyboard(self, action_id: int | None) -> InlineKeyboardMarkup | None:
        """Log-channel buttons for a spam deletion/ban: "not spam" always, "spam" unless already learned."""
        if action_id is None:
            return None
        action = self.store.get_action(action_id)
        sample = self.store.sample_by_action(action_id)
        buttons = []
        if not sample or sample[1] != "ham":
            buttons.append(InlineKeyboardButton("✅ Not spam (unban)", callback_data=f"lrn:{action_id}:h"))
        if (not sample or sample[1] != "spam") and action and (action["text"] or "").strip():
            buttons.append(InlineKeyboardButton("🚫 Spam (learn)", callback_data=f"lrn:{action_id}:s"))
        return InlineKeyboardMarkup([buttons]) if buttons else None

    async def is_group_admin(self, ctx, user_id: int) -> bool:
        if user_id in self.admins:
            return True
        await self.refresh_admins(ctx)
        if user_id in self.admins:
            return True
        try:
            member = await ctx.bot.get_chat_member(self.group, user_id)
            return member.status in (ChatMember.ADMINISTRATOR, ChatMember.OWNER)
        except TelegramError:
            return False

    async def notify(self, ctx, message: Message, text: str, warning: bool = True) -> None:
        """Short-lived notice in the group. Warnings to members are not posted in dry-run mode."""
        if warning and self.dry_run:
            return
        try:
            m = await ctx.bot.send_message(self.group, text, parse_mode=ParseMode.HTML,
                                           message_thread_id=message.message_thread_id if message.is_topic_message else None)
            ctx.job_queue.run_once(self._delete_job, NOTICE_TTL, data=m.message_id)
        except TelegramError as e:
            log.warning("Could not post notice: %s", e)

    async def _delete_job(self, ctx) -> None:
        await self.delete_own(ctx, ctx.job.data)

    # -- destructive actions --
    # Every delete, ban, kick, mute, join-request decline, raid lock and file repost goes through
    # act(), so dry-run mode is decided in this one place. Calls that only undo or grant something
    # (unban, approve, unmute) and deleting the bot's own notices are not gated.
    async def act(self, what: str, call, *args, **kwargs) -> bool:
        """Makes a destructive Telegram call; in dry-run mode only notes that `what` would have been
        done (the next log entry starts with it). Returns True if the call was made."""
        if self.dry_run:
            _DRY_RUN_PENDING.set(_DRY_RUN_PENDING.get() + (what,))
            return False
        await with_retry(call, *args, **kwargs)
        return True

    async def reset_dry_run(self, update: Update, ctx) -> None:
        """Runs before every update, so dry-run notes never carry over from one update to the next."""
        _DRY_RUN_PENDING.set(())

    async def delete(self, message: Message, what: str = "delete the message") -> None:
        try:
            await self.act(what, message.delete)
        except TelegramError as e:
            log.warning("Could not delete message: %s", e)

    async def delete_by_id(self, ctx, message_id: int, what: str = "delete the message") -> None:
        try:
            await self.act(what, ctx.bot.delete_message, self.group, message_id)
        except TelegramError as e:
            log.warning("Could not delete message %s: %s", message_id, e)

    async def delete_own(self, ctx, message_id: int) -> None:
        """Deletes one of the bot's own messages (notices, join checks, greetings)."""
        try:
            await ctx.bot.delete_message(self.group, message_id)
        except TelegramError:
            pass

    async def kick(self, ctx, user_id: int) -> None:
        """Removes the user without a permanent ban (they can rejoin)."""
        try:
            if await self.act("remove the member", ctx.bot.ban_chat_member, self.group, user_id):
                await with_retry(ctx.bot.unban_chat_member, self.group, user_id, only_if_banned=True)
        except TelegramError as e:
            log.warning("Could not kick %s: %s", user_id, e)

    async def ban(self, ctx, user_id: int) -> bool:
        """Bans the user; returns True if the ban was made (False on an error or in dry-run mode)."""
        try:
            return await self.act("ban the member", ctx.bot.ban_chat_member, self.group, user_id,
                                  revoke_messages=True)
        except TelegramError as e:
            log.warning("Could not ban %s: %s", user_id, e)
            return False

    async def restrict(self, ctx, user_id: int, permissions: ChatPermissions, until: datetime | None = None,
                       what: str = "mute the member") -> bool:
        """Limits what the member may do (raises TelegramError on failure)."""
        return await self.act(what, ctx.bot.restrict_chat_member, self.group, user_id, permissions,
                              until_date=until)

    async def unrestrict(self, ctx, user_id: int) -> None:
        """Gives the member the group's normal permissions back (raises TelegramError on failure)."""
        chat = await with_retry(ctx.bot.get_chat, self.group)
        await with_retry(ctx.bot.restrict_chat_member, self.group, user_id,
                         chat.permissions or ChatPermissions(can_send_messages=True))

    async def decline_request(self, ctx, user_id: int) -> None:
        """Declines a join request. In dry-run mode the request is approved instead, so nobody is
        kept out while the bot is only being tried."""
        try:
            if not await self.act("decline the join request (approved instead)",
                                  ctx.bot.decline_chat_join_request, self.group, user_id):
                self.passed_check.add(user_id)  # the in-group join checks would only repeat this verdict
                await with_retry(ctx.bot.approve_chat_join_request, self.group, user_id)
        except TelegramError as e:
            if not already_done(e):
                log.warning("Could not decline/approve join request %s: %s", user_id, e)

    async def refresh_admins(self, ctx) -> None:
        try:
            admins = await ctx.bot.get_chat_administrators(self.group)
            self.admins = {a.user.id for a in admins}
        except TelegramError as e:
            log.warning("Could not fetch the admin list: %s", e)

    # -- joining --
    async def on_member_update(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        d = update.chat_member
        if not d or d.chat.id != self.group:
            return
        old, new = d.old_chat_member.status, d.new_chat_member.status
        outside = (ChatMember.LEFT, ChatMember.BANNED)
        if not (old in outside and new in (ChatMember.MEMBER, ChatMember.RESTRICTED)):
            return
        user = d.new_chat_member.user
        if user.is_bot:
            if d.from_user.id not in self.admins:
                await self.ban(ctx, user.id)
                await self.log_event(ctx, f"🤖 Bot added without permission was removed: {user_link(user)}")
            return

        if user.id in self.passed_check:  # already passed the private check
            self.passed_check.discard(user.id)
            self.store.mark_joined(user.id)
            return

        await self.check_raid(ctx)

        added_by_admin = d.from_user and d.from_user.id in self.admins and d.from_user.id != user.id
        if is_spam_name(user.full_name, user.username) and not added_by_admin:
            await self.ban(ctx, user.id)
            await self.log_event(ctx, f"🚫 Spam account name, banned on join: {user_link(user)} "
                                      f"(@{html.escape(user.username or '-')}). If this is wrong: /unban {user.id}")
            return
        if is_impersonation(user.full_name, user.username, brand=self.brand) and not added_by_admin:
            await self.kick(ctx, user.id)
            await self.log_event(ctx, f"🎭 Suspected admin/support impersonation, removed from the group: {user_link(user)} "
                                      f"(@{html.escape(user.username or '-')})")
            return

        if await self.in_cas(user.id):
            await self.ban(ctx, user.id)
            await self.log_event(ctx, f"⛔ Account on the CAS blacklist was banned: {user_link(user)} (<code>{user.id}</code>)")
            return

        if self.cfg.get("group_captcha", GROUP_CAPTCHA):
            await self.start_captcha(ctx, user)
        else:
            # No visible check: blacklist/impersonation/raid checks were done above;
            # record the join time for the 24-hour link and file ban
            self.store.mark_joined(user.id)
            await self.log_event(ctx, f"👋 Joined the group (background checks clean): {user_link(user)}")
            self.queue_welcome(ctx, user)

    async def in_cas(self, user_id: int) -> bool:
        for attempt in range(3):
            try:
                async with httpx.AsyncClient(timeout=15) as http:
                    r = await http.get("https://api.cas.chat/check", params={"user_id": user_id})
                    return bool(r.json().get("ok"))
            except Exception as e:
                log.warning("CAS lookup failed (%s/3): %r", attempt + 1, e)
                await asyncio.sleep(2 * (attempt + 1))
        # CAS unreachable: don't block the join; the other checks still apply
        return False

    async def check_raid(self, ctx) -> bool:
        """Counts a join; returns True while a raid is in progress."""
        now = time.time()
        self.joins.append(now)
        while self.joins and now - self.joins[0] > RAID_WINDOW:
            self.joins.popleft()
        if len(self.joins) < RAID_JOINS or self.locked:
            return self.locked
        self.locked = True
        try:
            chat = await ctx.bot.get_chat(self.group)
            ctx.bot_data["saved_permissions"] = chat.permissions
            if not await self.act("lock the group", ctx.bot.set_chat_permissions, self.group,
                                  ChatPermissions.no_permissions()):
                ctx.bot_data.pop("saved_permissions", None)
        except TelegramError as e:
            log.warning("Could not apply raid lock: %s", e)
        ctx.job_queue.run_once(self.unlock_group, RAID_LOCK)
        await self.log_event(ctx, f"🚨 <b>Raid detected</b>: {len(self.joins)} joins within {RAID_WINDOW} s. "
                                  f"Group muted for {RAID_LOCK // 60} minutes; new join requests are on hold.")
        return True

    # -- join requests (private check) --
    async def on_join_request(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        r = update.chat_join_request
        if not r or r.chat.id != self.group:
            return
        user = r.from_user
        if user.is_bot:
            await self.decline_request(ctx, user.id)
            await self.log_event(ctx, f"🤖 Join request from a bot account declined: {user_link(user)}")
            return
        if is_impersonation(user.full_name, user.username, brand=self.brand):
            await self.decline_request(ctx, user.id)
            await self.log_event(ctx, f"🎭 Suspected admin/support impersonation, request declined: {user_link(user)} "
                                      f"(@{html.escape(user.username or '-')}). If this is a real person, add them manually.")
            return
        reason = self.bio_reason(r.bio)
        if reason:
            await self.decline_request(ctx, user.id)
            await self.log_event(ctx, f"📝 Bio looks like spam ({reason}), request declined: {user_link(user)}\n"
                                      f"<i>{html.escape((r.bio or '')[:200])}</i>")
            return
        if await self.in_cas(user.id):
            await self.decline_request(ctx, user.id)
            await self.log_event(ctx, f"⛔ Request from an account on the CAS blacklist declined: {user_link(user)} (<code>{user.id}</code>)")
            return
        if await self.check_raid(ctx):
            if not self.dry_run:
                await self.log_event(ctx, f"⏸ Raid in progress, request put on hold (an admin can approve it manually): {user_link(user)}")
                return
            # Dry run: report it and carry on with the normal checks
            _DRY_RUN_PENDING.set(_DRY_RUN_PENDING.get() + ("put the join request on hold",))
            await self.log_event(ctx, f"⏸ Raid in progress; the request continues with the normal checks: {user_link(user)}")
        # Telegram only lets the bot message a requester privately during the first 5 minutes.
        age = (datetime.now(timezone.utc) - r.date).total_seconds()
        if age < 240:
            try:
                await self.send_dm_captcha(ctx, r)
                return
            except (TelegramError, OSError) as e:
                log.warning("Could not send the private check: %s", e)
        # Old request from while the bot was offline, or the private message failed: let them in;
        # the in-group check applies if enabled.
        try:
            await with_retry(r.approve)
            await self.log_event(ctx, f"🕓 Request approved, checks continue inside the group: {user_link(user)}")
        except TelegramError as e:
            if already_done(e):
                await self.log_event(ctx, f"🕓 Request approved, checks continue inside the group: {user_link(user)}")
            else:
                log.warning("Could not approve request: %s", e)

    def bio_reason(self, bio: str | None) -> str | None:
        if not bio:
            return None
        if spam_score(bio) >= SPAM_THRESHOLD_NEW:
            return "scam phrases"
        for link in links_in_text(bio):
            if is_external_invite(link, self.allowed_tme):
                return "advertises another group/channel"
            reason = suspicious_domain_reason(domain_of(link), self.brand)
            if reason:
                return reason
        return None

    @staticmethod
    def _captcha_keyboard(prefix: str, user_id: int, options: list[str]) -> InlineKeyboardMarkup:
        return InlineKeyboardMarkup([[InlineKeyboardButton(o, callback_data=f"{prefix}:{user_id}:{i}")
                                      for i, o in enumerate(options)]])

    def _dm_captcha_text(self, name: str, attempt: int) -> str:
        if attempt > 1:
            return "🙂 Not quite, here's a new one. Tap the button with the <b>same picture</b> 👇"
        return (f"⚓ Hi {html.escape(name)}! One quick step to join <b>{html.escape(self.name)}</b>:\n"
                f"👉 Tap the button with the <b>same picture</b> as the image 👇")

    def _group_link(self) -> str:
        username = self.cfg.get("group_username")
        return f"t.me/{username}" if username else "the group"

    async def send_dm_captcha(self, ctx, r) -> None:
        user = r.from_user
        answer, options, image = make_captcha(self.cfg.get("emoji_font"))
        m = await with_retry(
            ctx.bot.send_photo, r.user_chat_id, image,
            caption=self._dm_captcha_text(user.first_name or "", 1), parse_mode=ParseMode.HTML,
            reply_markup=self._captcha_keyboard("dm", user.id, options),
        )
        job = ctx.job_queue.run_once(self.dm_captcha_expired, DM_CAPTCHA_TIMEOUT, data=user.id)
        reminder = ctx.job_queue.run_once(self.dm_captcha_reminder, DM_REMINDER_DELAY, data=user.id)
        self.dm_captcha[user.id] = {"answer": answer, "job": job, "reminder": reminder, "name": user_link(user),
                                    "first_name": user.first_name or "", "chat": r.user_chat_id, "message": m.message_id,
                                    "started": time.monotonic(), "attempt": 1}

    async def dm_captcha_reminder(self, ctx) -> None:
        pending = self.dm_captcha.get(ctx.job.data)
        if not pending:
            return
        try:  # Telegram allows messaging the requester during the first 5 minutes; the reminder falls inside that
            await ctx.bot.send_message(
                pending["chat"],
                f"⏰ Your {html.escape(self.name)} join request is waiting! Just tap the matching picture above 👆",
                reply_to_message_id=pending["message"])
        except TelegramError as e:
            log.warning("Could not send reminder: %s", e)

    async def on_dm_captcha_answer(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        q = update.callback_query
        _, user_id_s, choice_s = q.data.split(":")
        user_id, choice = int(user_id_s), int(choice_s)
        if q.from_user.id != user_id:
            await q.answer()
            return
        pending = self.dm_captcha.pop(user_id, None)
        if not pending:
            await q.answer("This check has expired. Tap Join again to get a new one.", show_alert=True)
            return
        elapsed = time.monotonic() - pending["started"]
        correct = choice == pending["answer"]
        if elapsed < CAPTCHA_MIN_SECONDS:  # a human can't see the image this fast: automated solver
            correct = False
            await self.log_event(ctx, f"🤖 Check answered in {elapsed:.1f} s (suspected bot): {pending['name']}")
        if not correct and pending["attempt"] < CAPTCHA_ATTEMPTS:
            # Second chance: new image, same message
            answer, options, image = make_captcha(self.cfg.get("emoji_font"))
            pending.update(answer=answer, attempt=pending["attempt"] + 1, started=time.monotonic())
            self.dm_captcha[user_id] = pending
            await q.answer("Not quite, try this one 🙂")
            try:
                await q.edit_message_media(
                    InputMediaPhoto(image, caption=self._dm_captcha_text(pending["first_name"], pending["attempt"]),
                                    parse_mode=ParseMode.HTML),
                    reply_markup=self._captcha_keyboard("dm", user_id, options))
            except TelegramError as e:
                log.warning("Could not send the new check image: %s", e)
            return
        pending["job"].schedule_removal()
        pending["reminder"].schedule_removal()
        if correct:
            self.passed_check.add(user_id)
            try:
                await with_retry(ctx.bot.approve_chat_join_request, self.group, user_id)
            except TelegramError as e:
                if not already_done(e):
                    self.passed_check.discard(user_id)
                    log.warning("Could not approve: %s", e)
                    await q.answer("Something went wrong, please request to join again.", show_alert=True)
                    return
            await q.answer()
            await q.edit_message_caption(f"✅ Verified! Welcome to {self.name}. Please read the pinned rules.\n"
                                         "To share a file, send it to me here; I'll scan it and post it to the group.")
            await self.log_event(ctx, f"✅ Passed the private join check, approved: {pending['name']}")
        else:
            await self.decline_request(ctx, user_id)
            await q.answer()
            await q.edit_message_caption("❌ Verification failed. You can tap Join again any time to retry.")
            await self.log_event(ctx, f"❌ Wrong answer {CAPTCHA_ATTEMPTS} times in the private join check, request declined: {pending['name']}")

    async def dm_captcha_expired(self, ctx) -> None:
        user_id = ctx.job.data
        pending = self.dm_captcha.pop(user_id, None)
        if not pending:
            return
        pending["reminder"].schedule_removal()
        await self.decline_request(ctx, user_id)
        try:
            await ctx.bot.edit_message_caption(
                pending["chat"], pending["message"],
                caption=f"⌛ Time's up. Tap Join on {self._group_link()} again whenever you're ready.")
        except TelegramError:
            pass
        await self.log_event(ctx, f"⌛ Did not solve the private join check in time, request declined: {pending['name']}")

    async def unlock_group(self, ctx) -> None:
        permissions = ctx.bot_data.pop("saved_permissions", None)
        if permissions:
            try:
                await self.act("lift the raid lock", ctx.bot.set_chat_permissions, self.group, permissions)
            except TelegramError as e:
                log.warning("Could not lift the lock: %s", e)
        self.locked = False
        await self.log_event(ctx, "✅ Raid window over (dry run: the group was never locked)." if self.dry_run
                             else "✅ Raid lock lifted, the group is back to normal.")

    async def start_captcha(self, ctx, user) -> None:
        try:
            if not await self.restrict(ctx, user.id, ChatPermissions.no_permissions(),
                                       what="mute the newcomer and post the in-group join check"):
                # Dry run: no in-group check (it would mute a real member); treat them as joined
                self.store.mark_joined(user.id)
                await self.log_event(ctx, f"👋 Joined the group: {user_link(user)}")
                self.queue_welcome(ctx, user)
                return
        except TelegramError as e:
            log.warning("Could not restrict new member: %s", e)
            return
        answer, options, image = make_captcha(self.cfg.get("emoji_font"))
        m = await with_retry(
            ctx.bot.send_photo,
            self.group,
            image,
            caption=f"👋 Welcome {user_link(user)}! Tap the button with the <b>same picture</b> to start chatting 👇",
            parse_mode=ParseMode.HTML,
            reply_markup=self._captcha_keyboard("cap", user.id, options),
        )
        job = ctx.job_queue.run_once(self.captcha_expired, CAPTCHA_TIMEOUT, data=user.id)
        self.captcha[user.id] = {"answer": answer, "message": m.message_id, "job": job, "name": user_link(user),
                                 "started": time.monotonic(), "attempt": 1}

    async def on_captcha_answer(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        q = update.callback_query
        _, user_id_s, choice_s = q.data.split(":")
        user_id, choice = int(user_id_s), int(choice_s)
        if q.from_user.id != user_id:
            await q.answer("This one isn't for you 🙂", show_alert=True)
            return
        pending = self.captcha.pop(user_id, None)
        if not pending:
            await q.answer()
            return
        elapsed = time.monotonic() - pending["started"]
        correct = choice == pending["answer"]
        if elapsed < CAPTCHA_MIN_SECONDS:
            correct = False
            await self.log_event(ctx, f"🤖 Check answered in {elapsed:.1f} s (suspected bot): {pending['name']}")
        if not correct and pending["attempt"] < CAPTCHA_ATTEMPTS:
            answer, options, image = make_captcha(self.cfg.get("emoji_font"))
            pending.update(answer=answer, attempt=pending["attempt"] + 1, started=time.monotonic())
            self.captcha[user_id] = pending
            await q.answer("Not quite, try this one 🙂")
            try:
                await q.edit_message_media(
                    InputMediaPhoto(image, caption="🙂 Not quite, here's a new one. Tap the <b>same picture</b> 👇",
                                    parse_mode=ParseMode.HTML),
                    reply_markup=self._captcha_keyboard("cap", user_id, options))
            except TelegramError as e:
                log.warning("Could not send the new check image: %s", e)
            return
        pending["job"].schedule_removal()
        await self.delete_own(ctx, pending["message"])
        if correct:
            await self.unrestrict(ctx, user_id)
            self.store.mark_joined(user_id)
            await q.answer("Welcome aboard! ⚓ Please read the pinned rules.")
            await self.log_event(ctx, f"✅ Passed the join check: {pending['name']}")
        else:
            await q.answer("Wrong answer.", show_alert=True)
            await self.kick(ctx, user_id)
            await self.log_event(ctx, f"❌ Wrong answer in the join check, removed: {pending['name']}")

    async def captcha_expired(self, ctx) -> None:
        user_id = ctx.job.data
        pending = self.captcha.pop(user_id, None)
        if not pending:
            return
        await self.delete_own(ctx, pending["message"])
        await self.kick(ctx, user_id)
        await self.log_event(ctx, f"⌛ Did not solve the join check in time, removed: {pending['name']}")

    # -- greeting newcomers: every few minutes, all together in one message --
    def queue_welcome(self, ctx, user) -> None:
        self.newcomers.append(user)
        if not self.welcome_job:  # greet everyone WELCOME_DELAY seconds after the first arrival
            self.welcome_job = ctx.job_queue.run_once(self.send_welcome, WELCOME_DELAY)

    async def send_welcome(self, ctx) -> None:
        self.welcome_job = None
        users, self.newcomers = self.newcomers[:20], self.newcomers[20:]
        if not users:
            return
        names = [user_link(u) for u in users]
        listing = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
        intro = self.cfg.get("intro_link")
        extra = self.cfg.get("welcome_extra")
        text = (f"👋 Welcome {listing}!\n\n"
                + (f"Say hi in the <a href=\"{intro}\">intro thread</a> and tell us what you're working on. "
                   if intro else "Say hi and tell us what you're working on. ")
                + (f"{extra} " if extra else "")
                + "Please read the pinned rules 📌")
        previous = ctx.bot_data.get("last_welcome")
        try:
            m = await with_retry(ctx.bot.send_message, self.group, text, parse_mode=ParseMode.HTML,
                                 disable_web_page_preview=True)
            ctx.bot_data["last_welcome"] = m.message_id
        except TelegramError as e:
            log.warning("Could not send welcome message: %s", e)
            return
        if previous:  # don't let the group fill up with greetings: delete the previous one
            await self.delete_own(ctx, previous)
        if self.newcomers:  # more than 20 piled up: the rest go in the next round
            self.welcome_job = ctx.job_queue.run_once(self.send_welcome, WELCOME_DELAY)

    # -- weekly conversation starters (so the group never looks dead) --
    CONVERSATION_STARTERS = {
        "monday": ("projects_topic_id",
                   "🚀 <b>New week, new code!</b>\n\nWhat are you working on this week? Side project, work task, "
                   "something you're learning: drop a line (and a link or screenshot if you have one) 👇"),
        "friday": ("offtopic_topic_id",
                   "🎉 <b>Friday check-in!</b>\n\nWhat did you finish, fix or learn this week? Big or small, "
                   "share a win (or a bug that beat you 😅) 👇"),
    }

    async def post_conversation_starter(self, ctx) -> None:
        key, text = self.CONVERSATION_STARTERS[ctx.job.data]
        try:
            await with_retry(ctx.bot.send_message, self.group, text, parse_mode=ParseMode.HTML,
                             message_thread_id=self.cfg.get(key))
        except TelegramError as e:
            log.warning("Could not post conversation starter: %s", e)

    # -- moderator commands (admins only; as a reply to the offending message) --
    MOD_COMMANDS = ("warn", "unwarn", "warns", "mute", "unmute", "ban", "unban", "del", "spam")

    async def moderate(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        m = update.effective_message
        if not m or not m.from_user or not update.effective_chat or update.effective_chat.id != self.group:
            return
        moderator = m.from_user
        if moderator.id not in self.admins:
            await self.refresh_admins(ctx)
        await self.delete(m, "delete the command message")  # don't leave the command in the group
        if moderator.id not in self.admins:
            return  # attempts by non-admins are silently ignored

        parts = (m.text or "").split()
        command = parts[0].lstrip("/").split("@")[0].lower()
        args = parts[1:]
        reply = m.reply_to_message if m.reply_to_message and not m.reply_to_message.forum_topic_created else None
        target = reply.from_user if reply else None

        if command == "unban" and not target and args and args[0].lstrip("-").isdigit():
            user_id = int(args[0])
            try:
                await with_retry(ctx.bot.unban_chat_member, self.group, user_id, only_if_banned=True)
                await self.log_event(ctx, f"♻️ Ban lifted: <code>{user_id}</code> (by {user_link(moderator)})")
            except TelegramError as e:
                await self.log_event(ctx, f"♻️ Could not lift ban <code>{user_id}</code>: {html.escape(str(e))}")
            return
        if not target:
            await self.notify(ctx, m, f"{user_link(moderator)}, reply to the member's message, then type /{command}.",
                              warning=False)
            return
        if target.is_bot or target.id in self.admins:
            await self.notify(ctx, m, "Admins and bots can't be moderated with commands.", warning=False)
            return

        reason = " ".join(args) or "no reason given"
        if command == "warn":
            n = self.store.add_warning(target.id, reason, moderator.id)
            await self.log_event(ctx, f"⚠️ Warning {n}/{WARN_LIMIT}: {user_link(target)} — {html.escape(reason)} (by {user_link(moderator)})")
            if n >= WARN_LIMIT:
                await self.mute(ctx, target.id, WARN_MUTE)
                self.store.clear_warnings(target.id)
                await self.notify(ctx, m, f"🔇 {user_link(target)} reached {WARN_LIMIT} warnings and was muted for "
                                          f"{format_duration(WARN_MUTE)}.")
                await self.log_event(ctx, f"🔇 {WARN_LIMIT} warnings reached, muted for {format_duration(WARN_MUTE)}: {user_link(target)}")
            else:
                await self.notify(ctx, m, f"⚠️ {user_link(target)} has been warned ({n}/{WARN_LIMIT}): {html.escape(reason)}")
        elif command == "unwarn":
            n = self.store.remove_warning(target.id)
            await self.notify(ctx, m, f"✅ One warning removed from {user_link(target)} ({n}/{WARN_LIMIT}).")
            await self.log_event(ctx, f"✅ Warning removed, {n}/{WARN_LIMIT} left: {user_link(target)} (by {user_link(moderator)})")
        elif command == "warns":
            n = self.store.warning_count(target.id)
            await self.notify(ctx, m, f"{user_link(target)} has {n}/{WARN_LIMIT} warnings (last 30 days).",
                              warning=False)
        elif command == "mute":
            duration = parse_duration(args[0] if args else None)
            if duration is None:  # first word isn't a duration: it's all reason
                duration = 3600
            else:
                reason = " ".join(args[1:]) or "no reason given"
            await self.mute(ctx, target.id, duration)
            await self.notify(ctx, m, f"🔇 {user_link(target)} was muted for {format_duration(duration)}.")
            await self.log_event(ctx, f"🔇 Muted for {format_duration(duration)}: {user_link(target)} — {html.escape(reason)} (by {user_link(moderator)})")
        elif command == "unmute":
            await self.unrestrict(ctx, target.id)
            await self.notify(ctx, m, f"🔊 {user_link(target)} can talk again.")
            await self.log_event(ctx, f"🔊 Mute lifted: {user_link(target)} (by {user_link(moderator)})")
        elif command == "ban":
            await self.delete(reply)
            await self.ban(ctx, target.id)
            await self.notify(ctx, m, f"⛔ {user_link(target)} was banned.")
            await self.log_event(ctx, f"⛔ Banned: {user_link(target)} (<code>{target.id}</code>) — {html.escape(reason)} "
                                      f"(by {user_link(moderator)}). To undo: /unban {target.id}")
        elif command == "unban":
            await with_retry(ctx.bot.unban_chat_member, self.group, target.id, only_if_banned=True)
            await self.log_event(ctx, f"♻️ Ban lifted: {user_link(target)} (by {user_link(moderator)})")
        elif command == "del":
            await self.delete(reply)
            await self.log_event(ctx, f"🗑 Admin deleted a message: {user_link(target)} (deleted by {user_link(moderator)})")
        elif command == "spam":
            text = reply.text or reply.caption or ""
            await self.delete(reply)
            await self.ban(ctx, target.id)
            self.store.unapprove(target.id)  # trusted no more
            action_id = self.store.add_action(target.id, self.group, text, "/spam by an admin")
            learned = learn_sample(self.store, self.classifier, text, "spam", moderator.id, action_id)
            note = "learned as spam" if learned else ("already known as spam" if text.strip() else "no text to learn")
            await self.notify(ctx, m, f"⛔ {user_link(target)} was banned for spam.")
            await self.log_event(ctx, f"⛔ Banned for spam: {user_link(target)} (<code>{target.id}</code>), {note} "
                                      f"(by {user_link(moderator)})\n<i>{html.escape(text[:200])}</i>",
                                 self.learn_keyboard(action_id))

    # -- learning filter feedback: buttons under log-channel messages, /samples --
    async def on_learn_button(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        q = update.callback_query
        _, action_id_s, verdict = q.data.split(":")
        presser = q.from_user
        if not await self.is_group_admin(ctx, presser.id):
            await q.answer("Only group admins can use these buttons.", show_alert=True)
            return
        action = self.store.get_action(int(action_id_s))
        if not action:
            await q.answer("This action is no longer stored.", show_alert=True)
            return
        if verdict == "h":
            try:
                await with_retry(ctx.bot.unban_chat_member, self.group, action["user_id"], only_if_banned=True)
            except TelegramError as e:
                log.warning("Could not lift ban %s: %s", action["user_id"], e)
            self.violations.pop(action["user_id"], None)  # the deletions that led here were mistakes
            newly_approved = not self.store.is_approved(action["user_id"])
            self.store.approve(action["user_id"])  # an admin vouched for them: skip the error-prone checks
            learned = learn_sample(self.store, self.classifier, action["text"], "ham", presser.id, action["id"])
            changed = learned or newly_approved
            note = (f"✅ Not spam, decided by {user_link(presser)}: ban lifted (if any), "
                    f"{'learned as a normal message, ' if learned else ''}member approved.")
        else:
            changed = learn_sample(self.store, self.classifier, action["text"], "spam", presser.id, action["id"])
            note = f"🚫 Spam, confirmed by {user_link(presser)}: learned."
        if not changed:
            await q.answer("Already recorded.")
            return
        await q.answer("Done, thanks!")
        await self._append_log_note(q, note, self.learn_keyboard(action["id"]))
        log.info("Learning filter feedback on action %s: %s by %s", action["id"], verdict, presser.id)

    @staticmethod
    async def _append_log_note(q, note: str, reply_markup: InlineKeyboardMarkup | None) -> None:
        """Appends a decision note to a log-channel message and swaps its buttons."""
        try:
            original = q.message.text_html if q.message and q.message.text else ""
            await q.edit_message_text(f"{original}\n\n{note}"[-4096:], parse_mode=ParseMode.HTML,
                                      disable_web_page_preview=True, reply_markup=reply_markup)
        except TelegramError as e:
            log.warning("Could not edit the log message: %s", e)

    async def samples_command(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        m = update.effective_message
        chat = update.effective_chat
        if not m or not m.from_user or not chat or (chat.type != "private" and chat.id != self.group):
            return
        in_group = chat.id == self.group
        if in_group:
            await self.delete(m, "delete the command message")  # don't leave the command in the group
        if not await self.is_group_admin(ctx, m.from_user.id):
            if not in_group:
                await m.reply_text("Sorry, only the group admins can use this command.")
            return  # in the group, attempts by non-admins are silently ignored (like the other mod commands)
        counts = self.store.sample_counts()
        enabled = self.cfg.get("learning_filter", True)
        state = ("on" if self.classifier.active else f"waiting for {CLASSIFIER_MIN_SAMPLES} samples of each kind") \
            if enabled else "off (learning_filter is false)"
        text = (f"🧠 <b>Learning filter</b>: {state}\n"
                f"Samples: {counts['spam']} spam, {counts['ham']} normal\n"
                f"Threshold: {self.cfg.get('classifier_threshold') or CLASSIFIER_THRESHOLD:.0%}")
        if in_group:
            await self.notify(ctx, m, text, warning=False)
        else:
            await m.reply_text(text, parse_mode=ParseMode.HTML)

    async def mute(self, ctx, user_id: int, seconds: int) -> None:
        try:
            await self.restrict(ctx, user_id, ChatPermissions.no_permissions(),
                                until=datetime.now(timezone.utc) + timedelta(seconds=seconds),
                                what=f"mute the member for {format_duration(seconds)}")
        except TelegramError as e:
            log.warning("Could not mute %s: %s", user_id, e)

    # -- member reports: /report as a reply to the offending message --
    # -- /param: ArduPilot parameter lookup (group and private chat) --
    PARAM_COOLDOWN = 5  # seconds between two lookups by the same person

    async def param_command(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        m = update.effective_message
        chat = update.effective_chat
        if not m or not chat or not m.from_user or not self.params:
            return
        if chat.type != "private" and chat.id != self.group:
            return
        now = time.time()
        if now - self.last_param.get(m.from_user.id, 0) < self.PARAM_COOLDOWN:
            return
        self.last_param[m.from_user.id] = now
        text = await self.params.answer(list(ctx.args or []))
        try:
            await m.reply_text(text[:4096], parse_mode=ParseMode.HTML, disable_web_page_preview=True)
        except TelegramError as e:
            log.warning("/param reply failed: %s", e)

    async def report(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        m = update.effective_message
        if not m or not update.effective_chat or update.effective_chat.id != self.group or not m.from_user:
            return
        reporter = m.from_user
        target = m.reply_to_message
        await self.delete(m, "delete the command message")  # don't leave the command message in the group
        # In forum groups a message without a reply "replies" to the topic's opening message; that isn't a report
        if not target or target.forum_topic_created:
            await self.notify(ctx, m, f"{user_link(reporter)}, reply to the message you want to report and type /report.",
                              warning=False)
            return
        now = time.time()
        last = self.last_report.get(reporter.id, 0)
        if now - last < 60:
            return  # one report per minute: prevents abuse
        self.last_report[reporter.id] = now
        author = target.from_user
        link = f"https://t.me/{self.cfg.get('group_username') or 'c/' + str(self.group)[4:]}/{target.message_id}"
        try:
            await with_retry(ctx.bot.forward_message, self.cfg["log_channel_id"], self.group, target.message_id)
        except TelegramError as e:
            log.warning("Could not forward the reported message: %s", e)
        await self.log_event(ctx, f"🚩 <b>Report</b>: {user_link(reporter)} reported → "
                                  f"{user_link(author) if author else 'unknown'}\n{link}")
        await self.notify(ctx, m, "✅ Thanks, the admins have been notified.", warning=False)

    # -- weekly content: new releases of popular open-source projects (GitHub) --
    async def weekly_releases(self, ctx) -> None:
        import release_digest
        try:
            result = await asyncio.to_thread(
                release_digest.generate, community_name=self.cfg.get("community_name"),
                group_username=self.cfg.get("group_username"), logo=self.cfg.get("digest_logo"))
        except Exception as e:
            log.warning("Could not build the GitHub release digest: %r", e)
            return
        if not result:
            log.info("Not enough new releases to post this week")
            return
        image, text = result
        # Posted to the group's resources topic (or General if no topic is configured).
        targets = [(self.group, self.cfg.get("resources_topic_id"))]
        for chat, topic in targets:
            try:
                await with_retry(ctx.bot.send_photo, chat, image, caption=text[:1024], parse_mode=ParseMode.HTML,
                                 message_thread_id=topic)
            except TelegramError as e:
                log.warning("Could not post the release digest %s: %s", chat, e)
        await self.log_event(ctx, "📦 Weekly open-source release digest posted.")

    # -- weekly dependency check: known vulnerabilities (OSV) and latest versions (PyPI) --
    WATCHED_PACKAGES = ("python-telegram-bot", "httpx", "httpcore", "h11", "anyio", "certifi",
                        "idna", "pillow", "apscheduler", "tzlocal")

    async def check_dependencies(self, ctx) -> None:
        from importlib import metadata
        installed = {}
        for name in self.WATCHED_PACKAGES:
            try:
                installed[name] = metadata.version(name)
            except metadata.PackageNotFoundError:
                pass
        vulnerable, outdated, blocked = [], [], []
        try:
            async with httpx.AsyncClient(timeout=30) as http:
                query = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in installed.items()]}
                results = (await http.post("https://api.osv.dev/v1/querybatch", json=query)).json().get("results", [])
                for (name, version), res in zip(installed.items(), results):
                    ids = [v["id"] for v in res.get("vulns", [])]
                    if ids:
                        vulnerable.append(f"{name} {version}: {', '.join(ids[:3])}")
                for name, version in installed.items():
                    r = await http.get(f"https://pypi.org/pypi/{name}/json")
                    if r.status_code == 200:
                        latest = r.json()["info"]["version"]
                        if latest != version:
                            blockers = update_blockers(name, latest)
                            if blockers:
                                blocked.append(f"{name} {version} → {latest} (held back by {', '.join(blockers)})")
                            else:
                                outdated.append(f"{name} {version} → {latest}")
        except Exception as e:
            log.warning("Dependency check failed: %r", e)
            return
        if blocked:
            # Not reported to admins: nothing to do until the blocking package allows it.
            log.info("Updates held back by other packages: %s", "; ".join(blocked))
        if not vulnerable and not outdated:
            log.info("Dependency check: everything up to date, no known vulnerabilities")
            return
        text = "🧰 <b>Weekly dependency check</b>\n"
        if vulnerable:
            text += "\n🚨 <b>Known vulnerabilities:</b>\n" + "\n".join(f"• {html.escape(x)}" for x in vulnerable) + "\n"
        if outdated:
            text += "\n⬆️ Updates available:\n" + "\n".join(f"• {html.escape(x)}" for x in outdated) + "\n"
        text += "\nTo update: <code>pip install -U -r requirements.txt</code>, then restart the bot."
        await self.log_event(ctx, text)

    # -- heartbeat: is the guard running? (an external watchdog can check this message's timestamp) --
    async def heartbeat(self, ctx) -> None:
        now = datetime.now(timezone.utc)
        text = (f"🟢 <b>{html.escape(self.title)} is online</b>{' (🧪 dry run)' if self.dry_run else ''}\n"
                f"Last heartbeat: {now:%Y-%m-%d %H:%M} UTC\n"
                f"<i>Updated every 5 minutes. If this stops updating, the guard is offline.</i>\n"
                f"<code>HEARTBEAT:{int(now.timestamp())}</code>")
        message_id = json.loads(HEARTBEAT_PATH.read_text(encoding="utf-8")).get("message") if HEARTBEAT_PATH.exists() else None
        try:
            if message_id:
                await ctx.bot.edit_message_text(text, self.cfg["log_channel_id"], message_id, parse_mode=ParseMode.HTML)
                return
        except BadRequest as e:
            if "not modified" in str(e).lower():
                return
            log.warning("Could not edit the heartbeat message, posting a new one: %s", e)
        except TelegramError as e:
            log.warning("Could not write heartbeat: %s", e)
            return
        try:
            new = await ctx.bot.send_message(self.cfg["log_channel_id"], text, parse_mode=ParseMode.HTML)
            HEARTBEAT_PATH.write_text(json.dumps({"message": new.message_id}), encoding="utf-8")
            log.info("New heartbeat message: %s (pin it in the log channel)", new.message_id)
        except TelegramError as e:
            log.warning("Could not post the heartbeat message: %s", e)

    async def on_service_message(self, update: Update, ctx) -> None:
        # Clean up the "X joined / left the group" clutter
        if update.effective_chat and update.effective_chat.id == self.group and update.effective_message:
            await self.delete(update.effective_message, "delete the join/leave notice")

    # -- messages --
    async def on_message(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        m = update.effective_message
        if not m or not update.effective_chat or update.effective_chat.id != self.group:
            return
        user = m.from_user
        if m.sender_chat and m.sender_chat.id != self.group:
            # Messages posted on behalf of a channel (spammers hiding their identity)
            await self.delete(m)
            await self.log_event(ctx, f"🗑 Message posted as a channel was deleted: {html.escape(m.sender_chat.title or '')}")
            return
        if not user or user.is_bot or user.id in self.admins or m.sender_chat:
            return
        self.store.mark_posted(user.id)  # reaction-only accounts are judged differently (on_reaction)

        # A member who later renames themselves to "Admin/Support": muted and reported to admins
        if is_impersonation(user.full_name, user.username, brand=self.brand):
            await self.delete(m)
            try:
                await self.restrict(ctx, user.id, ChatPermissions.no_permissions())
            except TelegramError as e:
                log.warning("Could not mute impersonator: %s", e)
            await self.log_event(ctx, f"🎭 <b>Admin/support impersonation</b>: {user_link(user)} (@{html.escape(user.username or '-')}) "
                                      f"was muted. If this is a mistake, lift it manually.")
            return

        # Messages sent via another bot (with buttons): a common scam channel
        if m.via_bot:
            await self.delete(m)
            await self.log_event(ctx, f"🤖 Message sent via a bot was deleted (@{html.escape(m.via_bot.username or '')}): {user_link(user)}")
            return

        if await self.check_flood(ctx, m, user):
            return

        text = m.text or m.caption or ""
        if await self.check_duplicates(ctx, m, user, text):  # applies to approved members too
            return

        links = extract_links(m)
        file = m.document or m.audio or m.video
        new = self.store.is_new(user.id)
        # Approved (trusted) members skip the checks that are error-prone on normal chat: the text
        # rules, the learning filter and the evasion checks. Link, file, invite, impersonation,
        # flood and duplicate checks apply to everyone.
        approved = self.store.is_approved(user.id)

        if new and (links or file):
            await self.delete(m)
            await self.notify(ctx, m, f"{user_link(user)}, new members can't share links or files for the first 24 hours.")
            await self.log_event(ctx, f"🕒 New member's link/file deleted: {user_link(user)}")
            return

        # Scam text without links, and mass mentions. Letter-spaced words ("D M  m e") are joined
        # back together first, so spacing a phrase out doesn't get it past the rules.
        joined = join_spaced_letters(text)
        score = 0 if approved else max(spam_score(text), spam_score(joined))
        mentions = sum(1 for e in (m.entities or []) + (m.caption_entities or [])
                       if e.type in (MessageEntity.MENTION, MessageEntity.TEXT_MENTION))
        if score >= (SPAM_THRESHOLD_NEW if new else SPAM_THRESHOLD) or mentions > MASS_MENTION_LIMIT:
            await self.delete(m)
            if mentions > MASS_MENTION_LIMIT:
                reason = f"mass mention ({mentions})"
            else:
                reason = f"spam score {score}" + (" in letter-spaced text" if score > spam_score(text) else "")
            action_id = self.store.add_action(user.id, self.group, text, reason)
            await self.notify(ctx, m, f"{user_link(user)}, your message looked like spam and was removed.")
            await self.log_event(ctx, f"📵 Spam message deleted ({reason}): {user_link(user)}\n<i>{html.escape(text[:200])}</i>",
                                 self.learn_keyboard(action_id))
            await self.count_violation(ctx, user, action_id)
            return

        if not approved and await self.check_evasion(ctx, m, user, text):
            return

        for link in links:
            if is_external_invite(link, self.allowed_tme):
                await self.delete(m)
                action_id = self.store.add_action(user.id, self.group, text, "invite link")
                await self.notify(ctx, m, f"{user_link(user)}, invite links to other groups/channels aren't allowed.")
                await self.log_event(ctx, f"📢 Invite link to another group/channel deleted: {user_link(user)} → <code>{html.escape(link)}</code>",
                                     self.learn_keyboard(action_id))
                await self.count_violation(ctx, user, action_id)
                return
            if is_shortener(link):
                await self.delete(m)
                await self.notify(ctx, m, f"{user_link(user)}, shortened links aren't allowed. Please post the full URL.")
                await self.log_event(ctx, f"🔗 Shortened link deleted: {user_link(user)} → <code>{html.escape(link)}</code>")
                return
            reason = suspicious_domain_reason(domain_of(link), self.brand)
            if reason:
                await self.delete(m)
                action_id = self.store.add_action(user.id, self.group, text, f"suspicious link ({reason})")
                await self.notify(ctx, m, f"⚠️ A suspicious link was removed ({html.escape(reason)}).")
                await self.log_event(ctx, f"🪤 Suspicious link deleted ({html.escape(reason)}): {user_link(user)} → <code>{html.escape(link)}</code>",
                                     self.learn_keyboard(action_id))
                await self.count_violation(ctx, user, action_id)
                return

        # Learning filter: what the rules above let through, judged by what the admins taught the bot
        if self.cfg.get("learning_filter", True) and not approved:
            probability = self.classifier.spam_probability(joined)
            threshold = self.cfg.get("classifier_threshold") or CLASSIFIER_THRESHOLD
            if new:
                threshold = max(0.5, threshold - (CLASSIFIER_THRESHOLD - CLASSIFIER_THRESHOLD_NEW))
            if probability is not None and probability >= threshold:
                await self.delete(m)
                action_id = self.store.add_action(user.id, self.group, text, f"learning filter {probability:.1%}")
                await self.notify(ctx, m, f"{user_link(user)}, your message looked like spam and was removed.")
                await self.log_event(ctx, f"🧠 Learning filter deleted a message (spam probability {probability:.1%}): "
                                          f"{user_link(user)}\n<i>{html.escape(text[:200])}</i>",
                                     self.learn_keyboard(action_id))
                await self.count_violation(ctx, user, action_id)
                return

        links = [l for l in links if not is_trusted_domain(domain_of(l))]  # well-known developer sites aren't scanned

        if links and self.vt:
            ctx.application.create_task(self.scan_links(ctx, m, user, links))
        if m.document:
            if self.vt:
                ctx.application.create_task(self.scan_file(ctx, m, user))
            else:
                await self.delete(m)
                await self.notify(ctx, m, f"{user_link(user)}, file sharing is paused while the scanner is offline. Please share a GitHub/Gist link.")
                await self.log_event(ctx, f"📁 Scanner offline, file deleted: {user_link(user)} → <code>{html.escape(m.document.file_name or '')}</code>")
                return
        if not approved:
            await self.track_member(ctx, m, user, text, new, scanning=bool(links and self.vt) or bool(m.document))

    async def check_duplicates(self, ctx, m: Message, user, text: str) -> bool:
        """The same text from one member again and again: the repeats are deleted (the first copy stays)."""
        repeats = self.duplicates.add(user.id, duplicate_key(text), m.message_id, m.date.timestamp())
        if not repeats:
            return False
        for message_id in repeats:
            await self.delete_by_id(ctx, message_id, "delete the repeated messages")
        limit, window = self.duplicates.limit, int(self.duplicates.window)
        action_id = self.store.add_action(user.id, self.group, text, "duplicate message")
        await self.notify(ctx, m, f"{user_link(user)}, please don't post the same message again and again.")
        await self.log_event(ctx, f"♊ Repeated message deleted ({len(repeats)} {'copy' if len(repeats) == 1 else 'copies'}; "
                                  f"same text {limit}+ times within {format_duration(window)}): {user_link(user)}\n"
                                  f"<i>{html.escape(text[:200])}</i>", self.learn_keyboard(action_id))
        await self.count_violation(ctx, user, action_id)
        return True

    async def check_evasion(self, ctx, m: Message, user, text: str) -> bool:
        """Filter-evasion tricks (only checked for members who are not approved): words that mix
        Latin with lookalike Cyrillic/Greek letters, and long runs of letter-spaced text."""
        found = None
        if self.cfg.get("mixed_script_check", True):
            words = list(dict.fromkeys(mixed_script_words(text)))[:5]
            if words:
                # Underline the lookalike letters: in the log they would otherwise look like Latin ones
                shown = ", ".join("".join(f"<u>{html.escape(c)}</u>" if _script(c) in ("cyrillic", "greek")
                                          else html.escape(c) for c in w) for w in words)
                found = ("mixed-script word", shown + " (lookalike letters underlined)")
        if not found and self.cfg.get("letter_spacing_check", True):
            run = spaced_letter_run(text)
            if run:
                found = ("letter-spaced text", html.escape(run[:100]))
        if not found:
            return False
        kind, detail = found
        await self.delete(m)
        action_id = self.store.add_action(user.id, self.group, text, f"filter evasion: {kind}")
        await self.notify(ctx, m, f"{user_link(user)}, your message was removed (disguised text).")
        await self.log_event(ctx, f"🥸 Filter evasion, message deleted ({kind}: {detail}): {user_link(user)}\n"
                                  f"<i>{html.escape(text[:200])}</i>", self.learn_keyboard(action_id))
        await self.count_violation(ctx, user, action_id)
        return True

    async def track_member(self, ctx, m: Message, user, text: str, new: bool, scanning: bool) -> None:
        """After a message from a not-yet-approved member passed every check: counts it towards
        approval, or, if it is short, towards the "probing" warning for members in their first day."""
        if is_short_message(text):
            limit = self.cfg.get("short_probe_limit", SHORT_PROBE_LIMIT)
            if limit and new and self.short_probes.add(user.id, m.date.timestamp()) == limit + 1:
                await self.log_event(ctx, f"🔎 Possible filter probing: {user_link(user)} sent more than {limit} short "
                                          f"messages or media without a caption in their first 24 hours (nothing deleted).")
            return
        if scanning:  # links or files still being scanned don't count as clean yet
            return
        count = self.store.add_clean(user.id)
        if should_approve(count, self.cfg.get("approve_after", APPROVE_AFTER), new):
            self.store.approve(user.id)
            await self.log_event(ctx, f"🤝 Approved after {count} clean messages: {user_link(user)}. The text rules and "
                                      f"the learning filter no longer apply to them; /spam removes the approval.")

    async def on_reaction(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        """Accounts that only add reactions, many of them, without ever posting: typical bot behaviour."""
        r = update.message_reaction
        limit = self.cfg.get("reactions_limit", REACTIONS_LIMIT)
        if not r or r.chat.id != self.group or not r.user or r.user.is_bot or not limit:
            return
        user = r.user
        added = added_reactions(r.old_reaction, r.new_reaction)
        if not added or user.id in self.admins or self.store.is_approved(user.id) or self.store.has_posted(user.id):
            return
        count = self.reactions.add(user.id, r.date.timestamp(), added)
        if count <= limit:
            return
        self.reactions.clear(user.id)
        window = format_duration(int(self.reactions.window))
        if not self.store.joined_while_running(user.id):
            # Joined before the bot was set up: could be a long-time lurker, so only tell the admins
            await self.log_event(ctx, f"👀 {count} reactions within {window} from a member who never posted: "
                                      f"{user_link(user)} (<code>{user.id}</code>). Not banned, because they joined "
                                      f"before the guard was running.")
            return
        if await self.is_group_admin(ctx, user.id):
            return
        await self.ban(ctx, user.id)
        self.store.unapprove(user.id)
        action_id = self.store.add_action(user.id, self.group, "", f"reaction spam ({count} reactions)")
        await self.log_event(ctx, f"⛔ Reaction spam, banned: {user_link(user)} (<code>{user.id}</code>) added "
                                  f"{count} reactions within {window} without posting a message.",
                             self.learn_keyboard(action_id))

    async def check_flood(self, ctx, m: Message, user) -> bool:
        # Use the message's own timestamp, so messages queued while the bot was offline
        # don't look like a flood when they all arrive at startup
        now = m.date.timestamp()
        times = self.message_times[user.id]
        times.append(now)
        while times and now - times[0] > FLOOD_WINDOW:
            times.popleft()
        if len(times) <= FLOOD_MESSAGES:
            return False
        times.clear()
        await self.delete(m)
        await self.mute(ctx, user.id, FLOOD_MUTE)
        await self.notify(ctx, m, f"{user_link(user)} was muted for {FLOOD_MUTE // 60} minutes (flooding).")
        await self.log_event(ctx, f"🌊 Flooding, muted for {FLOOD_MUTE // 60} min: {user_link(user)}")
        return True

    async def count_violation(self, ctx, user, action_id: int | None = None) -> None:
        """A user whose messages get deleted VIOLATIONS_BEFORE_BAN times within 24 hours is banned.
        action_id (the deletion that triggered it) adds the "not spam" / "spam" buttons to the ban log."""
        now = time.time()
        entries = self.violations[user.id]
        entries.append(now)
        while entries and now - entries[0] > 24 * 3600:
            entries.popleft()
        if len(entries) >= VIOLATIONS_BEFORE_BAN:
            entries.clear()
            await self.ban(ctx, user.id)
            self.store.unapprove(user.id)
            await self.log_event(ctx, f"⛔ {VIOLATIONS_BEFORE_BAN} violations within 24 hours, banned: {user_link(user)}",
                                 self.learn_keyboard(action_id))

    async def scan_links(self, ctx, m: Message, user, links: list[str], second_pass: bool = False) -> None:
        unknown = []
        for link in dict.fromkeys(links):
            try:
                malicious = await self.vt.check_url(link)
            except Exception as e:
                log.warning("Could not scan link %s: %s", link, e)
                malicious = None
            if malicious is not None and malicious >= VT_MALICIOUS_THRESHOLD:
                await self.delete(m)
                await self.ban(ctx, user.id)
                await self.notify(ctx, m, "⚠️ A malicious link was removed and its sender banned.")
                await self.log_event(ctx, f"☣️ <b>Malicious link</b> ({malicious} engines), sender banned: {user_link(user)}\n"
                                          f"<code>{html.escape(link)}</code>")
                return
            if malicious is None:
                unknown.append(link)
        if second_pass or not unknown:
            return
        # Sites VirusTotal has never seen: scam sites are usually freshly registered
        for link in unknown:
            age = await domain_age_days(domain_of(link), self.domain_ages)
            if age is not None and age < NEW_DOMAIN_DAYS:
                await self.delete(m)
                await self.notify(ctx, m, f"⚠️ A link to a brand-new website ({age} days old) was removed for safety.")
                await self.log_event(ctx, f"🆕 Link to a {age}-day-old domain deleted: {user_link(user)} → <code>{html.escape(link)}</code>")
                return
        # VirusTotal is scanning the unknown links now; check the result again in 2 minutes
        ctx.job_queue.run_once(self._rescan_links, 120, data=(m, user, unknown))

    async def _rescan_links(self, ctx) -> None:
        m, user, links = ctx.job.data
        await self.scan_links(ctx, m, user, links, second_pass=True)

    async def scan_file(self, ctx, m: Message, user) -> None:
        doc = m.document
        name = doc.file_name or "file"
        if is_dangerous_file(name):
            await self.delete(m)
            await self.notify(ctx, m, f"{user_link(user)}, executable files (<code>{html.escape(name)}</code>) aren't allowed here.")
            await self.log_event(ctx, f"🚫 Executable file deleted: {user_link(user)} → <code>{html.escape(name)}</code>")
            return
        # Nobody should download it before the scan finishes: delete first, the bot reposts it if clean.
        await self.delete(m)
        if doc.file_size and doc.file_size > MAX_FILE_SIZE:
            await self.notify(ctx, m, f"{user_link(user)}, files over 20 MB can't be scanned. Please share a GitHub/Drive link instead.")
            await self.log_event(ctx, f"📦 File over 20 MB deleted: {user_link(user)} → <code>{html.escape(name)}</code>")
            return
        waiting = None
        if not self.dry_run:  # the file stays visible in a dry run, so no "scanning" note either
            waiting = await ctx.bot.send_message(
                self.group, f"🔍 Scanning <code>{html.escape(name)}</code> from {user_link(user)}…",
                parse_mode=ParseMode.HTML, message_thread_id=m.message_thread_id if m.is_topic_message else None)
        try:
            tg_file = await doc.get_file()
            buf = io.BytesIO()
            await tg_file.download_to_memory(buf)
            result = await self.vt.check_file(buf.getvalue(), name)
        except Exception as e:
            log.warning("Could not scan file: %s", e)
            result = None
        if waiting is not None:
            await self.delete_own(ctx, waiting.message_id)

        if result is None:
            await self.notify(ctx, m, f"{user_link(user)}, <code>{html.escape(name)}</code> couldn't be verified, so it wasn't posted. Try again later or share a link.")
            await self.log_event(ctx, f"❔ File could not be verified, not posted: {user_link(user)} → <code>{html.escape(name)}</code>")
            return
        malicious, total = result
        if malicious >= VT_MALICIOUS_THRESHOLD:
            await self.ban(ctx, user.id)
            await self.notify(ctx, m, "⚠️ A malicious file was blocked and its sender banned.")
            await self.log_event(ctx, f"☣️ <b>Malicious file</b> ({malicious}/{total}), sender banned: {user_link(user)} → <code>{html.escape(name)}</code>")
            return
        caption = f"📎 Shared by {user_link(user)} · ✅ VirusTotal: {malicious}/{total}"
        if m.caption:
            caption += "\n\n" + html.escape(m.caption)
        await self.act("repost the file with a scanned note", ctx.bot.send_document,
                       self.group, doc.file_id, caption=caption[:1024], parse_mode=ParseMode.HTML,
                       message_thread_id=m.message_thread_id if m.is_topic_message else None)
        await self.log_event(ctx, f"📎 File clean ({malicious}/{total}), posted: {user_link(user)} → <code>{html.escape(name)}</code>")

    # -- private file submission --
    def help_text(self) -> str:
        return (f"⚓ <b>{html.escape(self.title)}</b>\n\n"
                "Members can't post files in the group directly. Send the file to me here: "
                "I'll scan it with VirusTotal and, if it's clean, post it to the group for you.\n\n"
                "Executables (.exe, .apk, .msi, ...) aren't allowed. Max size: 20 MB.")

    DEFAULT_RULES = ("Be respectful", "English is the common language", "Use the right topic",
                     "No piracy", "No malware", "No spam or scams",
                     "Files go through me (send them here)", "No shortened links", "No unsolicited DMs")

    async def private_rules(self, update: Update, ctx) -> None:
        if not (update.effective_chat and update.effective_chat.type == "private" and update.effective_message):
            return
        rules = self.cfg.get("rules_summary") or self.DEFAULT_RULES
        text = (f"📜 <b>{html.escape(self.name)} rules, in short</b>\n\n"
                + "\n".join(f"{i}. {html.escape(r)}" for i, r in enumerate(rules, 1)))
        if self.cfg.get("rules_link"):
            text += f"\n\n👉 Full rules: {self.cfg['rules_link']}"
        await update.effective_message.reply_text(text, parse_mode=ParseMode.HTML, disable_web_page_preview=True)

    async def private_help(self, update: Update, ctx) -> None:
        if update.effective_chat and update.effective_chat.type == "private" and update.effective_message:
            await update.effective_message.reply_text(self.help_text(), parse_mode=ParseMode.HTML)

    async def private_file(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        m = update.effective_message
        user = m.from_user
        doc = m.document
        name = doc.file_name or "file"
        member = None
        for attempt in range(3):  # retry on a slow network; an error must not count as "not a member"
            try:
                member = await ctx.bot.get_chat_member(self.group, user.id)
                break
            except TelegramError as e:
                log.warning("Could not check membership (attempt %s) %s: %s", attempt + 1, user.id, e)
                await asyncio.sleep(2)
        else:
            await m.reply_text("I couldn't check your membership right now. Please try again in a minute.")
            return
        allowed = (ChatMember.MEMBER, ChatMember.ADMINISTRATOR, ChatMember.OWNER, ChatMember.RESTRICTED)
        if not member or member.status not in allowed or (member.status == ChatMember.RESTRICTED and not member.can_send_messages):
            await m.reply_text(f"You need to be a {self.name} member who can post to share files.")
            return
        if user.id not in self.admins and self.store.is_new(user.id):
            await m.reply_text("New members can share files after their first 24 hours.")
            return
        if not self.vt:
            await m.reply_text("The scanner is offline right now. Please share a GitHub/Gist link instead.")
            return
        if is_dangerous_file(name):
            await m.reply_text(f"Executable files aren't allowed in {self.name}.")
            await self.log_event(ctx, f"🚫 Executable file rejected in private: {user_link(user)} → <code>{html.escape(name)}</code>")
            return
        if doc.file_size and doc.file_size > MAX_FILE_SIZE:
            await m.reply_text("Files over 20 MB can't be scanned. Please share a link instead.")
            return
        if user.id in self.dm_scanning:
            await m.reply_text("Please wait, your previous file is still being scanned.")
            return
        self.dm_scanning.add(user.id)
        try:
            await m.reply_text(f"🔍 Scanning {name}… new files can take up to 10 minutes.")
            data = b""
            try:
                tg_file = await with_retry(doc.get_file)
                buf = io.BytesIO()
                await tg_file.download_to_memory(buf)
                data = buf.getvalue()
            except Exception as e:
                log.warning("Could not download private file: %s", e)
            # Encrypted archives can't be scanned inside: a well-known malware distribution trick
            if data and is_encrypted_zip(data):
                await m.reply_text("🔒 Password-protected archives can't be scanned, so they aren't allowed. "
                                   "Please share the files without a password.")
                await self.log_event(ctx, f"🔒 Encrypted archive rejected: {user_link(user)} → <code>{html.escape(name)}</code>")
                return
            result = None
            if data:
                try:
                    result = await self.vt.check_file(data, name)
                except Exception as e:
                    log.warning("Could not scan private file: %s", e)
            if result is None:
                await m.reply_text("I couldn't verify this file, so it wasn't posted. Please try again later.")
                await self.log_event(ctx, f"❔ Private file could not be verified: {user_link(user)} → <code>{html.escape(name)}</code>")
                return
            malicious, total = result
            if malicious >= VT_MALICIOUS_THRESHOLD:
                banned = await self.ban(ctx, user.id)
                await m.reply_text("⚠️ This file was flagged as malicious."
                                   + (f" You have been removed from {self.name}." if banned else ""))
                await self.log_event(ctx, f"☣️ <b>Malicious file sent in private</b> ({malicious}/{total}), sender banned: {user_link(user)} → <code>{html.escape(name)}</code>")
                return
            # VirusTotal tags: encrypted (including 7z/rar) or Office document with macros
            try:
                tags = await self.vt.tags(data)
            except Exception as e:
                log.warning("Could not fetch tags: %s", e)
                tags = set()
            if "encrypted" in tags:
                await m.reply_text("🔒 Encrypted files can't be scanned, so they aren't allowed.")
                await self.log_event(ctx, f"🔒 Encrypted file rejected (VirusTotal): {user_link(user)} → <code>{html.escape(name)}</code>")
                return
            if "macros" in tags:
                await m.reply_text("📄 Documents with macros aren't allowed (a common malware trick). "
                                   "Please share a macro-free version or a PDF.")
                await self.log_event(ctx, f"📄 Document with macros rejected: {user_link(user)} → <code>{html.escape(name)}</code>")
                return
            caption = f"📎 Shared by {user_link(user)} · ✅ VirusTotal: {malicious}/{total}"
            if m.caption:
                caption += "\n\n" + html.escape(m.caption)
            if await self.act("post the file to the group", ctx.bot.send_document, self.group, doc.file_id,
                              caption=caption[:1024], parse_mode=ParseMode.HTML):
                await m.reply_text(f"✅ Clean ({malicious}/{total}). Posted to {self.name}.")
            else:
                await m.reply_text(f"✅ Clean ({malicious}/{total}). The bot is in test mode, so it wasn't posted; "
                                   f"please share it in the group yourself.")
            await self.log_event(ctx, f"📎 Private file clean ({malicious}/{total}), posted to the group: {user_link(user)} → <code>{html.escape(name)}</code>")
        finally:
            self.dm_scanning.discard(user.id)

    # -- lifecycle --
    async def on_startup(self, app: Application) -> None:
        class _Ctx:  # lightweight context for calls outside jobs
            bot = app.bot
        await self.refresh_admins(_Ctx)
        if app.bot.username:  # links to the bot itself are never external invites
            self.allowed_tme.add(app.bot.username.lower())
        app.job_queue.run_repeating(self.refresh_admins, interval=600, first=600)
        if self.cfg.get("heartbeat", True):
            app.job_queue.run_repeating(self.heartbeat, interval=300, first=5)
        if self.cfg.get("dependency_check", True):
            app.job_queue.run_repeating(self.check_dependencies, interval=7 * 86400, first=120)
        # Every Monday 10:00 (local time); in PTB days are 0=Sunday, 1=Monday
        from datetime import time as clock
        local = datetime.now().astimezone().tzinfo
        if self.cfg.get("weekly_release_digest", True):
            app.job_queue.run_daily(self.weekly_releases, time=clock(10, 0, tzinfo=local), days=(1,))
        if self.cfg.get("conversation_starters", True):
            app.job_queue.run_daily(self.post_conversation_starter, time=clock(11, 0, tzinfo=local), days=(1,), data="monday")
            app.job_queue.run_daily(self.post_conversation_starter, time=clock(17, 0, tzinfo=local), days=(5,), data="friday")
        status = "on" if self.vt else "OFF (no key: files are blocked, links are not scanned)"
        counts = self.store.sample_counts()
        learning = (f"{'on' if self.classifier.active else 'waiting for samples'} "
                    f"({counts['spam']} spam / {counts['ham']} normal samples)") if self.cfg.get("learning_filter", True) else "off"
        dry = ("\n\n🧪 <b>DRY RUN</b>: nothing is deleted, nobody is banned, muted or declined. Entries "
               "starting with “DRY RUN — would have” show what the bot would have done.") if self.dry_run else ""
        if self.dry_run:
            log.warning("DRY RUN: no destructive actions will be taken, only logged")
        try:
            await app.bot.send_message(self.cfg["log_channel_id"],
                                       f"⚓ {html.escape(self.title)} started. VirusTotal: {status}. "
                                       f"Learning filter: {learning}{dry}",
                                       parse_mode=ParseMode.HTML)
        except TelegramError as e:
            log.warning("Could not post the startup message: %s", e)
        log.info("Guard running. Admins: %s", self.admins)

    async def on_my_member_update(self, update: Update, ctx) -> None:
        # Leave if the bot is added to any other group
        d = update.my_chat_member
        if d and d.chat.id not in (self.group, self.cfg["log_channel_id"]) and d.chat.type != "private" \
                and d.new_chat_member.status in (ChatMember.MEMBER, ChatMember.ADMINISTRATOR):
            try:
                await ctx.bot.leave_chat(d.chat.id)
            except TelegramError:
                pass


def main() -> None:
    cfg = load_config()
    set_data_dir(resolve_data_dir(cfg))
    guard = Guard(cfg)
    # Generous timeouts for slow or unstable connections
    app = (Application.builder().token(cfg["bot_token"])
           .connect_timeout(20).read_timeout(30).write_timeout(60).pool_timeout(20)
           .get_updates_connect_timeout(20).get_updates_read_timeout(40)
           .post_init(guard.on_startup).build())
    app.add_handler(TypeHandler(Update, guard.reset_dry_run), group=-1)  # runs before every other handler
    app.add_handler(ChatMemberHandler(guard.on_member_update, ChatMemberHandler.CHAT_MEMBER))
    app.add_handler(ChatMemberHandler(guard.on_my_member_update, ChatMemberHandler.MY_CHAT_MEMBER))
    app.add_handler(ChatJoinRequestHandler(guard.on_join_request))
    # Reaction updates only reach bots that are admins of the group
    app.add_handler(MessageReactionHandler(guard.on_reaction,
                                           message_reaction_types=MessageReactionHandler.MESSAGE_REACTION_UPDATED))
    app.add_handler(CallbackQueryHandler(guard.on_captcha_answer, pattern=r"^cap:\d+:[0-3]$"))
    app.add_handler(CallbackQueryHandler(guard.on_dm_captcha_answer, pattern=r"^dm:\d+:[0-3]$"))
    app.add_handler(CallbackQueryHandler(guard.on_learn_button, pattern=r"^lrn:\d+:[sh]$"))
    app.add_handler(CommandHandler("rules", guard.private_rules, filters=filters.ChatType.PRIVATE))
    if cfg.get("ardupilot_params"):
        app.add_handler(CommandHandler("param", guard.param_command,
                                       filters=filters.ChatType.PRIVATE | filters.ChatType.GROUPS))
    app.add_handler(CommandHandler("samples", guard.samples_command,
                                   filters=filters.ChatType.PRIVATE | filters.ChatType.GROUPS))
    app.add_handler(MessageHandler(filters.ChatType.PRIVATE & filters.Document.ALL, guard.private_file))
    app.add_handler(MessageHandler(filters.ChatType.PRIVATE & ~filters.Document.ALL, guard.private_help))
    app.add_handler(MessageHandler(filters.StatusUpdate.NEW_CHAT_MEMBERS | filters.StatusUpdate.LEFT_CHAT_MEMBER,
                                   guard.on_service_message))
    app.add_handler(CommandHandler("report", guard.report, filters=filters.ChatType.GROUPS))
    app.add_handler(CommandHandler(list(Guard.MOD_COMMANDS), guard.moderate, filters=filters.ChatType.GROUPS))
    app.add_handler(MessageHandler(filters.ChatType.GROUPS & ~filters.StatusUpdate.ALL, guard.on_message))
    # drop_pending_updates=False: requests and messages that arrived while the bot was offline
    # (Telegram keeps them for 24 hours) are processed at startup, so malicious links posted
    # during downtime still get cleaned up.
    # bootstrap_retries=-1: if there is no connection at startup, keep retrying instead of crashing
    # allowed_updates=ALL_TYPES includes "message_reaction" and "chat_member", which Telegram only
    # sends when they are asked for explicitly.
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=False, bootstrap_retries=-1)


if __name__ == "__main__":
    main()
