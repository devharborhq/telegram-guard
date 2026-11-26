"""Tests for the pure helper functions in guard.py (no Telegram connection needed)."""
import io
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from telegram import Chat, InlineKeyboardButton, InlineKeyboardMarkup, Message, MessageEntity

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import guard  # noqa: E402


# --- link extraction ---------------------------------------------------------------
def _message(text=None, entities=None, caption=None, caption_entities=None, reply_markup=None):
    return Message(message_id=1, date=datetime.now(timezone.utc), chat=Chat(id=-1, type="supergroup"),
                   text=text, entities=entities, caption=caption, caption_entities=caption_entities,
                   reply_markup=reply_markup)


def test_extract_links_from_url_entity():
    text = "see https://example.com/page now"
    m = _message(text, [MessageEntity(MessageEntity.URL, 4, len("https://example.com/page"))])
    assert guard.extract_links(m) == ["https://example.com/page"]


def test_extract_links_from_text_link_caption_and_buttons():
    m = _message(caption="click here", caption_entities=[MessageEntity(MessageEntity.TEXT_LINK, 0, 5, url="https://evil.top/x")],
                 reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("go", url="https://button.example/")]]))
    assert guard.extract_links(m) == ["https://evil.top/x", "https://button.example/"]


def test_extract_links_none():
    assert guard.extract_links(_message("just text")) == []


def test_links_in_text():
    assert guard.links_in_text("visit example.com/a and https://t.me/spam") == ["example.com/a", "https://t.me/spam"]
    assert guard.links_in_text(None) == []
    assert guard.links_in_text("no links here") == []


# --- durations -----------------------------------------------------------------------
@pytest.mark.parametrize("text,expected", [
    ("30m", 1800), ("2h", 7200), ("1d", 86400), ("1w", 604800), (" 3H ", 10800),
    (None, 3600), ("", 3600), ("soon", None), ("10x", None), ("12345m", None),
])
def test_parse_duration(text, expected):
    assert guard.parse_duration(text) == expected


def test_parse_duration_custom_default():
    assert guard.parse_duration(None, default=60) == 60


@pytest.mark.parametrize("seconds,expected", [
    (60, "1 minute"), (600, "10 minutes"), (3600, "1 hour"), (7200, "2 hours"),
    (86400, "1 day"), (604800, "1 week"), (1209600, "2 weeks"), (5400, "90 minutes"),
])
def test_format_duration(seconds, expected):
    assert guard.format_duration(seconds) == expected


# --- impersonation / spam names ------------------------------------------------------
def test_brand_keyword():
    assert guard.brand_keyword("Code Harbor") == "codeharbor"
    assert guard.brand_keyword("My-Group 1") == "mygroupi"
    assert guard.brand_keyword("ab") is None
    assert guard.brand_keyword(None) is None


@pytest.mark.parametrize("names", [
    ("Admin", None), ("Group Support", None), ("John", "official_helpdesk"),
    ("Adm1n Team", None), ("CustomerService", None), ("MySupportTeam", None),
])
def test_is_impersonation_generic(names):
    assert guard.is_impersonation(*names)


@pytest.mark.parametrize("names", [("Stafford", None), ("Alice", "alice_dev"), (None, None), ("Badminton fan", None)])
def test_is_not_impersonation(names):
    assert not guard.is_impersonation(*names)


def test_is_impersonation_with_brand():
    brand = guard.brand_keyword("Code Harbor")
    assert guard.is_impersonation("C0de_Harb0r", None, brand=brand)
    assert guard.is_impersonation("Bob", "codeharborhelp", brand=brand)
    assert not guard.is_impersonation("C0de_Harb0r", None)  # no brand configured
    assert not guard.is_impersonation("Bob", "bob_codes", brand=brand)


def test_is_spam_name():
    assert guard.is_spam_name("fun_to_be_with247")
    assert guard.is_spam_name("Anna", "hot.girl.99")
    assert guard.is_spam_name("Crypto Signal Pro")
    assert not guard.is_spam_name("Jane Developer", "jane_dev")
    assert not guard.is_spam_name(None)


# --- spam score -----------------------------------------------------------------------
def test_spam_score_scam_text():
    assert guard.spam_score("Earn $500 daily with passive income, DM me") >= guard.SPAM_THRESHOLD


def test_spam_score_normal_code_talk():
    assert guard.spam_score("the function returns a list, then I invest time in tests") == 0
    assert guard.spam_score(None) == 0
    assert guard.spam_score("") == 0


def test_spam_score_new_member_threshold():
    score = guard.spam_score("dm me and join my channel")
    assert score == 2
    assert guard.SPAM_THRESHOLD_NEW <= score < guard.SPAM_THRESHOLD


# --- domains and links ----------------------------------------------------------------
def test_domain_of():
    assert guard.domain_of("https://www.Example.com/x") == "example.com"
    assert guard.domain_of("example.org/path") == "example.org"


@pytest.mark.parametrize("link,expected", [
    ("https://bit.ly/abc", True), ("t.co/xyz", True), ("https://www.tinyurl.com/q", True),
    ("https://github.com/x", False), ("https://notbit.ly/", False),
])
def test_is_shortener(link, expected):
    assert guard.is_shortener(link) is expected


def test_registered_domain():
    assert guard.registered_domain("sub.example.co.uk") == "example.co.uk"
    assert guard.registered_domain("a.b.example.com") == "example.com"
    assert guard.registered_domain("example.com") == "example.com"


def test_is_trusted_domain():
    assert guard.is_trusted_domain("github.com")
    assert guard.is_trusted_domain("docs.python.org")
    assert not guard.is_trusted_domain("someone.github.io")
    assert not guard.is_trusted_domain("evilgithub.com")


def test_is_external_invite():
    allowed = {"mygroup", "my_guard_bot"}
    assert guard.is_external_invite("https://t.me/othergroup", allowed)
    assert guard.is_external_invite("telegram.me/+AbCdEf", allowed)
    assert not guard.is_external_invite("https://t.me/MyGroup/123", allowed)
    assert not guard.is_external_invite("https://t.me/", allowed)
    assert not guard.is_external_invite("https://example.com/othergroup", allowed)


def test_suspicious_domain_reason():
    assert "punycode" in guard.suspicious_domain_reason("xn--80ak6aa92e.com")
    assert ".xyz" in guard.suspicious_domain_reason("free-airdrop.xyz")
    assert "telegram" in guard.suspicious_domain_reason("telegram-login.com")
    assert guard.suspicious_domain_reason("airdrop-news.com") is None  # lure word, but normal TLD
    assert guard.suspicious_domain_reason("github.com") is None
    assert guard.suspicious_domain_reason("example.com") is None


def test_suspicious_domain_reason_with_brand():
    brand = guard.brand_keyword("Code Harbor")
    assert "codeharbor" in guard.suspicious_domain_reason("codeharbor-login.net", brand)
    assert "codeharbor" in guard.suspicious_domain_reason("codeharbor.top", brand)
    assert guard.suspicious_domain_reason("codeharbor-login.net") is None  # no brand configured


# --- files ----------------------------------------------------------------------------
@pytest.mark.parametrize("name,expected", [
    ("setup.exe", True), ("Invoice.PDF.exe", True), ("app.apk", True), ("script.ps1 ", True),
    ("notes.pdf", False), ("code.zip", False), ("", False), (None, False),
])
def test_is_dangerous_file(name, expected):
    assert guard.is_dangerous_file(name) is expected


def _zip(encrypted: bool) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hello")
    data = bytearray(buf.getvalue())
    if encrypted:
        # zipfile can't write encrypted archives; set the "encrypted" flag bit in the
        # central directory header (general purpose flag at offset 8), which is what infolist() reads.
        cd = data.find(b"PK\x01\x02")
        data[cd + 8] |= 0x1
    return bytes(data)


def test_is_encrypted_zip():
    assert guard.is_encrypted_zip(_zip(encrypted=True))
    assert not guard.is_encrypted_zip(_zip(encrypted=False))
    assert not guard.is_encrypted_zip(b"not a zip at all")


# --- misc -----------------------------------------------------------------------------
def test_already_done():
    assert guard.already_done(Exception("Bad Request: USER_ALREADY_PARTICIPANT"))
    assert not guard.already_done(Exception("Forbidden: bot was blocked"))


def test_load_config_minimal(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"bot_token": "123:abc", "group_id": "-123", "log_channel_id": -456, '
                    '"virustotal_api_key": "YOUR_VIRUSTOTAL_API_KEY", "group_username": "@MyGroup"}', encoding="utf-8")
    cfg = guard.load_config(path)
    assert cfg["group_id"] == -123 and cfg["log_channel_id"] == -456
    assert cfg["virustotal_api_key"] is None  # placeholder counts as empty
    assert cfg["group_username"] == "MyGroup"
    assert cfg["heartbeat"] is True and cfg["group_captcha"] is False
    assert cfg["resources_topic_id"] is None


def test_load_config_missing_required(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"bot_token": "YOUR_BOT_TOKEN", "group_id": "", "log_channel_id": "1"}', encoding="utf-8")
    with pytest.raises(SystemExit):
        guard.load_config(path)


def test_update_blockers_finds_pinning_package():
    from importlib import metadata
    req = [r for r in (metadata.requires("python-telegram-bot") or []) if r.startswith("httpx") and "extra" not in r]
    assert req, "python-telegram-bot should depend on httpx"
    # A version far beyond any upper bound is held back by python-telegram-bot ...
    assert any(b.startswith("python-telegram-bot") for b in guard.update_blockers("httpx", "99.0"))
    # ... while the installed version is always allowed.
    assert guard.update_blockers("httpx", metadata.version("httpx")) == []
