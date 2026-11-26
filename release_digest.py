"""Weekly release digest: fresh releases from popular, long-established open-source projects,
rendered as an image plus an HTML caption.

  python release_digest.py   -> writes digest.png and digest.txt (for trying it out)
The bot posts this once a week (see "weekly_release_digest" in config.json).
"""
from __future__ import annotations

import html
import io
import json
import os
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

BASE_DIR = Path(__file__).resolve().parent
W, H = 1280, 720
NAVY, WHITE, MUTED, ACCENT = (8, 22, 48), (230, 241, 247), (157, 179, 200), (94, 234, 212)
LANG_COLORS = {"Python": (53, 114, 165), "JavaScript": (241, 224, 90), "TypeScript": (49, 120, 198), "Rust": (222, 165, 132),
               "Go": (0, 173, 216), "C++": (243, 75, 125), "C": (85, 85, 85), "Java": (176, 114, 25), "Kotlin": (169, 123, 255),
               "Swift": (240, 81, 56), "Shell": (137, 224, 81), "C#": (23, 134, 0), "Zig": (236, 145, 92), "Dart": (0, 180, 171)}
# Filter out repos created to farm stars, useless ones, or risky ones
BLOCKLIST = re.compile(r"airdrop|crack|keygen|cheat|hack(ed)?[-_ ]?tool|free[-_ ]?(robux|vbucks|nitro)|stealer|"
                       r"exploit[-_ ]?kit|mod[-_ ]?apk|bypass|giveaway|token[-_ ]?grab", re.I)

# Font candidates per style: Windows (Segoe UI / Cascadia), then common Linux and macOS fonts.
_FONT_FILES = {
    "black": ["seguibl.ttf", "DejaVuSans-Bold.ttf", "Arial Bold.ttf"],
    "semibold": ["seguisb.ttf", "DejaVuSans-Bold.ttf", "Arial Bold.ttf"],
    "regular": ["segoeui.ttf", "DejaVuSans.ttf", "Arial.ttf"],
    "mono": ["CascadiaCode.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"],
    "symbol": ["seguisym.ttf", "DejaVuSans.ttf", "Arial Unicode.ttf"],
}


def _font_dirs() -> list[Path]:
    dirs = []
    windir = os.environ.get("WINDIR")
    if windir:
        dirs.append(Path(windir) / "Fonts")
    dirs += [Path("/usr/share/fonts/truetype/dejavu"), Path("/usr/share/fonts/dejavu"),
             Path("/Library/Fonts"), Path("/System/Library/Fonts"), Path("/System/Library/Fonts/Supplemental")]
    return dirs


def _font(style: str, size: int):
    for name in _FONT_FILES[style]:
        for d in _font_dirs():
            if (d / name).exists():
                try:
                    return ImageFont.truetype(str(d / name), size)
                except OSError:
                    continue
    return ImageFont.load_default(size)


def _github(path: str) -> dict:
    req = urllib.request.Request(f"https://api.github.com/{path}",
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "telegram-guard-digest"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def is_trustworthy(r: dict) -> tuple[bool, str]:
    """Filter out repos with bought stars (often malware bait).

    In genuinely popular projects the watcher count is roughly 1% of the stars; repos with fake
    stars have a handful of watchers against thousands of stars. The owner should also be an
    established account.
    """
    detail = _github(f"repos/{r['full_name']}")
    stars = max(detail["stargazers_count"], 1)
    watchers = detail.get("subscribers_count", 0)
    if watchers / stars < 0.006:
        return False, f"watcher/star ratio too low ({watchers}/{stars})"
    if detail["forks_count"] / stars > 0.3:
        return False, "abnormal fork ratio"
    owner = detail["owner"]
    if owner["type"] != "Organization":
        user = _github(f"users/{owner['login']}")
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(user["created_at"].replace("Z", "+00:00"))).days
        if age < 730 or user.get("followers", 0) < 150:
            return False, f"owner account is new or unknown ({age} days, {user.get('followers', 0)} followers)"
    return True, "ok"


def projects(count: int = 5, candidate_limit: int = 30) -> list[dict]:
    """New releases published this week by long-established, highly starred projects.

    Freshly created repos that collect stars quickly are mostly bait with bought stars
    (see is_trustworthy), so only large projects that have been trusted for years are considered.
    """
    week = datetime.now(timezone.utc) - timedelta(days=7)
    q = urllib.parse.quote(f"stars:>15000 pushed:>{week:%Y-%m-%d} archived:false fork:false")
    results = _github(f"search/repositories?q={q}&sort=stars&order=desc&per_page=50")["items"]
    selected = []
    for r in results[:candidate_limit]:  # GitHub's unauthenticated limit: 60 requests per hour
        description = (r.get("description") or "").strip()
        if not description or BLOCKLIST.search(f"{r['full_name']} {description}"):
            continue
        try:
            release = _github(f"repos/{r['full_name']}/releases/latest")
        except Exception:
            continue  # project doesn't publish releases
        if release.get("draft") or release.get("prerelease") or not release.get("published_at"):
            continue
        if datetime.fromisoformat(release["published_at"].replace("Z", "+00:00")) < week:
            continue
        selected.append({"name": r["full_name"], "link": release["html_url"], "stars": r["stargazers_count"],
                         "language": r.get("language") or "—", "description": description,
                         "version": (release.get("tag_name") or "").strip()[:24]})
        if len(selected) == count:
            break
    return selected


def _truncate(text: str, d, f, width: int) -> str:
    if d.textlength(text, font=f) <= width:
        return text
    while text and d.textlength(text + "…", font=f) > width:
        text = text[:-1]
    return text.rstrip() + "…"


def _clean(text: str) -> str:
    """Only characters the font can draw go into the image (so emojis etc. don't become boxes)."""
    return re.sub(r"[^\x20-\x7E -ɏ‐-‧]", "", text).strip()


def image(items: list[dict], community_name: str | None = None, logo: str | None = None) -> bytes:
    img = Image.new("RGBA", (W, H), (*NAVY, 255))
    k = Image.new("RGBA", (W, H), (0, 0, 0, 0)); dk = ImageDraw.Draw(k)
    dk.ellipse((W - 600, -380, W + 240, 380), fill=(29, 78, 216, 140))
    dk.ellipse((-280, H - 240, 360, H + 280), fill=(94, 234, 212, 40))
    img.alpha_composite(k.filter(ImageFilter.GaussianBlur(120)))
    d = ImageDraw.Draw(img)
    bold = _font("black", 40)
    semi = _font("semibold", 26)
    regular = _font("regular", 20)
    mono = _font("mono", 20)
    x_title = 64
    if logo and Path(logo).exists():  # optional round logo in the top-left corner
        logo_img = Image.open(logo).convert("RGBA").resize((52, 52), Image.LANCZOS)
        mask = Image.new("L", (52, 52), 0); ImageDraw.Draw(mask).ellipse((0, 0, 51, 51), fill=255)
        img.paste(logo_img, (64, 44), mask)
        x_title = 130
    d.text((x_title, 46), "Fresh releases this week", font=bold, fill=WHITE)
    week = datetime.now().strftime("%d %b %Y")
    subtitle = f"from popular open-source projects · {week}" + (f" · {_clean(community_name)}" if community_name else "")
    d.text((x_title + 2, 96), subtitle, font=regular, fill=MUTED)
    y = 158
    for i, p in enumerate(items, 1):
        card = Image.new("RGBA", img.size, (0, 0, 0, 0))
        ImageDraw.Draw(card).rounded_rectangle((64, y, W - 64, y + 92), radius=18, fill=(255, 255, 255, 12),
                                               outline=(255, 255, 255, 28), width=1)
        img.alpha_composite(card)
        d.text((88, y + 22), f"{i}", font=bold, fill=ACCENT)
        name = _truncate(_clean(p["name"]), d, semi, 600)
        d.text((140, y + 12), name, font=semi, fill=WHITE)
        if p.get("version"):
            d.text((150 + d.textlength(name, font=semi), y + 16), _clean(p["version"]), font=mono, fill=ACCENT)
        d.text((140, y + 52), _truncate(_clean(p["description"]), d, regular, 760), font=regular, fill=MUTED)
        color = LANG_COLORS.get(p["language"], (150, 160, 175))
        d.ellipse((W - 330, y + 22, W - 314, y + 38), fill=color)
        d.text((W - 304, y + 16), _truncate(_clean(p["language"]), d, regular, 130), font=regular, fill=WHITE)
        d.text((W - 306, y + 48), "★", font=_font("symbol", 22), fill=(251, 191, 36))
        d.text((W - 278, y + 50), f"{p['stars']:,}", font=mono, fill=(251, 191, 36))
        y += 106
    buf = io.BytesIO(); img.convert("RGB").save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def caption(items: list[dict], group_username: str | None = None) -> str:
    lines = ["📦 <b>Fresh releases this week</b>", "<i>New versions from popular open-source projects</i>", ""]
    for i, p in enumerate(items, 1):
        lines.append(f"{i}. <a href=\"{html.escape(p['link'])}\">{html.escape(p['name'])} {html.escape(p.get('version', ''))}</a>"
                     f" · ★ {p['stars']:,} · {html.escape(p['language'])}")
    lines += ["", "Already upgraded? Share what broke (or didn't)."]
    if group_username:
        lines.append(f"⚓ t.me/{html.escape(group_username)}")
    return "\n".join(lines)


def generate(community_name: str | None = None, group_username: str | None = None,
             logo: str | None = None) -> tuple[bytes, str] | None:
    items = projects()
    if len(items) < 3:
        return None
    return image(items, community_name, logo), caption(items, group_username)


if __name__ == "__main__":
    result = generate()
    if result:
        (BASE_DIR / "digest.png").write_bytes(result[0])
        (BASE_DIR / "digest.txt").write_text(result[1], encoding="utf-8")
        print(result[1])
