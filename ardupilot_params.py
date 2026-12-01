"""ArduPilot parameter lookup for the /param command.

  /param FS_THR_ENABLE          -> description, values, range, docs link (Copter first, then Plane, Rover, Sub)
  /param plane ARSPD_USE        -> look in one vehicle only
  /param BATT_FS*               -> list parameters that start with BATT_FS
  /param low battery            -> search parameter names and descriptions for these words

The data is ArduPilot's own machine-readable parameter list (the one their docs are built from),
downloaded on first use and cached for a week. If a refresh fails, the old copy is used.
"""
from __future__ import annotations

import asyncio
import difflib
import html
import json
import logging
import re
import time
from pathlib import Path
from typing import Awaitable, Callable

import httpx

log = logging.getLogger(__name__)

VEHICLES = {"copter": "ArduCopter", "plane": "ArduPlane", "rover": "Rover", "sub": "ArduSub"}
ALIASES = {"heli": "copter", "quad": "copter", "multirotor": "copter", "drone": "copter",
           "fixedwing": "plane", "vtol": "plane", "quadplane": "plane",
           "boat": "rover", "car": "rover", "ugv": "rover"}
SOURCE_URL = "https://autotest.ardupilot.org/Parameters/{}/apm.pdef.json"
DOCS_URL = "https://ardupilot.org/{}/docs/parameters.html#{}"
MAX_AGE = 7 * 86400          # refresh the cached list once a week
RETRY_AFTER = 300            # after a failed first download, wait this long before trying again
KEEP_FIELDS = ("DisplayName", "Description", "Values", "Bitmask", "Range", "Units", "Increment",
               "RebootRequired", "ReadOnly")
MAX_LIST = 25                # names shown for a prefix or word search
MAX_VALUES = 16              # value / bitmask lines shown for one parameter
MAX_DESCRIPTION = 700
# The data follows ArduPilot's latest code; people on older firmware still ask for the old names
RENAMED = {"ARMING_CHECK": "ARMING_SKIPCHK"}
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*\*?$")

USAGE = ("🛩 <b>ArduPilot parameter lookup</b>\n\n"
         "<code>/param FS_THR_ENABLE</code> · what a parameter does\n"
         "<code>/param plane ARSPD_USE</code> · pick the vehicle (copter, plane, rover, sub)\n"
         "<code>/param BATT_FS*</code> · list parameters by prefix\n"
         "<code>/param low battery</code> · search by words")

Fetcher = Callable[[str], Awaitable[bytes]]


def flatten(raw: dict) -> dict[str, dict]:
    """apm.pdef.json groups parameters by prefix ({"BATT_": {"BATT_LOW_VOLT": {...}}}); flatten it
    to {name: fields}, keeping only the fields the command shows."""
    out: dict[str, dict] = {}
    for group in raw.values():
        if not isinstance(group, dict):
            continue
        for name, fields in group.items():
            if isinstance(fields, dict) and "Description" in fields:
                out[name.upper()] = {k: fields[k] for k in KEEP_FIELDS if k in fields}
    return out


def parse_args(args: list[str]) -> tuple[str | None, str]:
    """Split the command arguments into (vehicle or None, query)."""
    if args:
        first = args[0].lower()
        vehicle = first if first in VEHICLES else ALIASES.get(first)
        if vehicle and len(args) > 1:
            return vehicle, " ".join(args[1:]).strip()
    return None, " ".join(args).strip()


def docs_link(vehicle: str, name: str) -> str:
    return DOCS_URL.format(vehicle, name.lower().replace("_", "-"))


def suggestions(query: str, table: dict[str, dict], n: int = 5) -> list[str]:
    """Close names for a typo ("FS_THR_ENABL") plus names containing the query."""
    q = query.upper().rstrip("*")
    close = difflib.get_close_matches(q, list(table), n=n, cutoff=0.75)
    contains = sorted(k for k in table if q in k and k not in close)
    return (close + contains)[:n]


def word_search(words: list[str], table: dict[str, dict]) -> list[str]:
    """Parameters whose name, display name or description contain every word; matches in the
    name or display name come first."""
    words = [w.lower() for w in words if w]
    strong, weak = [], []
    for name, p in table.items():
        title = f"{name} {p.get('DisplayName', '')}".lower()
        full = f"{title} {p.get('Description', '')}".lower()
        if all(w in title for w in words):
            strong.append(name)
        elif all(w in full for w in words):
            weak.append(name)
    # BATT_LOW_VOLT before BATT2_LOW_VOLT ... BATT9_LOW_VOLT: the numbered copies are rarely wanted
    def order(name: str):
        return (bool(re.search(r"\d", name)), name)
    return sorted(strong, key=order) + sorted(weak, key=order)


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def format_param(name: str, p: dict, vehicle: str) -> str:
    e = html.escape
    lines = [f"🛩 <b>{e(name)}</b> · {vehicle.capitalize()}"]
    if p.get("DisplayName"):
        lines.append(f"<i>{e(p['DisplayName'])}</i>")
    lines += ["", e(_clip(p.get("Description", ""), MAX_DESCRIPTION))]

    for key, title in (("Values", "Values"), ("Bitmask", "Bitmask (add the bits you want)")):
        items = p.get(key)
        if isinstance(items, dict) and items:
            def order(k: str):
                try:
                    return (0, float(k))
                except ValueError:
                    return (1, k)
            keys = sorted(items, key=order)
            lines += ["", f"<b>{title}:</b>"]
            for k in keys[:MAX_VALUES]:
                shown = f"bit {k}" if key == "Bitmask" else k
                lines.append(f"<code>{e(shown)}</code> {e(_clip(items[k], 90))}")
            if len(keys) > MAX_VALUES:
                lines.append(f"… and {len(keys) - MAX_VALUES} more")

    rng, units, step = p.get("Range"), p.get("Units"), p.get("Increment")
    if isinstance(rng, dict) and ("low" in rng or "high" in rng):
        txt = f"{rng.get('low', '?')} … {rng.get('high', '?')}"
        if units:
            txt += f" {units}"
        if step:
            txt += f" (step {step})"
        lines += ["", f"<b>Range:</b> {e(txt)}"]
    elif units:
        lines += ["", f"<b>Units:</b> {e(units)}"]

    if str(p.get("RebootRequired", "")).lower() == "true":
        lines.append("⚠️ Reboot needed after changing it")
    if str(p.get("ReadOnly", "")).lower() == "true":
        lines.append("🔒 Read-only")
    lines += ["", f"📖 {docs_link(vehicle, name)}"]
    return "\n".join(lines)


def format_list(names: list[str], table: dict[str, dict], vehicle: str, header: str) -> str:
    e = html.escape
    lines = [header, ""]
    for n in names[:MAX_LIST]:
        lines.append(f"<code>{e(n)}</code> · {e(_clip(table[n].get('DisplayName', ''), 60))}")
    if len(names) > MAX_LIST:
        lines.append(f"… and {len(names) - MAX_LIST} more, narrow it down a bit")
    lines += ["", f"Details: <code>/param {'' if vehicle == 'copter' else vehicle + ' '}NAME</code>"]
    return "\n".join(lines)


async def _http_fetch(url: str) -> bytes:
    async with httpx.AsyncClient(timeout=90, follow_redirects=True) as client:
        r = await client.get(url)
        r.raise_for_status()
        return r.content


class ParamStore:
    """Per-vehicle parameter tables: memory, then the cache file, then a download."""

    def __init__(self, cache_dir: Path, fetch: Fetcher | None = None, max_age: float = MAX_AGE):
        self.cache_dir = Path(cache_dir)
        self.fetch = fetch or _http_fetch
        self.max_age = max_age
        self._tables: dict[str, tuple[float, dict[str, dict]]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._failed: dict[str, float] = {}

    def _file(self, vehicle: str) -> Path:
        return self.cache_dir / f"{vehicle}.json"

    async def table(self, vehicle: str) -> dict[str, dict] | None:
        now = time.time()
        loaded = self._tables.get(vehicle)
        if loaded and now - loaded[0] < self.max_age:
            return loaded[1]
        async with self._locks.setdefault(vehicle, asyncio.Lock()):
            loaded = self._tables.get(vehicle)
            if loaded and now - loaded[0] < self.max_age:
                return loaded[1]
            path = self._file(vehicle)
            cached, age = None, None
            if path.exists():
                try:
                    cached = json.loads(path.read_text(encoding="utf-8"))
                    age = path.stat().st_mtime
                except (OSError, ValueError) as e:
                    log.warning("Parameter cache for %s unreadable: %s", vehicle, e)
            if cached and age and now - age < self.max_age:
                self._tables[vehicle] = (age, cached)
                return cached
            if not cached and now - self._failed.get(vehicle, 0) < RETRY_AFTER:
                return None  # the download just failed: don't hammer the server on every command
            try:
                raw = json.loads(await self.fetch(SOURCE_URL.format(VEHICLES[vehicle])))
                fresh = flatten(raw)
                if not fresh:
                    raise ValueError("empty parameter list")
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(fresh, separators=(",", ":")), encoding="utf-8")
                self._tables[vehicle] = (now, fresh)
                return fresh
            except Exception as e:  # network down, bad JSON: fall back to the old copy
                log.warning("Could not refresh ArduPilot %s parameters: %r", vehicle, e)
                self._failed[vehicle] = now
                if cached:
                    # Try again in an hour, not on every command
                    self._tables[vehicle] = (now - self.max_age + 3600, cached)
                    return cached
                return None

    async def answer(self, args: list[str]) -> str:
        vehicle, query = parse_args(args)
        if not query:
            return USAGE
        order = [vehicle] if vehicle else list(VEHICLES)
        is_name = bool(NAME_RE.match(query)) and ("_" in query or query.endswith("*") or query.isupper())

        if is_name:
            name = query.upper()
            best: tuple[str, list[str]] | None = None
            missing = 0
            for v in order:
                table = await self.table(v)
                if table is None:
                    missing += 1
                    continue
                if name.endswith("*"):
                    hits = sorted(k for k in table if k.startswith(name[:-1]))
                    if hits:
                        return format_list(hits, table, v, f"🛩 <b>{html.escape(name)}</b> · {v.capitalize()}, "
                                                           f"{len(hits)} parameter{'s' if len(hits) != 1 else ''}")
                    continue
                if name in table:
                    return format_param(name, table[name], v)
                new = RENAMED.get(name)
                if new and new in table:
                    return (f"ℹ️ <code>{html.escape(name)}</code> was renamed to <code>{new}</code> in recent "
                            f"ArduPilot versions; older firmware still uses the old name.\n\n"
                            + format_param(new, table[new], v))
                if best is None:
                    close = suggestions(name, table)
                    if close:
                        best = (v, close)
            if missing == len(order):
                return "⚠️ Couldn't load the ArduPilot parameter list right now, try again in a bit."
            where = vehicle.capitalize() if vehicle else "Copter, Plane, Rover or Sub"
            msg = f"🤔 No parameter called <code>{html.escape(name)}</code> in {where}."
            if best:
                v, close = best
                prefix = "" if v == "copter" else f"{v} "
                msg += "\nDid you mean: " + ", ".join(f"<code>/param {prefix}{html.escape(c)}</code>" for c in close)
            return msg

        words = query.split()
        for v in order:
            table = await self.table(v)
            if table is None:
                continue
            hits = word_search(words, table)
            if hits:
                return format_list(hits, table, v, f"🔎 <b>{html.escape(query)}</b> · {v.capitalize()}, "
                                                   f"{len(hits)} match{'es' if len(hits) != 1 else ''}")
        return f"🤔 Nothing matches <b>{html.escape(query)}</b>. Try a shorter word or a name prefix like <code>BATT_*</code>."
