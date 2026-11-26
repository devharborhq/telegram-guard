"""Tests for the behaviour and evasion checks, the data folder setting and dry-run mode."""
import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from telegram import ReactionTypeEmoji, User

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import guard  # noqa: E402

# Lookalike letters, built from code points so the test source stays readable
CYR_E, CYR_A, CYR_O, CYR_P, CYR_I = "\u0435", "\u0430", "\u043e", "\u0440", "\u0456"
GREEK_O = "\u03bf"


# --- homoglyphs and mixed-script words ------------------------------------------------
def test_fold_homoglyphs_maps_lookalikes_to_latin():
    assert guard.fold_homoglyphs(f"fr{CYR_E}{CYR_E} cr{CYR_O}{CYR_P}t{GREEK_O}") == "free cropto"
    assert guard.fold_homoglyphs(f"{CYR_P}{CYR_A}y{CYR_P}{CYR_A}l") == "paypal"
    assert guard.fold_homoglyphs(None) == ""
    assert guard.fold_homoglyphs("plain text") == "plain text"


def test_fold_homoglyphs_leaves_real_cyrillic_and_greek_alone():
    for text in ("Привет всем, как дела?", "Дякую, все працює", "Καλημέρα σε όλους"):
        assert guard.fold_homoglyphs(text) == text
    # In a Cyrillic message only words that mix in Latin letters are changed
    mixed = f"Привет, это fr{CYR_E}{CYR_E} пример"
    assert guard.fold_homoglyphs(mixed) == "Привет, это free пример"


def test_mixed_script_words_flags_disguised_words():
    assert guard.mixed_script_words(f"Get fr{CYR_E}{CYR_E} USDT now") == [f"fr{CYR_E}{CYR_E}"]
    assert guard.mixed_script_words(f"{CYR_P}{CYR_A}y{CYR_P}{CYR_A}l login") == [f"{CYR_P}{CYR_A}y{CYR_P}{CYR_A}l"]


@pytest.mark.parametrize("text", [
    "Привет всем, как дела?",                       # fully Russian
    "Привіт! Хтось знає, як налаштувати Docker?",   # fully Ukrainian
    "Привет, I need help with Python",              # separate Latin and Cyrillic words
    "Use git rebase, потом git push --force",       # mixed-language sentence
    "Дякую, нiж та сiр",                            # Latin "i" typed inside Ukrainian words
    "Καλημέρα, how is the build going?",            # Greek and English
    "x = α + β",                                    # Greek letters in math
    "",
])
def test_mixed_script_words_no_false_positives(text):
    assert guard.mixed_script_words(text) == []


def test_homoglyphs_reach_the_text_rules_and_names():
    disguised = f"Claim fr{CYR_E}{CYR_E} usdt, {CYR_I}nvestment with guaranteed pr{CYR_O}fit"
    assert guard.spam_score(disguised) == guard.spam_score("Claim free usdt, investment with guaranteed profit")
    assert guard.spam_score(disguised) >= guard.SPAM_THRESHOLD
    assert "free" in guard.tokenize(f"fr{CYR_E}{CYR_E} money")
    assert guard.is_impersonation(f"{CYR_A.upper()}dmin Team")        # "Admin" with a Cyrillic A
    assert guard.is_impersonation(f"Supp{CYR_O}rt")
    assert not guard.is_impersonation("Сергей Иванов")


# --- letter spacing ---------------------------------------------------------------
def test_spaced_letter_run():
    assert guard.spaced_letter_run("get f r e e  m o n e y now") == "freemoney"
    assert guard.spaced_letter_run("f.r.e.e.c.a.s.h") == "freecash"
    assert guard.spaced_letter_run("D M  m e") is None             # only 4 letters
    assert guard.spaced_letter_run("variables a b c are ints") is None
    assert guard.spaced_letter_run("I think e.g. this is fine") is None
    assert guard.spaced_letter_run(None) is None


def test_join_spaced_letters_and_rules():
    assert guard.join_spaced_letters("D M  m e") == "DM  me"
    assert guard.join_spaced_letters("f r e e  m o n e y") == "free  money"
    assert guard.join_spaced_letters("normal text stays") == "normal text stays"
    assert guard.spam_score("D M  m e") == 0
    assert guard.spam_score(guard.join_spaced_letters("D M  m e")) >= 1
    spaced = "c l a i m  f r e e  u s d t"
    assert guard.spam_score(guard.join_spaced_letters(spaced)) >= guard.SPAM_THRESHOLD


# --- duplicates ---------------------------------------------------------------------
def test_duplicate_key_normalizes():
    a = guard.duplicate_key("Join my channel for FREE signals!!!")
    assert a == guard.duplicate_key("join   my channel for free signals")
    assert a == guard.duplicate_key(f"Join my channel for fr{CYR_E}{CYR_E} signals")
    assert guard.duplicate_key("thanks!") is None   # too short to compare
    assert guard.duplicate_key(None) is None


def test_duplicate_tracker():
    t = guard.DuplicateTracker(limit=3, window=3600)
    key = guard.duplicate_key("Join my channel for free signals")
    assert t.add(1, key, 10, 0) == []
    assert t.add(1, key, 11, 10) == []
    assert t.add(1, key, 12, 20) == [11, 12]   # the first copy stays
    assert t.add(1, key, 13, 30) == [13]       # later copies are deleted one by one
    assert t.add(2, key, 20, 30) == []         # per user
    other = guard.DuplicateTracker(limit=3, window=60)
    other.add(1, key, 1, 0)
    other.add(1, key, 2, 100)                  # the first copy fell out of the window
    assert other.add(1, key, 3, 130) == []
    assert guard.DuplicateTracker(limit=0, window=60).add(1, key, 1, 0) == []
    assert t.add(1, None, 99, 40) == []


# --- approval ------------------------------------------------------------------------
@pytest.fixture
def store(tmp_path):
    s = guard.Store(tmp_path / "test.db")
    yield s
    s.db.close()


def test_approval_counting(store):
    assert not store.is_approved(7)
    counts = [store.add_clean(7) for _ in range(5)]
    assert counts == [1, 2, 3, 4, 5]
    assert guard.should_approve(5, 5, new=False)
    assert not guard.should_approve(4, 5, new=False)
    assert not guard.should_approve(5, 5, new=True)    # not during the first 24 hours
    assert not guard.should_approve(50, 0, new=False)  # 0 = never automatically
    store.approve(7)
    assert store.is_approved(7)
    assert store.add_clean(7) == 1                     # approving resets the progress
    store.unapprove(7)
    assert not store.is_approved(7)


def test_poster_and_known_member(store):
    assert not store.has_posted(3)
    store.mark_posted(3)
    store.mark_posted(3)
    assert store.has_posted(3)
    assert not store.joined_while_running(3)
    store.mark_joined(3)
    assert store.joined_while_running(3)


def test_is_short_message():
    assert guard.is_short_message("ok")
    assert guard.is_short_message("")          # media without a caption
    assert guard.is_short_message(None)
    assert not guard.is_short_message("this one is long enough")


# --- reactions and short-message probing ----------------------------------------------
def test_added_reactions():
    like, fire = ReactionTypeEmoji("👍"), ReactionTypeEmoji("🔥")
    assert guard.added_reactions([], [like]) == 1
    assert guard.added_reactions([like], [like, fire]) == 1
    assert guard.added_reactions([like, fire], [like]) == 0   # removing adds nothing
    assert guard.added_reactions([like], [fire]) == 1         # changing counts as a new one
    assert guard.added_reactions(None, None) == 0


def test_sliding_counter_for_reactions():
    c = guard.SlidingCounter(window=3600)
    counts = [c.add(1, t) for t in range(11)]
    assert counts[-1] == 11 and counts[-1] > guard.REACTIONS_LIMIT
    assert c.add(1, 5000) == 1                 # old reactions fell out of the window
    assert c.add(2, 0, n=3) == 3               # several at once, per user
    c.clear(2)
    assert c.add(2, 1) == 1


def test_short_probe_counter_triggers_once():
    c = guard.SlidingCounter(window=guard.NEW_MEMBER_PERIOD)
    limit = guard.SHORT_PROBE_LIMIT
    hits = [c.add(1, t) == limit + 1 for t in range(limit + 4)]
    assert hits.count(True) == 1 and hits.index(True) == limit


# --- config --------------------------------------------------------------------------
BASE = '"bot_token": "1:a", "group_id": "-1", "log_channel_id": "-2"'


def test_config_new_keys_defaults(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{" + BASE + "}", encoding="utf-8")
    cfg = guard.load_config(path)
    assert cfg["dry_run"] is False and cfg["data_dir"] is None
    assert cfg["approve_after"] == 5 and cfg["duplicates_limit"] == 3 and cfg["duplicates_window"] == 3600
    assert cfg["reactions_limit"] == 10 and cfg["reactions_window"] == 3600 and cfg["short_probe_limit"] == 4
    assert cfg["letter_spacing_check"] is True and cfg["mixed_script_check"] is True


def test_config_new_keys_custom(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{" + BASE + ', "dry_run": true, "data_dir": "data", "approve_after": "0", '
                    '"duplicates_limit": 0, "reactions_limit": 20, "reactions_window": 600, '
                    '"short_probe_limit": 0, "letter_spacing_check": false, "mixed_script_check": false}',
                    encoding="utf-8")
    cfg = guard.load_config(path)
    assert cfg["dry_run"] is True and cfg["data_dir"] == "data"
    assert cfg["approve_after"] == 0 and cfg["duplicates_limit"] == 0 and cfg["short_probe_limit"] == 0
    assert cfg["reactions_limit"] == 20 and cfg["reactions_window"] == 600
    assert cfg["letter_spacing_check"] is False and cfg["mixed_script_check"] is False


@pytest.mark.parametrize("extra", ['"approve_after": -1', '"duplicates_limit": 1', '"reactions_window": 0',
                                   '"reactions_limit": "many"'])
def test_config_new_keys_invalid(tmp_path, extra):
    path = tmp_path / "config.json"
    path.write_text("{" + BASE + ", " + extra + "}", encoding="utf-8")
    with pytest.raises(SystemExit):
        guard.load_config(path)


def test_resolve_data_dir(tmp_path, monkeypatch):
    monkeypatch.delenv(guard.DATA_DIR_ENV, raising=False)
    assert guard.resolve_data_dir({"data_dir": None}) == guard.BASE_DIR
    assert guard.resolve_data_dir({"data_dir": "data"}) == (guard.BASE_DIR / "data").resolve()
    assert guard.resolve_data_dir({"data_dir": str(tmp_path)}) == tmp_path.resolve()
    monkeypatch.setenv(guard.DATA_DIR_ENV, str(tmp_path / "env"))  # the environment wins
    assert guard.resolve_data_dir({"data_dir": "data"}) == (tmp_path / "env").resolve()


# --- dry run -------------------------------------------------------------------------
DESTRUCTIVE = ("delete_message", "ban_chat_member", "restrict_chat_member", "decline_chat_join_request",
               "set_chat_permissions", "send_document")


class FakeBot:
    """Records every call; destructive ones fail the test when `forbid` is set (dry-run mode)."""

    def __init__(self, forbid: bool):
        self.forbid = forbid
        self.calls: list[tuple[str, tuple, dict]] = []
        self.logged: list[str] = []

    def __getattr__(self, name):
        async def call(*args, **kwargs):
            if self.forbid and name in DESTRUCTIVE:
                raise AssertionError(f"destructive call in dry-run mode: {name}")
            self.calls.append((name, args, kwargs))
            if name == "send_message":
                self.logged.append(args[1])
                return SimpleNamespace(message_id=len(self.calls))
            if name == "get_chat":
                return SimpleNamespace(permissions=None)
            if name == "get_chat_administrators":
                return []
            return True
        return call

    def names(self) -> list[str]:
        return [c[0] for c in self.calls]


class FakeMessage:
    def __init__(self, bot: FakeBot, user: User, text: str, message_id: int = 1):
        self.bot, self.from_user, self.text, self.message_id = bot, user, text, message_id
        self.date = datetime.now(timezone.utc)
        self.caption = self.entities = self.caption_entities = self.reply_markup = None
        self.sender_chat = self.via_bot = self.document = self.audio = self.video = None
        self.message_thread_id, self.is_topic_message = None, False

    async def delete(self):
        await self.bot.delete_message(-100, self.message_id)


GROUP = -100


def _guard(tmp_path, monkeypatch, dry_run: bool) -> guard.Guard:
    monkeypatch.setattr(guard, "DB_PATH", tmp_path / "guard.db")
    monkeypatch.setattr(guard, "EVENTS_PATH", tmp_path / "events.jsonl")
    path = tmp_path / "config.json"
    path.write_text('{"bot_token": "1:a", "group_id": "%s", "log_channel_id": "-200", "dry_run": %s}'
                    % (GROUP, "true" if dry_run else "false"), encoding="utf-8")
    return guard.Guard(guard.load_config(path))


def _ctx(bot):
    jobs = SimpleNamespace(run_once=lambda *a, **k: SimpleNamespace(schedule_removal=lambda: None))
    return SimpleNamespace(bot=bot, job_queue=jobs, bot_data={},
                           application=SimpleNamespace(create_task=lambda coro: coro.close()))


def _update(m):
    return SimpleNamespace(effective_message=m, effective_chat=SimpleNamespace(id=GROUP))


SPAM = "Earn $500 daily with crypto signals, DM me now"


async def _run_everything(g: guard.Guard, bot: FakeBot) -> None:
    ctx = _ctx(bot)
    spammer = User(id=5, first_name="Sam", is_bot=False)
    await g.ban(ctx, 5)
    await g.kick(ctx, 5)
    await g.mute(ctx, 5, 600)
    await g.restrict(ctx, 5, guard.ChatPermissions.no_permissions())
    await g.decline_request(ctx, 6)
    await g.delete(FakeMessage(bot, spammer, "x"))
    await g.delete_by_id(ctx, 99)
    for _ in range(guard.RAID_JOINS):
        await g.check_raid(ctx)
    await g.unlock_group(ctx)
    # Three spam messages: three deletions, then the repeat-offender ban
    for i in range(3):
        await g.on_message(_update(FakeMessage(bot, spammer, SPAM + f" #{i}", message_id=10 + i)), ctx)
    # A disguised word and the same text over and over from another member
    other = User(id=8, first_name="Ola", is_bot=False)
    await g.on_message(_update(FakeMessage(bot, other, f"Get fr{CYR_E}{CYR_E} access today", 20)), ctx)
    for i in range(3):
        await g.on_message(_update(FakeMessage(bot, User(id=9, first_name="Dee", is_bot=False),
                                               "Anyone want to collaborate on my project?", 30 + i)), ctx)


def test_dry_run_makes_no_destructive_calls(tmp_path, monkeypatch):
    g = _guard(tmp_path, monkeypatch, dry_run=True)
    bot = FakeBot(forbid=True)
    asyncio.run(_run_everything(g, bot))
    names = bot.names()
    assert not set(names) & set(DESTRUCTIVE)
    assert "approve_chat_join_request" in names            # declined requests are approved instead
    dry = [t for t in bot.logged if t.startswith(guard.DRY_RUN_PREFIX)]
    assert any("delete the message" in t and "Spam message deleted" in t for t in dry)
    assert any("ban the member" in t and "violations within 24 hours" in t for t in dry)
    assert any("lock the group" in t and "Raid detected" in t for t in dry)
    assert any("Filter evasion" in t for t in dry)
    assert any("delete the repeated messages" in t for t in dry)
    # Warnings to members are not posted in the group (only log-channel messages were sent)
    assert all(c[1][0] == -200 for c in bot.calls if c[0] == "send_message")
    g.store.db.close()


def test_without_dry_run_the_same_flow_acts(tmp_path, monkeypatch):
    g = _guard(tmp_path, monkeypatch, dry_run=False)
    bot = FakeBot(forbid=False)
    asyncio.run(_run_everything(g, bot))
    names = bot.names()
    for name in ("delete_message", "ban_chat_member", "restrict_chat_member", "decline_chat_join_request",
                 "set_chat_permissions"):
        assert name in names
    assert not any(t.startswith(guard.DRY_RUN_PREFIX) for t in bot.logged)
    g.store.db.close()


def test_approved_member_skips_text_rules_but_not_duplicates(tmp_path, monkeypatch):
    g = _guard(tmp_path, monkeypatch, dry_run=False)
    bot = FakeBot(forbid=False)
    g.store.approve(5)
    member = User(id=5, first_name="Pat", is_bot=False)

    async def run():
        ctx = _ctx(bot)
        await g.on_message(_update(FakeMessage(bot, member, "I made easy money with passive income, DM me", 1)), ctx)
        assert "delete_message" not in bot.names()
        for i in range(3):
            await g.on_message(_update(FakeMessage(bot, member, "Please review my pull request today", 2 + i)), ctx)
        assert bot.names().count("delete_message") == 2   # the second and third copy

    asyncio.run(run())
    g.store.db.close()


def test_clean_messages_approve_a_member(tmp_path, monkeypatch):
    g = _guard(tmp_path, monkeypatch, dry_run=False)
    bot = FakeBot(forbid=False)
    member = User(id=12, first_name="Kim", is_bot=False)

    async def run():
        ctx = _ctx(bot)
        for i in range(guard.APPROVE_AFTER):
            await g.on_message(_update(FakeMessage(bot, member, f"Normal developer question number {i}", i)), ctx)

    asyncio.run(run())
    assert g.store.is_approved(12)
    assert any("Approved after 5 clean messages" in t for t in bot.logged)
    g.store.db.close()
