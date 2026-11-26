"""Tests for the learning spam filter (tokenizer, Naive Bayes classifier, sample storage)."""
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import guard  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

SPAM = [
    "Claim your free USDT airdrop now, connect your wallet at https://example.com/claim",
    "Earn $500 daily from home with crypto signals, DM me for details",
    "Investment manager here, 300% profit in 7 days guaranteed, write to @example_handle",
    "Remote job, $300-800 per day, no experience needed, write me in private",
    "Free Telegram Premium giveaway, claim it here before it ends https://example.com/gift",
    "Your account will be blocked, verify your account now at https://example.com/verify",
]
HAM = [
    "Does anyone know why pip install fails with a permission error on Windows?",
    "I pushed a fix for the failing CI job, can someone review the pull request?",
    "How do I share a Vec between threads in Rust without fighting the borrow checker?",
    "My docker container exits with code 137, I think it runs out of memory",
    "Good morning everyone, what are you all working on this week?",
    "Git rebase keeps giving me conflicts, should I merge the main branch instead?",
]


def _trained(spam=SPAM, ham=HAM) -> guard.SpamClassifier:
    c = guard.SpamClassifier()
    c.rebuild([(t, "spam") for t in spam] + [(t, "ham") for t in ham])
    return c


@pytest.fixture
def store(tmp_path):
    s = guard.Store(tmp_path / "test.db")
    yield s
    s.db.close()


# --- tokenizer ------------------------------------------------------------------------
def test_tokenize_normalizes():
    tokens = guard.tokenize("FREE 𝐔𝐒𝐃𝐓 at https://example.com/x for 300$ 💰, ask @example_handle")
    unigrams = [t for t in tokens if " " not in t]
    assert unigrams == ["free", "usdt", "at", "<url>", "for", "<num>", "$", "💰", "ask", "<mention>"]
    assert "free usdt" in tokens and "<url> for" in tokens  # adjacent bigrams


def test_tokenize_joins_spaced_out_letters_and_handles_empty():
    assert guard.tokenize("G E T money") == ["get", "money", "get money"]
    assert guard.tokenize("") == [] and guard.tokenize(None) == []


def test_tokenize_keeps_code_words():
    # A filename is not a link: only scheme/www/domain-with-path counts as <url>
    assert "<url>" not in guard.tokenize("edit guard.py and config.json")


# --- classifier -----------------------------------------------------------------------
def test_inactive_below_min_samples():
    c = _trained(SPAM, HAM[:4])
    assert not c.active
    assert c.spam_probability("Claim your free USDT airdrop now at example.com/claim") is None


def test_inactive_for_short_text():
    c = _trained()
    assert c.active
    assert c.spam_probability("dm me") is None


def test_separates_spam_from_dev_chat():
    c = _trained()
    assert c.spam_probability("Free USDT airdrop for everyone, claim it now and connect your wallet") > 0.95
    assert c.spam_probability("Earn $300 per day from home, no experience, DM me") > 0.95
    assert c.spam_probability("Can someone help me with a permission error when I run docker on Windows?") < 0.1
    assert c.spam_probability("I opened a pull request for the CI fix in the Rust crate") < 0.1


def test_unseen_words_are_smoothed():
    c = _trained()
    # Entirely unknown words carry no evidence
    assert c.spam_probability("zyxwv qwertyuiop asdfghjkl lkjhgfdsa") == 0.5
    # A token seen in only one class must not cause log(0)
    p = c.spam_probability("airdrop borrow checker question about threads")
    assert 0.0 < p < 1.0


def test_forget_undoes_train():
    c = _trained()
    before = c.spam_probability("Free USDT airdrop, claim it now at example.com/claim")
    c.train("totally normal message about free airdrop tooling", "ham")
    c.forget("totally normal message about free airdrop tooling", "ham")
    assert c.spam_probability("Free USDT airdrop, claim it now at example.com/claim") == pytest.approx(before)
    assert c.docs == {"spam": len(SPAM), "ham": len(HAM)}


def test_seed_samples_keep_legit_crypto_and_job_talk_low():
    c = guard.SpamClassifier()
    c.rebuild([(line.strip(), label) for label in guard.SAMPLE_LABELS
               for line in (SAMPLES / f"{label}.txt").read_text(encoding="utf-8").splitlines()
               if line.strip() and not line.startswith("#")])
    assert c.active
    for text in ("I am building a crypto wallet library in Rust, any advice on key storage?",
                 "Got a job offer for a remote Python position, should I negotiate the salary?",
                 "Our company is hiring, the job is backend work with Go and Postgres"):
        assert c.spam_probability(text) < 0.5, text
    for text in ("hey everyone, anyone interested in earning money from home? dm me",
                 "Claim your free TON airdrop now, connect your wallet at example.com/claim",
                 "Your account will be blocked, verify your account here example.com/verify"):
        assert c.spam_probability(text) > guard.CLASSIFIER_THRESHOLD, text


# --- storage --------------------------------------------------------------------------
def test_store_sample_round_trip(store):
    assert store.add_sample("buy cheap followers now", "spam", added_by=1) is not None
    assert store.add_sample("how do I fix this import error", "ham") is not None
    assert store.add_sample("buy cheap followers now", "spam") is None  # duplicate
    assert store.samples() == [("buy cheap followers now", "spam"), ("how do I fix this import error", "ham")]
    assert store.sample_counts() == {"spam": 1, "ham": 1}


def test_store_rejects_unknown_label(store):
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        store.add_sample("text", "maybe")


def test_store_action_round_trip(store):
    action_id = store.add_action(42, -100, "some deleted text", "spam score 3")
    action = store.get_action(action_id)
    assert action["user_id"] == 42 and action["chat_id"] == -100
    assert action["text"] == "some deleted text" and action["reason"] == "spam score 3"
    assert store.get_action(action_id + 1) is None


def test_learn_sample_is_idempotent_per_action(store):
    c = guard.SpamClassifier()
    action_id = store.add_action(42, -100, "Free crypto signals, DM me now", "learning filter")
    assert guard.learn_sample(store, c, "Free crypto signals, DM me now", "spam", 1, action_id)
    assert not guard.learn_sample(store, c, "Free crypto signals, DM me now", "spam", 2, action_id)
    assert store.sample_counts() == {"spam": 1, "ham": 0} and c.docs == {"spam": 1, "ham": 0}
    # The opposite decision relabels the same sample instead of adding a second one
    assert guard.learn_sample(store, c, "Free crypto signals, DM me now", "ham", 1, action_id)
    assert not guard.learn_sample(store, c, "Free crypto signals, DM me now", "ham", 1, action_id)
    assert store.sample_counts() == {"spam": 0, "ham": 1} and c.docs == {"spam": 0, "ham": 1}


def test_learn_sample_ignores_empty_text(store):
    assert not guard.learn_sample(store, guard.SpamClassifier(), "   ", "spam")
    assert store.sample_counts() == {"spam": 0, "ham": 0}


def test_seed_loading_only_when_empty(store, tmp_path):
    seeds = tmp_path / "samples"
    seeds.mkdir()
    (seeds / "spam.txt").write_text("# comment\nfree airdrop claim now\n\nearn money daily dm me\n", encoding="utf-8")
    (seeds / "ham.txt").write_text("how do I squash commits in git\n", encoding="utf-8")
    assert guard.load_seed_samples(store, seeds) == 3
    assert store.sample_counts() == {"spam": 2, "ham": 1}
    assert guard.load_seed_samples(store, seeds) == 0  # not loaded again


def test_seed_loading_skipped_when_samples_exist(store, tmp_path):
    store.add_sample("an admin taught me this", "spam")
    assert guard.load_seed_samples(store, SAMPLES) == 0
    assert store.sample_counts() == {"spam": 1, "ham": 0}


def test_bundled_seed_files_are_clean():
    for label in guard.SAMPLE_LABELS:
        lines = [l for l in (SAMPLES / f"{label}.txt").read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.startswith("#")]
        assert len(lines) >= 25
        for line in lines:
            for link in guard._CLS_URL.findall(line):
                assert guard.domain_of(link).endswith("example.com"), line
            assert all(h == "@example_handle" for h in re.findall(r"@\w+", line)), line


# --- config -----------------------------------------------------------------------------
def test_config_learning_filter_defaults_and_threshold(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"bot_token": "1:a", "group_id": "-1", "log_channel_id": "-2"}', encoding="utf-8")
    cfg = guard.load_config(path)
    assert cfg["learning_filter"] is True and cfg["classifier_threshold"] == guard.CLASSIFIER_THRESHOLD
    path.write_text('{"bot_token": "1:a", "group_id": "-1", "log_channel_id": "-2", '
                    '"learning_filter": false, "classifier_threshold": 0.98}', encoding="utf-8")
    cfg = guard.load_config(path)
    assert cfg["learning_filter"] is False and cfg["classifier_threshold"] == 0.98
    path.write_text('{"bot_token": "1:a", "group_id": "-1", "log_channel_id": "-2", "classifier_threshold": 2}',
                    encoding="utf-8")
    with pytest.raises(SystemExit):
        guard.load_config(path)
