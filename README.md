# Telegram Guard

<p align="center"><img src="assets/banner.svg" alt="telegram-guard watching a group" width="100%"></p>

[![tests](https://github.com/devharborhq/telegram-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/devharborhq/telegram-guard/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![chat on Telegram](https://img.shields.io/badge/chat-t.me%2Fdevharborhq-26A5E4?logo=telegram)](https://t.me/+t1qJ_32133FjNjNk)

An anti-spam and safety bot for a single Telegram group, written in Python on top of
[python-telegram-bot](https://python-telegram-bot.org/). It was built for a developer community
and is meant to be small enough to read in one sitting: one file for the bot, one for an optional
weekly digest.

It is designed to fail closed: the group uses join requests and members cannot post files directly,
so if the bot is down, requests simply wait and no files get in.

## Features

- **Join-request verification**: when someone asks to join, the bot sends them a picture-match
  check in private (tap the button with the same emoji as the image). Pass and you are approved;
  answers that come in faster than a human could look are treated as bots.
- **Optional in-group captcha** for members who arrive without the private check (`group_captcha`).
- **CAS blacklist**: accounts on the [Combot Anti-Spam](https://cas.chat/) list are banned or
  declined on arrival.
- **Spam names and bios**: dating/scam-style names are banned on join; requests whose bio contains
  scam phrases, invites to other groups or lookalike domains are declined.
- **Impersonation detection**: non-admins whose name looks like "Admin", "Support", "Official" or
  your community's name (including leetspeak such as `C0de_Harb0r`) are removed or muted.
- **Raid protection**: too many joins in a short window lock the group for a while.
- **Flood protection**: members who post too fast are muted temporarily.
- **New-member restriction**: no links or files during the first 24 hours.
- **Spam text filter**: a small weighted rule set for scam texts, plus mass-mention detection.
  Repeat offenders (3 deleted messages in 24 hours) are banned.
- **Learning spam filter**: a dependency-free Naive Bayes classifier that learns from your admins
  (see [Teaching the bot](#teaching-the-bot)). It ships with a few dozen example messages in
  `samples/` and catches spam the fixed rules miss, with a probability shown in the log channel.
- **Approved members**: after 5 clean messages (outside their first 24 hours) a member is
  trusted and skips the checks that can misfire on normal chat (text rules, learning filter,
  evasion checks). Link, file, invite, impersonation, flood and duplicate checks still apply.
  "Not spam" in the log channel approves a member; `/spam` takes the approval away.
- **Evasion checks**: the same text posted again and again (the repeats are deleted),
  letter-spaced words ("f r e e  m o n e y", which the text rules also see joined back
  together), and words that hide Cyrillic/Greek lookalike letters among Latin ones ("free" with
  a Cyrillic "e"; lookalikes are mapped to Latin before every text check). Fully Cyrillic or
  Greek messages and sentences that mix languages word by word are not affected.
- **Reaction spam**: accounts that add more than 10 reactions in an hour without ever posting
  are banned (typical bot behaviour). Members who joined before the bot was running are only
  reported. New members who send lots of tiny messages in their first day are reported too.
- **Dry-run mode**: try the bot on an existing group without it deleting or banning anything
  (see [Try it safely first](#try-it-safely-first)).
- **Link checks**: shortened links, invites to other groups, punycode and lookalike domains are
  removed. Other links are checked on VirusTotal, and links to domains registered in the last
  14 days (via RDAP) are removed when VirusTotal doesn't know them yet. Well-known developer sites
  are skipped.
- **File scanning**: executables are removed outright. Other files are taken down, scanned on
  VirusTotal and reposted by the bot with a "scanned" note if clean.
- **Private file submission**: members send a file to the bot in private; it is scanned (including
  checks for password-protected archives and Office macros) and posted to the group if clean.
- **Admin log channel**: every action goes to a private channel, and also to a local `events.jsonl`.
- **`/report`**: members reply to a message with `/report`; it is forwarded to the log channel.
- **`/param`** (optional, for drone and autopilot groups): `/param FS_THR_ENABLE` explains an ArduPilot
  parameter with its values, range and docs link. `/param plane ARSPD_USE` picks the vehicle,
  `/param BATT_FS*` lists by prefix and `/param low battery` searches by words. The data is ArduPilot's
  own parameter list, cached for a week in `data_dir/ardupilot/`.
- **Moderator commands** (admins, as a reply): `/warn`, `/unwarn`, `/warns`, `/mute [30m|2h|1d|1w]`,
  `/unmute`, `/ban`, `/unban [user_id]`, `/del`, `/spam`. Three warnings in 30 days mean a 24-hour
  mute. `/samples` (admins, in the group or in private) shows what the learning filter knows.
- **Heartbeat**: a message in the log channel updated every 5 minutes, so an external watchdog
  (or a human) can see whether the bot is alive.
- **Optional extras**: a weekly digest of fresh releases from popular open-source projects, a
  weekly dependency check (OSV vulnerabilities and PyPI updates, reported to the log channel) and
  weekly conversation starters.

## Setup

1. **Create the bot** with [@BotFather](https://t.me/BotFather) and copy the token. In BotFather,
   turn *Group Privacy* off so the bot can see all messages.
2. **Prepare the group**: it must be a supergroup. In the group settings, enable *Approve new
   members* (join requests) and turn off *Send files* for members, so files only come in through
   the bot. Topics (forum mode) are supported but not required.
3. **Make the bot an admin** of the group with these rights: delete messages, ban users and
   invite users via link (needed to approve join requests). It doesn't need the right to add admins.
   Telegram only sends reaction updates to admin bots, so the reaction-spam check needs this too.
4. **Create a private log channel** and add the bot as an admin that can post and edit messages.
5. **Find the ids** of the group and the channel (they start with `-100`), for example by
   forwarding a message from each to an id bot.
6. **Get a VirusTotal API key** (free) at <https://www.virustotal.com/>. Without it the bot still
   runs, but files are blocked and links aren't scanned.
7. Copy `config.example.json` to `config.json` and fill it in.

### Configuration

| Key | Required | Meaning |
| --- | --- | --- |
| `bot_token` | yes | Token from BotFather |
| `group_id` | yes | The protected group's id |
| `log_channel_id` | yes | The private admin log channel's id |
| `virustotal_api_key` | no | Enables link and file scanning |
| `community_name` | no | Used in member-facing texts and as an impersonation/lookalike keyword |
| `group_username` | no | The group's public username (without `@`); used for report links and never treated as an external invite |
| `bot_username` | no | The bot's username; also detected automatically at startup |
| `allowed_tme` | no | Extra t.me paths that are not external invites (e.g. your announcement channel) |
| `rules_link` | no | Link to the full rules, shown by `/rules` in private |
| `rules_summary` | no | List of short rules for `/rules`; a default list is used if empty |
| `intro_link` | no | Link to an introductions thread, used in the welcome message |
| `welcome_extra` | no | Extra sentence in the welcome message |
| `resources_topic_id`, `projects_topic_id`, `offtopic_topic_id` | no | Forum topics for the release digest and conversation starters (empty = General) |
| `group_captcha` | no | `true` to test members inside the group when they join without the private check (default `false`) |
| `heartbeat` | no | Heartbeat message in the log channel (default `true`) |
| `weekly_release_digest` | no | Monday release digest (default `true`) |
| `dependency_check` | no | Weekly OSV/PyPI check (default `true`) |
| `conversation_starters` | no | Monday/Friday prompts (default `true`) |
| `learning_filter` | no | Delete messages the learning filter scores as spam (default `true`); `/spam` and the log buttons keep working when it is off |
| `ardupilot_params` | no | `true` turns on the `/param` ArduPilot parameter lookup (default `false`) |
| `classifier_threshold` | no | Spam probability at which a message is deleted, above 0.5 and at most 1.0 (default `0.95`; 0.05 lower for members in their first 24 hours) |
| `dry_run` | no | `true` to only report what the bot would do, without deleting, banning, muting or declining anything (default `false`); see [Try it safely first](#try-it-safely-first) |
| `data_dir` | no | Folder for `guard.db`, `events.jsonl`, `heartbeat.json` and the logs (default: next to `guard.py`; a relative path is relative to `guard.py`). The `GUARD_DATA_DIR` environment variable takes precedence; the Docker image sets it to `/app/data` |
| `approve_after` | no | Clean messages (15+ characters, nothing flagged) after which a member is approved (default `5`; `0` = only admins approve, with "Not spam") |
| `duplicates_limit` | no | The same text this many times from one member deletes the repeats and counts a violation (default `3`; `0` = off; admins are exempt) |
| `duplicates_window` | no | Time window for `duplicates_limit`, in seconds (default `3600`) |
| `reactions_limit` | no | More reactions than this from a non-approved member who never posted means a ban (default `10`; `0` = off) |
| `reactions_window` | no | Time window for `reactions_limit`, in seconds (default `3600`) |
| `short_probe_limit` | no | More short messages (under 15 characters, or media without a caption) than this from a member in their first 24 hours is reported to the admins; nothing is deleted (default `4`; `0` = off) |
| `letter_spacing_check` | no | Delete letter-spaced text (6 or more single letters in a row) from non-approved members (default `true`) |
| `mixed_script_check` | no | Delete words that mix Latin letters with Cyrillic/Greek lookalikes, from non-approved members (default `true`) |
| `emoji_font` | no | Path to a color emoji font for the captcha; Segoe UI Emoji, Noto Color Emoji and Apple Color Emoji are found automatically |
| `digest_logo` | no | Path to a square image shown in the digest header |

Thresholds (flood limits, raid window, spam rules, trusted domains and so on) are constants near
the top of `guard.py`.

Every new check counts a hit as a violation like the other deletions, so a single mistake never
bans anyone: it takes 3 within 24 hours (reaction spam is the exception, see above). Their log
entries come with the usual "Not spam" / "Spam" buttons.

## Try it safely first

Set `"dry_run": true` to watch what the bot would do in a group before you let it act. In dry-run
mode it deletes nothing, bans, kicks and mutes nobody, never declines a join request, never locks
the group for a raid and never reposts files. Every place where it would have acted writes a log
entry instead, starting with **🧪 DRY RUN — would have:** followed by the action and the usual
details. Warnings to members are not posted in the group either, and the startup message in the
log channel says DRY RUN.

- Join requests are still checked (including the private picture check), but a request that would
  have been declined is approved, so real people are never kept out.
- The log buttons and `/spam` still teach the learning filter, so you can train it while you watch.
- The welcome message, the weekly digest and the conversation starters are still posted; turn them
  off with their config keys if another bot already does that.

When the log looks right, set `dry_run` back to `false` and restart the bot.

## Teaching the bot

The learning filter starts from the examples in `samples/spam.txt` and `samples/ham.txt` (loaded
once, on the first run) and gets better as the admins correct it. It stays inactive until it has
at least 5 samples of each kind, and it ignores messages shorter than 20 characters.

- **`/spam`**: an admin replies to a spam message with `/spam`. The message is deleted, the
  sender is banned and the text is learned as spam.
- **Buttons in the log channel**: every log entry about a message deleted as spam (by the rules or
  by the learning filter) and every repeat-offender ban comes with two buttons:
  - **✅ Not spam (unban)** lifts the ban if there is one, learns the text as a normal message and
    approves the member (see [Approved members](#features)).
  - **🚫 Spam (learn)** learns the text as spam (it is not shown when the bot already learned it).

  Only group admins can use the buttons. The log entry is edited to show who decided, and pressing
  the same button twice changes nothing; pressing the other one later corrects the decision.
- **`/samples`** shows how many samples the filter has and whether it is active.

Samples are stored in `guard.db` (table `sample`) next to the other bot state, so they survive
restarts. Messages the filter deletes on its own are not learned automatically: only admin
decisions are, which keeps a wrong guess from reinforcing itself.

## Running

```bash
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python guard.py
```

The bot keeps pending updates when it starts, so join requests and messages that arrived while it
was offline are still processed. Logs go to stdout and to `guard.log` (rotated nightly, 14 days
kept). State is kept in `guard.db` (SQLite). Pin the heartbeat message in the log channel once it
appears. All of these files go to `data_dir` if you set one.

## Run with Docker

The image runs the bot as an unprivileged user; your config is mounted read-only and everything
the bot writes (`guard.db`, `events.jsonl`, `heartbeat.json`, `guard.log`) lives in the
`guard-data` volume, so it survives restarts and rebuilds.

```bash
cp config.example.json config.json    # then fill it in
docker compose up -d                  # build and start (restarts automatically)
docker compose logs -f                # follow the logs
```

The container user has uid 10001, so `config.json` must be readable by it, for example
`chmod 644 config.json`, or keep it private with `sudo chown 10001 config.json && chmod 600 config.json`.
After pulling a new version, run `docker compose up -d --build`. The weekly jobs use the
container's time zone (UTC); set `TZ` in `docker-compose.yml` to change it.

## Deploying

`deploy/install.sh` sets the bot up on an Ubuntu/Debian server as a hardened systemd service
(`telegram-guard`, installed in `/opt/telegram-guard`, running as its own unprivileged user):

```bash
# copy the repository folder (with your config.json) to the server, then as root:
bash deploy/install.sh
journalctl -u telegram-guard -f
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests cover the pure helper functions (link extraction, durations, impersonation and spam
detection, domain checks, file checks, config loading), the learning filter (tokenizer,
classifier, sample storage) and the behaviour and evasion checks, including a fake `Bot` that
fails the test if dry-run mode ever makes a destructive call. They need no network or Telegram
access.

## Contributing

Contributions are welcome, any level is fine; see [CONTRIBUTING.md](CONTRIBUTING.md). The bot is
built and maintained by the people in [DevHarbor](https://t.me/+t1qJ_32133FjNjNk), a small international
dev group on Telegram, and it guards that group every day. Come say hi there if you want to help,
have questions or just want to see it in action. New here? [CONTRIBUTING.md](CONTRIBUTING.md#your-first-contribution-step-by-step)
walks you through your first pull request.

Some good first issues (see the [issue list](https://github.com/devharborhq/telegram-guard/issues)):

- More spam rules, with test cases (new scam phrasing shows up all the time): [#1](https://github.com/devharborhq/telegram-guard/issues/1)
- Tests for the async handlers using a mocked `Bot`: [#3](https://github.com/devharborhq/telegram-guard/issues/3)
- Moving the thresholds into the config file: [#2](https://github.com/devharborhq/telegram-guard/issues/2)
- Translations (i18n) for member-facing texts: [#5](https://github.com/devharborhq/telegram-guard/issues/5)
- A small admin panel or dashboard built on `events.jsonl` and `guard.db`: [#4](https://github.com/devharborhq/telegram-guard/issues/4)

## Security

- **Never commit `config.json`.** It holds your bot token and API keys; it is in `.gitignore`.
- `guard.db`, `events.jsonl` and the logs (or the `guard-data` Docker volume) contain member ids
  and message snippets. Treat them as private data.
- If a token leaks, revoke it in BotFather right away.
- Found a way past the checks? See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
