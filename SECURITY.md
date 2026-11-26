# Security policy

This bot sits between strangers and a group, so bypasses matter to us.

## Reporting a vulnerability

Please **don't open a public issue** for security problems. Use GitHub's private reporting instead:
go to the **Security** tab of this repository and click **Report a vulnerability**.

Useful things to include:

- what an attacker can do (for example: get a link or file past the scanner, skip the join check,
  make the bot ban the wrong person, crash it)
- steps or a sample message/file to reproduce it
- the version or commit you tested

We'll reply as soon as we can, usually within a few days, and credit you in the fix unless you
prefer not to be named.

## Scope

In scope: `guard.py`, `release_digest.py`, `deploy/install.sh`.

Out of scope: bugs in Telegram, python-telegram-bot or VirusTotal themselves (please report those
upstream), and spam that simply isn't caught yet. New spam patterns are welcome as normal issues
or pull requests.

## For people running the bot

- Never commit or share `config.json`; it contains your bot token.
- `guard.db`, `events.jsonl` and the logs contain member ids and message snippets. Keep them private.
- If your token leaks, revoke it in @BotFather right away.
