# Contributing

Thanks for helping out. Questions are welcome in the issues or in our Telegram group,
[t.me/devharborhq](https://t.me/+t1qJ_32133FjNjNk). Issues labelled `good first issue` are a good place to start.

- Open an issue before large changes so we can agree on the approach.
- Keep the bot simple: one main file, few dependencies, and any external service that needs an
  extra key must be optional.
- Add or update tests in `tests/` for any helper you touch, and run `python -m pytest -q` before
  opening a pull request.
- New spam rules should come with at least one test that matches and one normal developer
  sentence that must not match.
- Spam samples are welcome: add new scam phrasing to `samples/spam.txt` (one message per line),
  and normal developer messages that a filter could easily get wrong to `samples/ham.txt`. Use
  `example.com` for links and `@example_handle` for usernames, and never paste real messages from
  a real group.
- Never put real tokens, chat ids, user ids or message contents from a real group in code, tests
  or issues.
- Code, comments and log messages are in English.

## Your first contribution, step by step

You don't need a bot token or a Telegram group to work on most issues: the tests run offline.

1. **Pick an issue** labelled [`good first issue`](https://github.com/devharborhq/telegram-guard/labels/good%20first%20issue)
   and leave a comment such as "I'd like to take this", so two people don't work on the same thing.
2. **Fork** the repository (button at the top right) and clone your fork:
   ```bash
   git clone https://github.com/<your-username>/telegram-guard
   cd telegram-guard
   ```
3. **Set up** a virtual environment and the dev dependencies (Python 3.11 or newer):
   ```bash
   python -m venv .venv
   source .venv/bin/activate        # Windows: .venv\Scripts\activate
   pip install -r requirements-dev.txt
   ```
4. **Check that everything passes** before you change anything:
   ```bash
   python -m pytest -q
   ```
5. **Make your change** on a new branch, add tests, and run `python -m pytest -q` again.
6. **Open a pull request** against `main` and fill in the short template. CI runs the tests on
   Python 3.11, 3.12 and 3.13.

Stuck? Ask in the issue or in [t.me/devharborhq](https://t.me/+t1qJ_32133FjNjNk). No question is too small.
