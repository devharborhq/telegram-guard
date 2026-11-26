# Contributing

Thanks for helping out. Questions are welcome in the issues or in our Telegram group,
[t.me/devharborhq](https://t.me/devharborhq). Issues labelled `good first issue` are a good place to start.

- Open an issue before large changes so we can agree on the approach.
- Keep the bot simple: one main file, few dependencies, and any external service that needs an
  extra key must be optional.
- Add or update tests in `tests/` for any helper you touch, and run `python -m pytest -q` before
  opening a pull request.
- New spam rules should come with at least one test that matches and one normal developer
  sentence that must not match.
- Never put real tokens, chat ids, user ids or message contents from a real group in code, tests
  or issues.
- Code, comments and log messages are in English.
