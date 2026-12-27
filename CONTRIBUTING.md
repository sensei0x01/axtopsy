# Contributing to Axtopsy

Thank you for helping. No Python is needed for the most useful contributions.

| You want to | Do this |
|---|---|
| Detect a new attack | Add a rule file; see [rules/README.md](rules/README.md) |
| Fix a false alarm | Add the request to [rules/ordinary_requests.txt](rules/ordinary_requests.txt), then tighten the rule |
| Report a missed attack | Open an issue with an example log line |
| Support a log format | Open an issue with a few example lines |
| Change behaviour checks, such as fuzzing or brute force | Edit `axtopsy.py` and add a test in `tests/` |

**Never post real case data.** Replace addresses, host names, user names, tokens and anything personal in log lines first.

Before you open a pull request, run both checks:

```bash
python3 axtopsy.py --test-rules
python3 -m unittest discover -s tests
```

One rule per pull request is easiest to review. Say where the attack is documented, and put your name in the rule's `author` field.

Axtopsy uses only the Python standard library and must keep working offline on Python 3.8 (network use has to be optional and off by default), so please do not add dependencies.

By contributing, you agree that your work is released under the [MIT License](LICENSE).
