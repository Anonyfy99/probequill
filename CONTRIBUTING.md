# Contributing

1. Open an issue first for anything non-trivial. Reproduce with `probequill lab` or local
   fixtures; never paste data from real systems.
2. Set up: `python -m pip install -e '.[dev]'`.
3. Before a PR, all must pass:
   ```bash
   ruff check . && ruff format --check . && mypy && pytest -q
   ```
4. Network behaviour changes need tests using loopback servers (see `tests/conftest.py`).
   New fingerprints need realistic captured bytes; new findings need context tests.
5. Every socket must be opened through `probequill.net` (`open_tcp`/`open_udp`) so the scope
   check, rate limit, and cancellation apply.
6. Not accepted: exploitation, brute force, credential guessing, evasion/stealth, destructive
   checks, version-to-CVE guessing without exact package identity, or anything that weakens scope
   enforcement.
7. Update docs (usage, methodology, CHANGELOG) with user-visible changes.
