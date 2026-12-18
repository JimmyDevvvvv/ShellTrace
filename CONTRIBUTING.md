# Contributing to ShellTrace

Thanks for helping. ShellTrace aims to be an honest triage tool: every result
should be traceable to something the engine actually did, and the trust ledger
must keep saying how each step was produced. Please keep that spirit.

## Getting set up

```
git clone <repo> && cd shelltrace
python -m pip install -e ".[dev,full,crypto]"   # or just pytest for the stdlib-only path
python -m pytest -q
```

The engine runs with **no** third-party packages; optional ones
(`unicorn`, `capstone`, `z3-solver`, `reportlab`, `olefile`, `cryptography`)
unlock features and their tests, and tests skip cleanly without them. CI runs
the suite both ways (see `.github/workflows/ci.yml`), so don't make an optional
package mandatory.

## Good first contributions

These need no engine internals:

- **API handlers** — add a declarative handler pack in
  `signatures/handler_packs/*.json`. Schema and examples:
  `engine/winenv/handler_packs.py`. One JSON object per API; it is validated on
  load and marked `synth` in the trace. Prefer this to hand-writing Python.
- **Detection signatures** — add a JSON rule in `signatures/community.json`
  (status `candidate` until vetted; see `engine/ruleset.py`).
- **Family fingerprints** — add an entry to `FAMILIES` in
  `engine/attribution.py` with the behaviour / byte / hash evidence and a
  reference.
- **Corpus** — add a documented, benign or well-known sample under
  `benchmark/corpus/` with its ground truth in `benchmark/ground_truth.py`.

## Rules of the road

- **No weaponization.** ShellTrace analyses and detects; it does not generate
  working malware, loaders, or evasion stubs. PRs that add offensive
  payload/loader *generators* will be declined. Detection fixtures must drive
  the analyzer at the unit level rather than ship a reusable technique
  implementation.
- **Keep it honest.** If a handler or signature guesses, say so in its output;
  don't inflate the trust ledger. A result the engine can't back up is a bug.
- **Add a test.** `tests/test_v*.py`. Optional-dep tests must `skipUnless`.
- **Run `python -m pytest -q`** before opening the PR.

## Reporting bugs

Open an issue with the ShellTrace version (`python -c "import engine;print(engine.__version__)"`),
the command or code, the sample's SHA-256 (not the sample itself unless it's a
public corpus one), and what you expected vs. saw.
