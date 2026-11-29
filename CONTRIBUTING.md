# Contributing

Thanks for helping VibeShield catch more of what AI-generated apps get wrong.

## Add a check
1. Add a module under `skills/vibe-audit/scripts/vibeshield/checks/` exposing `CHECKS = [fn, ...]`, where each `fn(project)` returns `Finding`s. List it in `checks/__init__.py` and give it a line in `CHECK_AREAS`.
2. Plant an example of the mistake in `benchmark/make_fixtures.py` (the vulnerable app) and its fix in the hardened app, and add the check id to `EXPECTED`.
3. Add a unit test in `tests/test_audit.py`, including a clean case that must NOT fire (false alarms are bugs).
4. Run `python -m unittest discover -s tests` and `python benchmark/run_eval.py`. Both must pass.

## Rules
- The scanner stays read-only, offline, and standard-library only. External tools (like gitleaks) are optional, invoked as separate processes, with a built-in fallback.
- No real secrets anywhere. Fixtures use synthetic, clearly-fake values.
- Keep `AGENTS.md` and the rule files in `.cursor`, `.windsurf`, `.clinerules` and `.github` in sync with the skill.
- Defensive and authorized testing only.
