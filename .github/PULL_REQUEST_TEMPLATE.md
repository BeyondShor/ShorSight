<!-- Conventional-commit-style title, e.g. "feat: semantic Go detector" -->

## What & why

<!-- What does this change, and what problem does it solve? -->

## Changes

-

## Checklist

- [ ] `ruff check .` passes
- [ ] `python -m pytest scanner/tests -q` is green
- [ ] `python scripts/check_inline_js.py` passes (if the UI changed)
- [ ] Added/updated tests for behavior changes
- [ ] No fabricated crypto parameters (sizes/modes only from observed literals)
