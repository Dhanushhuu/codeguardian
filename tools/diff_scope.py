"""
Diff-aware scoping: a PR review should be about what the PR changed.

When a file carries a unified-diff patch, findings are kept only if they touch
(or sit just above) an added/modified line. Files with no patch (manual
``/review`` submissions) are always reviewed in full.

Set ``REVIEW_CHANGED_LINES_ONLY=false`` to review whole files even for PRs.
"""
from __future__ import annotations

import os
from typing import Any

# Scanners report the first line of a statement; a changed line a few lines
# further down a multi-line call still belongs to that finding.
_TRAILING_TOLERANCE = 3


def diff_scope_enabled() -> bool:
    return os.getenv("REVIEW_CHANGED_LINES_ONLY", "true").lower() != "false"


def in_scope(parsed_file: dict[str, Any], line: int, function_level: bool = False) -> bool:
    """True if a finding at ``line`` should be reported for this file."""
    changed = parsed_file.get("changed_lines") or []
    if not changed or not diff_scope_enabled():
        return True                      # no diff info → whole file is in scope
    if not line or line < 1:
        return True                      # unknown location → don't hide it

    changed_set = set(changed)
    if function_level:
        for fn in parsed_file.get("functions", []):
            if fn.get("start_line") == line:
                return any(fn["start_line"] <= c <= fn.get("end_line", line) for c in changed_set)
    return any((line - 0) <= c <= (line + _TRAILING_TOLERANCE) for c in changed_set) or line in changed_set
