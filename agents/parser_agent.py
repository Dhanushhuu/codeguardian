from __future__ import annotations

import logging
from typing import Any

from tools.pr_parser import parse_pr_files_with_report

logger = logging.getLogger(__name__)


def run(state: dict[str, Any]) -> dict[str, Any]:
    """
    LangGraph node function.
    Input:  state["pr_files"] — list of raw PRFile-compatible dicts
    Output: {"parsed_files": list[dict]}
    """
    raw_files = state.get("pr_files", [])
    logger.info("parser_agent: received %d file(s)", len(raw_files))

    parsed, notes = parse_pr_files_with_report(raw_files)
    parsed_dicts = [p.model_dump() for p in parsed]

    logger.info("parser_agent: accepted %d/%d file(s)", len(parsed_dicts), len(raw_files))
    warnings = list(notes)
    if raw_files and not parsed_dicts:
        warnings.append("No supported files were found, so nothing was analysed")
    return {"parsed_files": parsed_dicts, "warnings": warnings}