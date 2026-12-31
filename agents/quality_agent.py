from __future__ import annotations

import logging
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from graph.state import Language, QualityIssue, Severity
from tools.diff_scope import in_scope
from tools.llm_utils import (
    INJECTION_GUARD, as_int, as_list, as_severity, as_str, code_for_prompt,
    get_llm, llm_configured, parse_json_object, wrap_code,
)
from tools.quality_analyzer import analyse_quality

logger = logging.getLogger(__name__)


def _get_llm():
    return get_llm(temperature=0.1)


def _llm_quality_review(
    filename: str,
    content: str,
    warnings: list[str] | None = None,
    parsed_file: dict | None = None,
) -> list[dict]:
    """
    Asks the LLM for higher-level code quality observations.
    Returns a list of QualityIssue dicts. Never raises: problems are recorded in
    ``warnings`` and an empty list is returned.
    """
    notes: list[str] = warnings if warnings is not None else []
    code, windowed = code_for_prompt(content)

    prompt = f"""You are a senior software engineer doing a code quality review.

{INJECTION_GUARD}

FILE: {filename}
{wrap_code(code)}

Identify code quality issues that static tools miss: poor naming, violations of
single-responsibility principle, obvious code duplication, missing error handling,
and unclear logic. Be concise — only flag real problems, not style preferences.
Only report issues at a specific line number shown above.

Respond ONLY as JSON (no markdown fences):
{{
  "issues": [
    {{
      "line": 10,
      "severity": "medium",
      "category": "Poor Naming",
      "description": "Variable `d` should have a descriptive name like `user_data`."
    }}
  ]
}}"""

    try:
        resp = _get_llm().invoke([
            SystemMessage(content="You are a code quality expert. Respond only with valid JSON."),
            HumanMessage(content=prompt),
        ])
        data = parse_json_object(getattr(resp, "content", None))
    except Exception as exc:
        logger.warning("LLM quality review failed for %s: %s", filename, exc)
        notes.append(f"LLM quality review failed for {filename} ({type(exc).__name__})")
        return []

    if data is None:
        notes.append(f"LLM quality review returned unusable output for {filename}")
        return []
    if windowed:
        notes.append(f"{filename} is large: the LLM quality review saw only part of the file")

    n_lines = len(content.splitlines())
    issues: list[dict] = []
    rejected = 0
    for item in as_list(data.get("issues")):
        if not isinstance(item, dict):
            rejected += 1
            continue
        line = as_int(item.get("line"), default=0)
        desc = as_str(item.get("description")).strip()
        if not desc or not (1 <= line <= n_lines):
            rejected += 1
            continue
        if parsed_file is not None and not in_scope(parsed_file, line):
            continue
        try:
            issues.append(QualityIssue(
                filename    = filename,
                line        = line,
                severity    = as_severity(item.get("severity"), default=Severity.LOW),
                category    = as_str(item.get("category"), "Quality Issue")[:80] or "Quality Issue",
                description = desc[:1500],
            ).model_dump())
        except Exception:
            rejected += 1
    if rejected:
        notes.append(f"{rejected} LLM quality suggestion(s) for {filename} were discarded (no valid line/description)")
    return issues


def run(state: dict[str, Any]) -> dict[str, Any]:
    """
    LangGraph node function.
    Input:  state["parsed_files"]
    Output: {"quality_issues": list[dict], "warnings": list[str]}
    """
    parsed_files = state.get("parsed_files", [])
    warnings: list[str] = []
    static_by_file: dict[str, list[dict]] = {}
    llm_by_file: dict[str, list[dict]] = {}

    # Static analysis (Python only) — fast, local, runs for every file.
    for pf in parsed_files:
        filename = pf["filename"]
        content  = pf.get("content", "")
        language = Language(pf.get("language", "unknown"))
        found: list[dict] = []
        if language == Language.PYTHON and content:
            try:
                found = [i for i in analyse_quality(filename, content)
                         if in_scope(pf, i.get("line", 0))]
            except Exception as exc:
                logger.error("Static quality analysis failed on %s: %s", filename, exc)
                warnings.append(f"Static quality analysis failed on {filename} ({type(exc).__name__})")
        static_by_file[filename] = found

    # LLM review (all supported languages) — parallel across files.
    targets = [pf for pf in parsed_files if pf.get("content", "").strip()]
    if targets and not llm_configured():
        warnings.append("LLM quality review skipped: GROQ_API_KEY is not set — static checks only")
    elif targets:
        workers = max(1, int(os.getenv("LLM_CONCURRENCY", "3")))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {}
            for pf in targets:
                notes: list[str] = []
                fut = executor.submit(_llm_quality_review, pf["filename"], pf["content"], notes, pf)
                futures[fut] = (pf["filename"], notes)
            for future in as_completed(futures):
                fname, notes = futures[future]
                warnings.extend(notes)
                try:
                    llm_by_file[fname] = future.result()
                except Exception as exc:
                    logger.error("LLM quality review crashed on %s: %s", fname, exc)
                    warnings.append(f"LLM quality review crashed for {fname} ({type(exc).__name__})")

    all_issues: list[dict] = []
    for pf in parsed_files:
        all_issues.extend(static_by_file.get(pf["filename"], []))
        all_issues.extend(llm_by_file.get(pf["filename"], []))

    logger.info("quality_agent: %d issue(s) found", len(all_issues))
    return {"quality_issues": all_issues, "warnings": list(dict.fromkeys(warnings))}
