from __future__ import annotations

import logging
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from graph.state import Language, SecurityIssue, Severity
from tools.bandit_scanner      import run_bandit
from tools.semgrep_scanner     import run_semgrep
from tools.codebert_classifier import classify_functions, heuristic_enabled, heuristic_findings
from tools.diff_scope          import in_scope
from tools.llm_utils import (
    INJECTION_GUARD, as_int, as_list, as_severity, as_str, code_for_prompt,
    get_llm, llm_configured, parse_json_object, wrap_code,
)

logger = logging.getLogger(__name__)

# Scanner findings at these severities can never be dismissed by the LLM alone.
_PROTECTED_SEVERITIES = {"critical", "high"}
_DETERMINISTIC_SOURCES = {"bandit", "semgrep"}


# ─── LLM setup ────────────────────────────────────────────────────────────────

def _get_llm():
    return get_llm(temperature=0.1)


def _sev_value(sev: Any) -> str:
    return str(getattr(sev, "value", sev)).lower()


# ─── Scanner dispatch ─────────────────────────────────────────────────────────

def _scan_file(parsed_file: dict, errors: list[str] | None = None) -> list[dict]:
    """
    Runs the enabled scanners on one file and merges their findings.

    Layers: Bandit (Python), Semgrep (multi-language), fine-tuned CodeBERT
    (only when USE_FINETUNED_MODEL=true), regex heuristic (only when
    ENABLE_HEURISTIC_SCANNER=true). Scanner problems are appended to ``errors``.
    """
    problems: list[str] = errors if errors is not None else []
    filename  = parsed_file["filename"]
    content   = parsed_file.get("content", "")
    language  = Language(parsed_file.get("language", "unknown"))
    functions = parsed_file.get("functions", [])

    issues: list[dict] = []

    if language == Language.PYTHON and content:
        issues.extend(run_bandit(filename, content, problems))

    if content:
        issues.extend(run_semgrep(filename, content, language, problems))

    if language == Language.PYTHON and functions:
        issues.extend(classify_functions(filename, functions, problems))
        if heuristic_enabled():
            issues.extend(heuristic_findings(filename, functions))

    # Diff-aware: only report what the PR touched (no-op without a patch).
    kept = [
        i for i in issues
        if in_scope(parsed_file, i.get("line", 0),
                    function_level=i.get("source") in ("codebert", "heuristic"))
    ]
    dropped = len(issues) - len(kept)
    if dropped:
        problems.append(
            f"Note: {dropped} finding(s) in {filename} were on lines this PR did not change "
            "and were left out (set REVIEW_CHANGED_LINES_ONLY=false to include them)"
        )
    return kept


# ─── LLM enrichment ───────────────────────────────────────────────────────────

def _build_enrichment_prompt(issues: list[dict], file_content: str) -> tuple[str, bool]:
    """Returns (prompt, code_was_windowed)."""
    issues_text = ""
    for i, issue in enumerate(issues, 1):
        issues_text += (
            f"\n[{i}] File: {issue['filename']} | Line: {issue['line']}\n"
            f"    Category: {issue['category']} | Severity: {_sev_value(issue['severity'])}\n"
            f"    Source: {issue['source']} | Description: {issue['description']}\n"
            f"    Snippet: {(issue.get('code_snippet') or '')[:200]}\n"
        )
    if not issues_text:
        issues_text = "\n(no scanner findings for this file)\n"

    focus = [as_int(i.get("line")) for i in issues]
    code, windowed = code_for_prompt(file_content, focus_lines=focus)
    note = ("Large file: only the regions around the findings are shown "
            "('...' marks omitted lines). Line numbers are real file line numbers.\n"
            if windowed else "")

    prompt = f"""You are a senior application security engineer reviewing static analysis findings.

{INJECTION_GUARD}

{note}SOURCE CODE (line-numbered):
{wrap_code(code)}

SCANNER FINDINGS:
{issues_text}

Your tasks:
1. For each finding, decide if it is a TRUE POSITIVE or FALSE POSITIVE.
2. For false positives, explain why (e.g. controlled input, unreachable code, test-only context).
3. Identify any ADDITIONAL vulnerabilities in THIS file that the scanners missed (only ones you can point to at a specific line shown above).
4. Add exploitation context for true positives (how could an attacker exploit this?).

Respond ONLY as JSON (no markdown fences) with this exact structure:
{{
  "reviewed": [
    {{
      "index": 1,
      "false_positive": false,
      "fp_reason": null,
      "exploitation_context": "An attacker could ..."
    }}
  ],
  "additional_issues": [
    {{
      "line": 42,
      "severity": "high",
      "category": "Broken Access Control",
      "description": "...",
      "exploitation_context": "..."
    }}
  ]
}}"""
    return prompt, windowed


def _llm_enrich(
    issues: list[dict],
    file_content: str,
    filename: str = "",
    parsed_file: dict | None = None,
    warnings: list[str] | None = None,
) -> list[dict]:
    """
    Sends one file's scanner findings (possibly none) to the LLM for triage and
    for finding extra issues. Returns the final issue list for that file.

    Guarantees:
      * never raises — any LLM/parsing problem falls back to the raw findings
        and is recorded in ``warnings``;
      * the LLM cannot dismiss HIGH/CRITICAL findings from Bandit/Semgrep —
        a dismissal suggestion is attached to the description for a human;
      * LLM-only findings must point at a real line of this file.
    """
    notes: list[str] = warnings if warnings is not None else []
    label = filename or (issues[0]["filename"] if issues else "file")

    try:
        prompt, windowed = _build_enrichment_prompt(issues, file_content)
        resp = _get_llm().invoke([
            SystemMessage(content="You are a code security expert. Respond only with valid JSON."),
            HumanMessage(content=prompt),
        ])
        data = parse_json_object(getattr(resp, "content", None))
    except Exception as exc:
        logger.warning("LLM enrichment failed for %s: %s — returning raw scanner results", label, exc)
        notes.append(f"LLM triage failed for {label} ({type(exc).__name__}); scanner results are unfiltered")
        return issues

    if data is None:
        notes.append(f"LLM triage returned unusable output for {label}; scanner results are unfiltered")
        return issues
    if windowed:
        notes.append(f"{label} is large: the LLM reviewed only the regions around findings")

    reviewed_map: dict[int, dict] = {}
    for r in as_list(data.get("reviewed")):
        if isinstance(r, dict):
            idx = as_int(r.get("index"), default=-1)
            if idx > 0:
                reviewed_map[idx] = r

    enriched: list[dict] = []
    for idx, issue in enumerate(issues, 1):
        review = reviewed_map.get(idx, {})
        issue = dict(issue)
        if review.get("false_positive") is True:
            reason = as_str(review.get("fp_reason"), "Dismissed by LLM reviewer") or "Dismissed by LLM reviewer"
            protected = (
                issue.get("source") in _DETERMINISTIC_SOURCES
                and _sev_value(issue.get("severity")) in _PROTECTED_SEVERITIES
            )
            if protected:
                issue["description"] = (
                    f"{issue['description']}\n\nNote: the LLM reviewer suggested this may be a false "
                    f"positive ({reason[:300]}). It was kept because HIGH/CRITICAL scanner findings "
                    "must be dismissed by a human."
                )
            else:
                issue["false_positive"] = True
                issue["fp_reason"] = reason[:500]
        else:
            ctx = as_str(review.get("exploitation_context"))
            if ctx:
                issue["description"] = issue["description"] + f"\n\nExploitation: {ctx[:800]}"
        enriched.append(issue)

    # LLM-only findings: validate before trusting.
    n_lines = len(file_content.splitlines())
    rejected = 0
    for extra in as_list(data.get("additional_issues")):
        if not isinstance(extra, dict):
            rejected += 1
            continue
        line = as_int(extra.get("line"), default=0)
        desc = as_str(extra.get("description")).strip()
        if not desc or not (1 <= line <= n_lines):
            rejected += 1
            continue
        if parsed_file is not None and not in_scope(parsed_file, line):
            continue                                   # outside the PR's changes
        try:
            enriched.append(SecurityIssue(
                filename    = label,                   # never trust a model-supplied filename
                line        = line,
                severity    = as_severity(extra.get("severity")),
                category    = as_str(extra.get("category"), "Security Issue")[:80] or "Security Issue",
                description = desc[:1500],
                source      = "llm",
            ).model_dump())
        except Exception:
            rejected += 1
    if rejected:
        notes.append(f"{rejected} LLM-suggested issue(s) for {label} were discarded (no valid line/description)")

    logger.debug("LLM enrichment: %d raw → %d final issues", len(issues), len(enriched))
    return enriched


# ─── Main agent ───────────────────────────────────────────────────────────────

def run(state: dict[str, Any]) -> dict[str, Any]:
    """
    LangGraph node function.
    Input:  state["parsed_files"]
    Output: {"security_issues": list[dict], "warnings": list[str]}
    """
    parsed_files = state.get("parsed_files", [])
    warnings: list[str] = []
    raw_by_file: dict[str, list[dict]] = {pf["filename"]: [] for pf in parsed_files}
    scanned_ok: set[str] = set()

    # 1) Scanners — one worker per file
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {}
        for pf in parsed_files:
            errs: list[str] = []
            futures[executor.submit(_scan_file, pf, errs)] = (pf, errs)
        for future in as_completed(futures):
            pf, errs = futures[future]
            warnings.extend(dict.fromkeys(errs))          # de-duplicated, order kept
            try:
                raw_by_file[pf["filename"]] = future.result()
                scanned_ok.add(pf["filename"])
            except Exception as exc:
                logger.error("Scanner failed on %s: %s", pf.get("filename"), exc)
                warnings.append(f"Security scan crashed on {pf.get('filename')} ({type(exc).__name__})")

    total_raw = sum(len(v) for v in raw_by_file.values())
    logger.info("security_agent: %d raw issues from scanners", total_raw)

    # 2) LLM triage + extra findings — parallel, per file
    final_by_file: dict[str, list[dict]] = dict(raw_by_file)
    review_clean = os.getenv("LLM_REVIEW_CLEAN_FILES", "true").lower() != "false"
    to_review = [
        pf for pf in parsed_files
        if pf["filename"] in scanned_ok and (raw_by_file[pf["filename"]] or review_clean)
        and pf.get("content", "").strip()
    ]

    if to_review and not llm_configured():
        warnings.append("LLM triage skipped: GROQ_API_KEY is not set — findings are scanner-only and unfiltered")
    elif to_review:
        workers = max(1, int(os.getenv("LLM_CONCURRENCY", "3")))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {}
            for pf in to_review:
                fname, notes = pf["filename"], []
                fut = executor.submit(_llm_enrich, raw_by_file[fname], pf.get("content", ""), fname, pf, notes)
                futures[fut] = (fname, notes)
            for future in as_completed(futures):
                fname, notes = futures[future]
                warnings.extend(notes)
                try:
                    final_by_file[fname] = future.result()
                except Exception as exc:       # _llm_enrich shouldn't raise; belt and braces
                    logger.error("LLM enrichment crashed on %s: %s", fname, exc)
                    warnings.append(f"LLM triage crashed for {fname} ({type(exc).__name__})")

    final_issues: list[dict] = []
    for pf in parsed_files:                     # keep PR file order
        final_issues.extend(final_by_file.get(pf["filename"], []))

    logger.info("security_agent: %d final issues after LLM enrichment", len(final_issues))
    return {"security_issues": final_issues, "warnings": list(dict.fromkeys(warnings))}
