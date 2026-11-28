from __future__ import annotations

import ast
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from graph.state import GeneratedTest, Language
from tools.llm_utils import (
    INJECTION_GUARD, MAX_PROMPT_CODE_CHARS, as_str, get_llm, llm_configured, wrap_code,
)

logger = logging.getLogger(__name__)

# Tests are generated for Python only: that is the only language for which the
# parser extracts function-level source (see tools/pr_parser.py).
_FRAMEWORK = "pytest"

_FENCE_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def _get_llm():
    return get_llm(temperature=0.2)


def _extract_code(reply: Any) -> str:
    """Pulls the test source out of a model reply (fenced block preferred)."""
    text = as_str(reply).strip()
    if not text:
        return ""
    m = _FENCE_RE.search(text)
    return (m.group(1) if m else text).strip()


def _generate_tests(
    filename: str,
    functions: list[dict],
    issues: list[dict],
    warnings: list[str] | None = None,
) -> dict | None:
    """
    Generates a pytest file for the given functions. Returns a GeneratedTest dict,
    or None if the model returned nothing usable (empty / not valid Python).
    """
    notes: list[str] = warnings if warnings is not None else []
    funcs = functions[:5]
    func_names = [f["name"] for f in funcs]
    sources = "\n\n".join(f.get("source", "") for f in funcs)
    if len(sources) > MAX_PROMPT_CODE_CHARS:
        sources = sources[:MAX_PROMPT_CODE_CHARS]
        notes.append(f"Tests for {filename} were generated from truncated function source")

    findings = "\n".join(
        f"- line {i.get('line')}: {i.get('category')}"
        for i in issues if i.get("filename") == filename and not i.get("false_positive")
    ) or "(none reported)"

    module = os.path.splitext(os.path.basename(filename))[0]
    prompt = f"""You are a senior test engineer writing pytest tests.

{INJECTION_GUARD}

FILE: {filename}  (importable as module `{module}`)
FUNCTIONS TO TEST: {", ".join(func_names)}
SECURITY FINDINGS REPORTED FOR THIS FILE (suggested fixes have NOT been applied to the code):
{findings}

FUNCTION SOURCE:
{wrap_code(sources)}

Write a pytest test file that:
1. Tests the NORMAL (happy path) behaviour of each function as it is written today.
2. Tests EDGE CASES: empty input, None, very large input, special characters.
3. For each reported security finding, adds a test that asserts the SAFE behaviour
   (e.g. a SQL-injection string is not executed, shell metacharacters are not interpreted)
   and mark it `@pytest.mark.xfail(reason="vulnerability not fixed yet", strict=False)`,
   because the code under test has not been patched.
4. Uses mocking for external dependencies (DB, filesystem, HTTP).

Respond with ONLY the complete Python test file inside a single ```python code block.
No explanation before or after."""

    try:
        resp = _get_llm().invoke([
            SystemMessage(content="You are a test engineering expert. Output only a Python code block."),
            HumanMessage(content=prompt),
        ])
        content = _extract_code(getattr(resp, "content", None))
    except Exception as exc:
        logger.warning("Test generation failed for %s: %s", filename, exc)
        notes.append(f"Test generation failed for {filename} ({type(exc).__name__})")
        return None

    if not content:
        notes.append(f"Test generation returned no code for {filename}")
        return None
    try:
        ast.parse(content)
    except (SyntaxError, ValueError):
        notes.append(f"Generated tests for {filename} were discarded: not valid Python")
        return None

    covers = [n for n in func_names if re.search(rf"\b{re.escape(n)}\b", content)]
    try:
        return GeneratedTest(
            filename  = f"test_{os.path.basename(filename)}",
            framework = _FRAMEWORK,
            content   = content,
            covers    = covers,
        ).model_dump()
    except Exception as exc:
        notes.append(f"Generated tests for {filename} failed validation ({type(exc).__name__})")
        return None


def run(state: dict[str, Any]) -> dict[str, Any]:
    """
    LangGraph node function.
    Input:  state["parsed_files"], state["security_issues"]
    Output: {"tests": list[dict], "warnings": list[str]}
    """
    parsed_files = state.get("parsed_files", [])
    issues       = state.get("security_issues", [])
    warnings: list[str] = []

    py_files = [
        pf for pf in parsed_files
        if Language(pf.get("language", "unknown")) == Language.PYTHON and pf.get("functions")
    ]
    skipped = [pf["filename"] for pf in parsed_files
               if pf not in py_files and pf.get("content", "").strip()]
    if skipped:
        warnings.append(
            f"Test generation supports Python files only; no tests for {len(skipped)} other file(s)"
        )

    limit = max(1, int(os.getenv("MAX_TEST_FILES", "5")))
    eligible = py_files[:limit]
    if len(py_files) > limit:
        warnings.append(f"Tests were generated for the first {limit} of {len(py_files)} Python files")
    logger.info("test_writer_agent: generating tests for %d file(s)", len(eligible))

    if eligible and not llm_configured():
        warnings.append("Test generation skipped: GROQ_API_KEY is not set")
        return {"tests": [], "warnings": warnings}

    def _one(pf: dict) -> tuple[dict | None, list[str]]:
        notes: list[str] = []
        return _generate_tests(pf["filename"], pf["functions"], issues, notes), notes

    tests: list[dict] = []
    workers = max(1, int(os.getenv("LLM_CONCURRENCY", "3")))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        for test, notes in executor.map(_one, eligible):
            warnings.extend(notes)
            if test:
                tests.append(test)

    logger.info("test_writer_agent: generated %d test file(s)", len(tests))
    return {"tests": tests, "warnings": list(dict.fromkeys(warnings))}
