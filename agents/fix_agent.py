from __future__ import annotations

import ast
import logging
import os
import re
import textwrap
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from graph.state import CodeFix, Severity
from tools.llm_utils import (
    INJECTION_GUARD, as_str, get_llm, llm_configured, parse_json_object, wrap_code,
)

logger = logging.getLogger(__name__)

# ─── Fix guidance templates ───────────────────────────────────────────────────
# Matched with regexes against "<category> <description>" (lower-cased), first
# match wins. Real Bandit categories look like "Hardcoded Sql Expressions" or
# "Subprocess Popen With Shell Equals True", Semgrep ones like "Subprocess Shell
# True" — so the patterns key on those words, not on our own labels.

_TEMPLATE_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\bsql\b|sql injection"),
     "Replace string-built SQL with parameterized queries. "
     "Use `cursor.execute(query, params)` where params is a tuple."),
    (re.compile(r"shell\s*=\s*true|shell equals true|with a shell|command injection|os\.system|\bsubprocess\b|\bpopen\b"),
     "Replace shell=True / os.system with a list of arguments: "
     "`subprocess.run(['cmd', 'arg1', 'arg2'])`. Never pass user input to a shell; "
     "validate user-controlled values first."),
    (re.compile(r"hardcoded|password string|funcarg|api key|secret key"),
     "Move secrets to environment variables or a secrets manager: "
     "`import os; secret = os.getenv('SECRET_NAME')`. Never commit secrets to source control, "
     "and rotate any value that was already committed."),
    (re.compile(r"\b(md5|sha1)\b|weak (hash|crypto)|hashlib|insecure hash"),
     "Replace MD5/SHA1 with SHA-256 or stronger: `hashlib.sha256(data).hexdigest()`. "
     "For passwords use bcrypt/argon2/scrypt — never a raw hash. "
     "(If the hash is not security-relevant, pass `usedforsecurity=False`.)"),
    (re.compile(r"yaml"),
     "Replace yaml.load() with yaml.safe_load(), which refuses arbitrary Python objects."),
    (re.compile(r"pickle|marshal|deserializ"),
     "Do not unpickle/deserialize untrusted data. Use a data-only format such as json.loads(); "
     "if pickle is unavoidable, only load data from trusted, signed sources."),
    (re.compile(r"\beval\b|\bexec\b|exec used|code execution"),
     "Replace eval()/exec() with ast.literal_eval() for literals, or refactor to avoid dynamic "
     "code execution entirely."),
    (re.compile(r"verify\s*=\s*false|cert(ificate)? validation|tls verification|\bssl\b"),
     "Remove `verify=False` / disabled certificate checks. For a private CA pass "
     "`verify='/path/to/ca-bundle.crt'` instead."),
    (re.compile(r"autoescape|jinja"),
     "Enable autoescaping (`autoescape=True` / `select_autoescape()`) so template output is HTML-escaped."),
    (re.compile(r"mktemp|insecure temp"),
     "Replace tempfile.mktemp() with tempfile.mkstemp() or NamedTemporaryFile(), which create the file atomically."),
    (re.compile(r"flask.*debug|debug.*flask|werkzeug|debug mode|debug\s*=\s*true"),
     "Never run with debug=True outside local development; read the flag from configuration."),
    (re.compile(r"\brandom\b"),
     "Use the `secrets` module (`secrets.token_urlsafe()`) for tokens, keys and anything security-sensitive."),
    (re.compile(r"\bxml\b|xxe"),
     "Parse untrusted XML with the `defusedxml` package instead of the standard library parsers."),
    (re.compile(r"chmod|permissive|0o?777|file permission"),
     "Use the least-privilege file mode (e.g. 0o600 for secrets, 0o644 for public files)."),
    (re.compile(r"tarfile|extractall|path traversal"),
     "Validate every archive member path (reject absolute paths and '..') before extracting, "
     "or use `filter='data'` on Python 3.12+."),
    (re.compile(r"access control|authoriz|idor|authenticat|missing auth"),
     "Enforce the authorization check on the server for every request, and verify the caller owns "
     "or may access the referenced object before reading or changing it."),
    (re.compile(r"ssrf|open redirect|redirect"),
     "Validate the target against an allow-list of hosts/paths before fetching or redirecting."),
    (re.compile(r"docstring"),
     "Add a Google-style docstring describing the function's purpose, arguments and return value."),
    (re.compile(r"complexity"),
     "Refactor by extracting sub-functions for each logical block. "
     "Aim for a cyclomatic complexity of 10 or less per function."),
]

_FALLBACK_GUIDANCE = (
    "Follow OWASP secure-coding guidance for this class of issue and keep the change minimal."
)


def _get_template(category: str, description: str = "") -> str:
    key = f"{category} {description}".lower()
    for pattern, guidance in _TEMPLATE_RULES:
        if pattern.search(key):
            return guidance
    return _FALLBACK_GUIDANCE


def _is_generic_fallback(text: str) -> bool:
    return text == _FALLBACK_GUIDANCE


# ─── Helpers ──────────────────────────────────────────────────────────────────

_LANG_LABEL = {".py": "python", ".js": "javascript", ".jsx": "jsx", ".ts": "typescript", ".tsx": "tsx"}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2}
_FIX_SEVERITIES = {Severity.CRITICAL.value, Severity.HIGH.value, Severity.MEDIUM.value}
# Sources whose findings are too unreliable to auto-generate fixes for.
_NO_FIX_SOURCES = {"codebert", "heuristic"}


def _get_llm():
    return get_llm(temperature=0.1)


def _sev_value(sev: Any) -> str:
    return str(getattr(sev, "value", sev)).lower()


def _lang_label(filename: str) -> str:
    return _LANG_LABEL.get(os.path.splitext(filename)[1].lower(), "")


def _snippet_from_file(content: str, line: int, before: int = 2, after: int = 8) -> str:
    """Real source lines around ``line`` (1-based), not a character-offset guess."""
    lines = content.splitlines()
    if not lines or line < 1:
        return ""
    lo, hi = max(0, line - 1 - before), min(len(lines), line + after)
    return "\n".join(lines[lo:hi])


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _validate_fix(fixed: str, original: str, filename: str, file_content: str) -> tuple[bool, str | None]:
    """
    Returns (validated, note). ``validated`` means: the replacement parses (Python
    only) AND the quoted original really occurs in the file. It does NOT mean the
    fix is correct or secure — a human still has to review it.
    """
    if not fixed.strip():
        return False, "the replacement code is empty"

    notes: list[str] = []
    ok = True

    if filename.lower().endswith(".py"):
        try:
            ast.parse(textwrap.dedent(fixed))
        except (SyntaxError, ValueError) as exc:
            ok = False
            notes.append(f"replacement does not parse as Python ({type(exc).__name__})")
    else:
        ok = False
        notes.append("syntax validation is only implemented for Python files")

    if not original.strip() or _normalize(original) not in _normalize(file_content):
        ok = False
        notes.append("the quoted original code was not found verbatim in the file")

    return ok, "; ".join(notes) or None


# ─── Single-issue fix generation ──────────────────────────────────────────────

def _generate_fix(issue: dict, file_content: str) -> dict | None:
    """
    Asks the LLM to produce a minimal fix for one issue.
    Returns a CodeFix dict, or None if the model gave nothing usable.
    """
    template = _get_template(issue.get("category", ""), issue.get("description", ""))
    snippet = (
        issue.get("code_snippet")
        or _snippet_from_file(file_content, int(issue.get("line") or 0))
    )
    lang = _lang_label(issue["filename"])

    prompt = f"""You are a security engineer fixing a code vulnerability.

{INJECTION_GUARD}

ISSUE:
  File:        {issue['filename']}
  Line:        {issue['line']}
  Category:    {issue['category']}
  Severity:    {_sev_value(issue['severity'])}
  Description: {issue['description']}

VULNERABLE SNIPPET:
{wrap_code(snippet)}

FIX GUIDANCE: {template}

Produce a minimal, correct fix in {lang or 'the same language'}. Do NOT rewrite unrelated code.
"original" must be copied exactly from the snippet above.

Respond ONLY as JSON (no markdown fences):
{{
  "description": "One sentence describing the fix",
  "original": "the exact vulnerable code (5-15 lines max)",
  "fixed":    "the corrected replacement code",
  "explanation": "Why this fix eliminates the vulnerability"
}}"""

    try:
        resp = _get_llm().invoke([
            SystemMessage(content="You are a security code-fix expert. Respond only with valid JSON."),
            HumanMessage(content=prompt),
        ])
        data = parse_json_object(getattr(resp, "content", None))
    except Exception as exc:
        logger.warning("Fix generation failed for issue %s: %s", issue.get("id"), exc)
        return None

    if data is None:
        logger.warning("Fix generation returned unusable output for issue %s", issue.get("id"))
        return None

    fixed_code = as_str(data.get("fixed"))
    if not fixed_code.strip():
        logger.warning("Fix generation returned no replacement code for issue %s", issue.get("id"))
        return None

    original = as_str(data.get("original"), snippet)
    validated, note = _validate_fix(fixed_code, original, issue["filename"], file_content)
    if not validated:
        logger.info("Fix for %s is unvalidated: %s", issue.get("id"), note)

    try:
        return CodeFix(
            issue_id        = issue.get("id", "unknown"),
            filename        = issue["filename"],
            description     = as_str(data.get("description"), "Suggested fix")[:500],
            original        = original,
            fixed           = fixed_code,
            explanation     = as_str(data.get("explanation"))[:1500],
            validated       = validated,
            validation_note = note,
        ).model_dump()
    except Exception as exc:
        logger.warning("Fix for issue %s failed model validation: %s", issue.get("id"), exc)
        return None


# ─── Selection ────────────────────────────────────────────────────────────────

def select_fixable(security_issues: list[dict], limit: int) -> list[dict]:
    """
    Picks which findings get an LLM-written fix: not dismissed, MEDIUM or above,
    from a reliable source; most severe first; one per (file, line); at most ``limit``.
    """
    candidates = [
        i for i in security_issues
        if (
            not i.get("false_positive")
            and _sev_value(i.get("severity")) in _FIX_SEVERITIES
            and i.get("source") not in _NO_FIX_SOURCES
        )
    ]
    candidates.sort(key=lambda i: (
        _SEV_RANK.get(_sev_value(i.get("severity")), 9),
        i.get("filename", ""),
        i.get("line", 0),
    ))
    chosen: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for issue in candidates:
        key = (issue.get("filename", ""), issue.get("line", 0))
        if key in seen:
            continue                      # same line already flagged by another scanner
        seen.add(key)
        chosen.append(issue)
        if len(chosen) >= limit:
            break
    return chosen


def run(state: dict[str, Any]) -> dict[str, Any]:
    """
    LangGraph node function.
    Input:  state["security_issues"], state["parsed_files"]
    Output: {"fixes": list[dict], "warnings": list[str]}
    """
    security_issues = state.get("security_issues", [])
    parsed_files    = state.get("parsed_files", [])
    warnings: list[str] = []

    content_map = {pf["filename"]: pf.get("content", "") for pf in parsed_files}
    limit = max(1, int(os.getenv("MAX_FIXES", "10")))
    fixable = select_fixable(security_issues, limit)

    logger.info("fix_agent: generating fixes for %d/%d issue(s)", len(fixable), len(security_issues))
    if not fixable:
        return {"fixes": [], "warnings": warnings}
    if not llm_configured():
        warnings.append("Fix generation skipped: GROQ_API_KEY is not set")
        return {"fixes": [], "warnings": warnings}

    workers = max(1, int(os.getenv("LLM_CONCURRENCY", "3")))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(
            lambda issue: _generate_fix(issue, content_map.get(issue["filename"], "")),
            fixable,
        ))

    fixes = [r for r in results if r]
    failed = len(results) - len(fixes)
    if failed:
        warnings.append(f"Fix generation produced nothing usable for {failed} of {len(results)} finding(s)")

    logger.info("fix_agent: generated %d fix(es)", len(fixes))
    return {"fixes": fixes, "warnings": warnings}
