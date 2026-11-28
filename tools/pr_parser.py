

from __future__ import annotations

import ast
import logging
import re
from typing import Any

from graph.state import Language, ParsedFile, PRFile

logger = logging.getLogger(__name__)

_EXT_MAP: dict[str, Language] = {
    ".py":  Language.PYTHON,
    ".js":  Language.JAVASCRIPT,
    ".ts":  Language.TYPESCRIPT,
    ".jsx": Language.JSX,
    ".tsx": Language.TSX,
}

_IGNORE_PATTERNS = {
    "package-lock.json", "yarn.lock", "poetry.lock",
    ".min.js", ".min.css", ".map",
}


def detect_language(filename: str) -> Language:
    for pattern in _IGNORE_PATTERNS:
        if filename.endswith(pattern):
            return Language.UNKNOWN
    suffix = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
    return _EXT_MAP.get(suffix.lower(), Language.UNKNOWN)


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_changed_lines(patch: str) -> list[int]:
    """
    Returns the 1-based line numbers (in the NEW version of the file) that a
    unified-diff ``patch`` adds or modifies. Empty list when the patch is empty
    or unparseable (callers then treat the whole file as in scope).
    """
    if not patch:
        return []
    changed: list[int] = []
    new_line = 0
    in_hunk = False
    for raw in patch.splitlines():
        m = _HUNK_RE.match(raw)
        if m:
            new_line = int(m.group(1))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            changed.append(new_line)
            new_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            continue                      # removed line: no new-file line number
        elif raw.startswith("\\"):        # "\ No newline at end of file"
            continue
        else:
            new_line += 1                 # context line
    return changed


def python_syntax_error(source: str) -> str | None:
    """Returns a short description if ``source`` is not valid Python, else None."""
    try:
        ast.parse(source)
        return None
    except SyntaxError as exc:
        return f"line {exc.lineno}: {exc.msg}"
    except (ValueError, RecursionError) as exc:   # e.g. null bytes, absurd nesting
        return str(exc)


def extract_python_functions(source: str) -> list[dict[str, Any]]:
    """
    Returns list of {name, start_line, end_line, source} dicts.
    Falls back to empty list on any parse error.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    lines     = source.splitlines()
    functions: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start      = node.lineno - 1
            end        = node.end_lineno or start
            func_lines = lines[start:end]
            functions.append({
                "name":       node.name,
                "start_line": node.lineno,
                "end_line":   end,
                "source":     "\n".join(func_lines),
            })

    return functions


def parse_pr_files_with_report(raw_files: list[dict]) -> tuple[list[ParsedFile], list[str]]:
    """
    Converts raw PR file dicts into enriched ParsedFile objects.

    Returns ``(parsed, notes)``. ``notes`` is a list of human-readable strings
    describing files that were skipped (unsupported type, malformed entry,
    empty content) or only partially analysable (Python syntax errors), so the
    review report can say so instead of silently reporting "clean".
    """
    parsed: list[ParsedFile] = []
    notes: list[str] = []

    for raw in raw_files:
        try:
            pf = PRFile(**raw)
        except Exception as exc:
            logger.warning("Skipping malformed PR file entry: %s", exc)
            notes.append(f"Skipped a malformed file entry: {type(exc).__name__}")
            continue

        lang = detect_language(pf.filename)
        # The extension wins. If it is unknown, honour an explicit, supported
        # language hint from the caller (e.g. the UI dropdown) — but never for
        # files on the ignore list (lockfiles, minified bundles, ...).
        if (
            lang == Language.UNKNOWN
            and pf.language != Language.UNKNOWN
            and not any(pf.filename.endswith(pat) for pat in _IGNORE_PATTERNS)
        ):
            lang = pf.language

        if lang == Language.UNKNOWN:
            logger.debug("Skipping unsupported file: %s", pf.filename)
            notes.append(f"Skipped {pf.filename}: unsupported file type")
            continue

        if not pf.content.strip():
            notes.append(f"Skipped {pf.filename}: no file content was available to scan")
            continue

        functions: list[dict] = []
        ast_available = False

        if lang == Language.PYTHON:
            err = python_syntax_error(pf.content)
            if err:
                notes.append(
                    f"{pf.filename}: Python syntax error ({err}); "
                    "AST-based checks were skipped for this file"
                )
            else:
                functions     = extract_python_functions(pf.content)
                ast_available = True

        parsed.append(ParsedFile(
            filename      = pf.filename,
            language      = lang,
            content       = pf.content,
            patch         = pf.patch,
            additions     = pf.additions,
            deletions     = pf.deletions,
            functions     = functions,
            ast_available = ast_available,
            changed_lines = parse_changed_lines(pf.patch),
        ))
        logger.debug("Parsed %s (%s) — %d function(s)", pf.filename, lang, len(functions))

    logger.info("parse_pr_files: %d/%d files accepted", len(parsed), len(raw_files))
    return parsed, notes


def parse_pr_files(raw_files: list[dict]) -> list[ParsedFile]:
    """Backwards-compatible wrapper: returns only the parsed files."""
    return parse_pr_files_with_report(raw_files)[0]
