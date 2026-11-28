

from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
from typing import Any

from graph.state import Language, SecurityIssue, Severity

logger = logging.getLogger(__name__)

_RULESET: dict[Language, str] = {
    Language.PYTHON:     "p/python",
    Language.JAVASCRIPT: "p/javascript",
    Language.TYPESCRIPT: "p/typescript",
    Language.JSX:        "p/javascript",
    Language.TSX:        "p/typescript",
}

_FILE_EXTENSION: dict[Language, str] = {
    Language.PYTHON:     ".py",
    Language.JAVASCRIPT: ".js",
    Language.TYPESCRIPT: ".ts",
    Language.JSX:        ".jsx",
    Language.TSX:        ".tsx",
}

_SEVERITY_MAP = {
    "ERROR":   Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO":    Severity.LOW,
}


def run_semgrep(
    filename: str,
    source_code: str,
    language: Language,
    errors: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Runs Semgrep on source_code and returns SecurityIssue-compatible dicts.

    Rules come from the Semgrep registry (``p/python`` etc.), which needs network
    access. Set ``SEMGREP_CONFIG`` to a local rules file/directory to run offline.

    If ``errors`` is given, a message is appended whenever Semgrep did not
    actually scan the file (missing binary, rule download failure, timeout,
    unreadable output). An empty result plus an entry in ``errors`` means
    "not scanned", NOT "clean".
    """
    issues: list[dict] = []
    problems: list[str] = errors if errors is not None else []
    ruleset = os.getenv("SEMGREP_CONFIG") or _RULESET.get(language)
    ext     = _FILE_EXTENSION.get(language, ".py")

    if not ruleset:
        logger.debug("No Semgrep ruleset for language %s — skipping", language)
        return issues

    with tempfile.NamedTemporaryFile(
        suffix=ext, mode="w", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(source_code)
        tmp_path = tmp.name

    try:
        result = subprocess.run(
            ["semgrep", "--config", ruleset, "--json", "--quiet", "--no-git-ignore",
             "--metrics=off", "--disable-version-check", tmp_path],
            capture_output=True, text=True, timeout=60,
        )
        # 0 = clean, 1 = findings (with --error); anything else, or no JSON, means
        # Semgrep did not complete (e.g. the rule registry was unreachable).
        if result.returncode not in (0, 1) or not (result.stdout or "").strip():
            detail = (result.stderr or "").strip().splitlines()[-1:] or [""]
            logger.warning("Semgrep exited with code %d: %s", result.returncode, detail[0][:200])
            problems.append(
                f"Semgrep did not complete on {filename} (exit code {result.returncode}); "
                "check network access to the rule registry or set SEMGREP_CONFIG"
            )
            return issues

        raw = json.loads(result.stdout)
        if raw.get("errors"):
            problems.append(f"Semgrep reported {len(raw['errors'])} error(s) while scanning {filename}")
        src_lines = source_code.splitlines()
        for finding in raw.get("results", []):
            check_id     = finding.get("check_id", "")
            severity_str = finding.get("extra", {}).get("severity", "WARNING").upper()
            message      = finding.get("extra", {}).get("message", "")
            start_line   = finding.get("start", {}).get("line", 0)
            end_line     = finding.get("end", {}).get("line", start_line)
            lines        = (finding.get("extra", {}).get("lines") or "").strip()
            # Semgrep OSS returns the literal text "requires login" instead of the
            # matched code for registry rules — take the snippet from the source.
            if (not lines or lines.lower() == "requires login") and start_line:
                lines = "\n".join(src_lines[start_line - 1:end_line]).strip()
            category     = check_id.split(".")[-1].replace("-", " ").replace("_", " ").title()

            issue = SecurityIssue(
                filename     = filename,
                line         = start_line,
                severity     = _SEVERITY_MAP.get(severity_str, Severity.MEDIUM),
                category     = category,
                description  = message,
                source       = "semgrep",
                code_snippet = lines,
            )
            issues.append(issue.model_dump())

    except subprocess.TimeoutExpired:
        logger.error("Semgrep timed out on %s", filename)
        problems.append(f"Semgrep timed out on {filename}")
    except json.JSONDecodeError as exc:
        logger.error("Semgrep JSON parse error: %s", exc)
        problems.append(f"Semgrep produced unreadable output for {filename}")
    except FileNotFoundError:
        logger.warning("Semgrep not installed. Run: pip install semgrep")
        problems.append("Semgrep is not installed — multi-language static analysis did not run")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    logger.debug("Semgrep found %d issue(s) in %s", len(issues), filename)
    return issues