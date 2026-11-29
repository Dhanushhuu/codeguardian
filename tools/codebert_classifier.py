"""
Experimental ML / heuristic function-level vulnerability signals.

Two *separate* layers live here, and they are never confused with each other:

Findings from both layers are capped at LOW severity: they are informational and can
never change the review verdict (the CodeBERT model flags nearly every Python function).

1. CodeBERT (``source="codebert"``) — runs ONLY when ``USE_FINETUNED_MODEL=true``
   and the fine-tuned model actually loads. If it was requested but cannot be
   loaded, that is reported through ``errors`` (no silent downgrade).
   See EVALUATION.md: the Devign-trained model transfers poorly to Python.

2. Pattern heuristic (``source="heuristic"``) — a handful of regexes. Off by
   default; enable with ``ENABLE_HEURISTIC_SCANNER=true``. It is NOT a trained
   model and is not part of the evaluated "CodeBERT" configuration.
"""
from __future__ import annotations

import logging
import os
import re
import threading
from typing import Any

logger = logging.getLogger(__name__)

# (pattern, category, confidence). Identifiers are matched on word boundaries and
# never after a "." so `ast.literal_eval(`, `model.eval()` and `cursor.exec(` do
# not trigger the code-execution rules.
_VULN_PATTERNS: list[tuple[re.Pattern, str, float]] = [
    (re.compile(r"\bpickle\.loads?\("),               "Insecure Deserialization",   0.9),
    (re.compile(r"\bsubprocess\b.*\bshell\s*=\s*True"), "Shell Injection",          0.9),
    (re.compile(r"(?<![\w.])exec\s*\("),              "Arbitrary Code Execution",    0.85),
    (re.compile(r"(?<![\w.])eval\s*\("),              "Arbitrary Code Execution",    0.85),
    (re.compile(r"\bos\.system\s*\("),                "OS Command Injection",        0.8),
    (re.compile(r"\bcursor\.execute\s*\([^,)]*%"),    "SQL Injection",               0.9),
    (re.compile(r"\bcursor\.execute\s*\([^,)]*\+"),   "SQL Injection",               0.85),
    (re.compile(r'\bpassword\s*=\s*["\'][^"\']+'),    "Hardcoded Credential",        0.8),
    (re.compile(r'\bsecret\s*=\s*["\'][^"\']+'),      "Hardcoded Credential",        0.8),
    (re.compile(r'\bapi_key\s*=\s*["\'][^"\']+'),     "Hardcoded Credential",        0.8),
    (re.compile(r"\bhashlib\.md5\("),                 "Weak Cryptography",           0.7),
    (re.compile(r"\bhashlib\.sha1\("),                "Weak Cryptography",           0.65),
    (re.compile(r"\brandom\.random\(\)"),             "Insecure Randomness",         0.6),
    (re.compile(r"\bverify\s*=\s*False"),             "TLS Verification Disabled",   0.85),
    (re.compile(r"\byaml\.load\("),                   "Unsafe YAML Deserialization", 0.8),
    (re.compile(r"\b__import__\s*\("),                "Dynamic Import",              0.65),
    (re.compile(r"(?<![\w.])deserialize\s*\("),       "Possible Deserialization",    0.55),
    # Low-confidence: below _VULN_THRESHOLD on purpose → never reported on its own.
    (re.compile(r"(?<![\w.])input\s*\("),             "Unvalidated Input",           0.4),
]

_VULN_THRESHOLD = 0.5

_model = None
_tokenizer = None
_load_attempted = False
_load_error: str | None = None
_load_lock = threading.Lock()


# ─── Configuration ────────────────────────────────────────────────────────────

def ml_enabled() -> bool:
    return os.getenv("USE_FINETUNED_MODEL", "false").lower() == "true"


def heuristic_enabled() -> bool:
    return os.getenv("ENABLE_HEURISTIC_SCANNER", "false").lower() == "true"


# ─── Heuristic layer ──────────────────────────────────────────────────────────

def _blank_comment_lines(source: str) -> str:
    """Blanks whole-line comments (keeping line structure) so `# eval(x)` is ignored."""
    return "\n".join("" if ln.lstrip().startswith("#") else ln for ln in source.split("\n"))


def _heuristic_matches(source: str) -> list[tuple[str, float, int]]:
    """Returns (category, confidence, 0-based line offset in ``source``), best per category."""
    text = _blank_comment_lines(source)
    best: dict[str, tuple[float, int]] = {}
    for pattern, category, confidence in _VULN_PATTERNS:
        m = pattern.search(text)
        if not m:
            continue
        offset = text.count("\n", 0, m.start())
        if category not in best or confidence > best[category][0]:
            best[category] = (confidence, offset)
    return [(cat, conf, off) for cat, (conf, off) in best.items()]


def _heuristic_score(source: str) -> tuple[float, list[str]]:
    """Highest confidence and matching categories for a function's source."""
    matches = _heuristic_matches(source)
    if not matches:
        return 0.0, []
    return max(m[1] for m in matches), [m[0] for m in matches]


def heuristic_findings(filename: str, functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Regex findings for Python functions (``source="heuristic"``). Opt-in layer."""
    from graph.state import SecurityIssue, Severity

    issues: list[dict] = []
    for func in functions:
        source = func.get("source", "")
        if not source.strip():
            continue
        start = int(func.get("start_line", 0) or 0)
        name = func.get("name", "unknown")
        lines = source.split("\n")
        for category, confidence, offset in _heuristic_matches(source):
            if confidence < _VULN_THRESHOLD:
                continue
            issues.append(SecurityIssue(
                filename=filename,
                line=start + offset,
                severity=Severity.LOW,          # experimental → informational, never verdict-driving
                category=category,
                description=(
                    f"[informational] Pattern heuristic (regex, not a trained model) matched "
                    f"`{category}` in `{name}` (confidence {confidence:.0%})."
                ),
                source="heuristic",
                code_snippet=lines[offset].strip()[:300] if offset < len(lines) else None,
            ).model_dump())
    return issues


# ─── Fine-tuned CodeBERT layer ────────────────────────────────────────────────

def _load_model():
    """Loads the fine-tuned model once (thread-safe). Returns (model, tokenizer, error)."""
    global _model, _tokenizer, _load_attempted, _load_error

    with _load_lock:
        if _load_attempted:
            return _model, _tokenizer, _load_error
        _load_attempted = True

        model_path = os.getenv("CODEBERT_MODEL_PATH", "data/models/codebert-vulnerability-detector")
        if not os.path.isdir(model_path):
            _load_error = f"Fine-tuned CodeBERT requested but model directory not found: {model_path}"
            logger.warning(_load_error)
            return None, None, _load_error
        try:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            logger.info("Loading fine-tuned CodeBERT from %s", model_path)
            _tokenizer = AutoTokenizer.from_pretrained(model_path)  # nosec B615 - local directory (checked above), no Hub download
            _model = AutoModelForSequenceClassification.from_pretrained(model_path)  # nosec B615 - local directory
            _model.eval()
        except ImportError:
            _load_error = "Fine-tuned CodeBERT requested but `transformers`/`torch` are not installed"
            logger.warning(_load_error)
            _model = _tokenizer = None
        except Exception as exc:  # corrupt weights, OOM, ...
            _load_error = f"Fine-tuned CodeBERT failed to load: {type(exc).__name__}"
            logger.warning("%s: %s", _load_error, exc)
            _model = _tokenizer = None
        return _model, _tokenizer, _load_error


def classify_functions(
    filename: str,
    functions: list[dict[str, Any]],
    errors: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Fine-tuned CodeBERT inference over Python functions.

    Returns [] immediately (importing nothing heavy) unless ``USE_FINETUNED_MODEL=true``.
    Never falls back to regexes; use :func:`heuristic_findings` for that layer.
    """
    problems: list[str] = errors if errors is not None else []
    if not ml_enabled() or not functions:
        return []

    model, tokenizer, load_error = _load_model()
    if model is None:
        if load_error and load_error not in problems:
            problems.append(load_error)
        return []

    from graph.state import SecurityIssue, Severity
    import torch

    issues: list[dict] = []
    failed = 0
    for func in functions:
        source = func.get("source", "")
        if not source.strip():
            continue
        start_line = func.get("start_line", 0)
        func_name = func.get("name", "unknown")
        try:
            inputs = tokenizer(source, return_tensors="pt", max_length=512,
                               truncation=True, padding=True)
            with torch.no_grad():
                probs = torch.softmax(model(**inputs).logits, dim=-1)
                vuln_prob = probs[0][1].item()
        except Exception as exc:
            failed += 1
            logger.warning("CodeBERT inference failed for %s: %s", func_name, exc)
            continue

        if vuln_prob >= _VULN_THRESHOLD:
            issues.append(SecurityIssue(
                filename=filename,
                line=start_line,
                severity=Severity.LOW,          # experimental → informational, never verdict-driving
                category="ML-Detected Vulnerability",
                description=(
                    f"[informational] CodeBERT (fine-tuned on Devign C data; experimental, see "
                    f"EVALUATION.md) flagged `{func_name}` with {vuln_prob:.0%} confidence."
                ),
                source="codebert",
                code_snippet=source[:300],
            ).model_dump())

    if failed:
        problems.append(f"CodeBERT inference failed for {failed} function(s) in {filename}")
    logger.debug("CodeBERT: %d function(s) in %s → %d issue(s)", len(functions), filename, len(issues))
    return issues
