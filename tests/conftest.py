"""Shared pytest fixtures: every test starts from a clean, offline, deterministic environment."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAMPLE_PATH = ROOT / "data" / "samples" / "vulnerable_example.py"

_ENV_TO_CLEAR = [
    "GROQ_API_KEY", "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "GITHUB_ALLOWED_REPOS",
    "CODEGUARDIAN_API_KEY", "ENABLE_HEURISTIC_SCANNER", "USE_FINETUNED_MODEL",
    "REVIEW_CHANGED_LINES_ONLY", "LLM_REVIEW_CLEAN_FILES", "MAX_FIXES", "MAX_TEST_FILES",
]


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch, tmp_path):
    for key in _ENV_TO_CLEAR:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("REPORT_OUTPUT_DIR", str(tmp_path / "reports"))
    # Offline, deterministic Semgrep rules (the registry needs network access).
    monkeypatch.setenv("SEMGREP_CONFIG", str(FIXTURES / "semgrep_rules.yml"))
    yield


@pytest.fixture
def sample_code() -> str:
    return SAMPLE_PATH.read_text(encoding="utf-8")
