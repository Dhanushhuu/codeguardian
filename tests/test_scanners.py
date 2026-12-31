import subprocess
from types import SimpleNamespace

from graph.state import Language
from tools import semgrep_scanner
from tools.bandit_scanner import run_bandit
from tools.semgrep_scanner import run_semgrep


def test_bandit_finds_pickle():
    errs: list[str] = []
    issues = run_bandit("x.py", "import pickle\ndef f(d):\n    return pickle.loads(d)\n", errs)
    assert issues and errs == []
    assert {i["source"] for i in issues} == {"bandit"}


def test_bandit_syntax_error_is_reported_not_clean():
    errs: list[str] = []
    assert run_bandit("x.py", "def broken(:\n", errs) == []
    assert any("could not analyse" in e for e in errs)


def test_semgrep_local_rules_end_to_end():
    errs: list[str] = []
    issues = run_semgrep("a.py", "import os\ndef f(x):\n    return eval(x)\n", Language.PYTHON, errs)
    assert errs == []
    assert [(i["line"], i["code_snippet"]) for i in issues] == [(3, "return eval(x)")]


def test_semgrep_nonzero_exit_is_reported(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=2, stdout="", stderr="boom"))
    errs: list[str] = []
    assert run_semgrep("a.py", "x=1", Language.PYTHON, errs) == []
    assert errs and "did not complete" in errs[0]


def test_semgrep_missing_binary_is_reported(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError()
    monkeypatch.setattr(subprocess, "run", boom)
    errs: list[str] = []
    assert run_semgrep("a.py", "x=1", Language.PYTHON, errs) == []
    assert any("not installed" in e for e in errs)


def test_semgrep_requires_login_snippet_is_replaced_from_source(monkeypatch):
    out = ('{"results":[{"check_id":"r.x","start":{"line":2},"end":{"line":2},'
           '"extra":{"severity":"ERROR","message":"m","lines":"requires login"}}],"errors":[]}')
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=out, stderr=""))
    issues = run_semgrep("a.py", "a = 1\nb = eval(x)\n", Language.PYTHON, [])
    assert issues[0]["code_snippet"] == "b = eval(x)"


def test_semgrep_uses_metrics_off_and_no_version_check(monkeypatch):
    seen = {}
    def fake(cmd, **k):
        seen["cmd"] = cmd
        return SimpleNamespace(returncode=0, stdout='{"results":[],"errors":[]}', stderr="")
    monkeypatch.setattr(subprocess, "run", fake)
    run_semgrep("a.py", "x=1", Language.PYTHON, [])
    assert "--metrics=off" in seen["cmd"] and "--disable-version-check" in seen["cmd"]
