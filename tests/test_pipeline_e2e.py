"""End-to-end: real graph, real Bandit, real Semgrep (offline rules); LLM is faked or absent."""
import pytest

from graph.pipeline import run_review
from tests.fakes import FakeLLM, install_fake_llm

SAMPLE_FILES = lambda code: [{"filename": "app.py", "language": "python", "content": code}]
sev = lambda issue: getattr(issue["severity"], "value", issue["severity"])      # enum in-process, str over HTTP
HIGH_CODE = "import subprocess\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n"          # Bandit: HIGH


def test_no_key_review_is_scanner_only_and_honest(sample_code):
    state = run_review(SAMPLE_FILES(sample_code))
    assert state["error"] is None
    rep = state["report"]
    assert rep["verdict"] == "request_changes"
    sources = {i["source"] for i in rep["security_issues"]}
    assert sources <= {"bandit", "semgrep"} and "codebert" not in sources and "heuristic" not in sources   # C1
    assert any("GROQ_API_KEY is not set" in w for w in rep["warnings"])
    assert rep["fixes"] == [] and rep["tests"] == []


def test_unsupported_only_pr_is_incomplete_not_approve():
    state = run_review([{"filename": "README.md", "content": "hello"}, {"filename": "snippet", "content": "x"}])
    rep = state["report"]
    assert rep["verdict"] == "incomplete" and set(rep["files_skipped"]) == {"README.md", "snippet"}


def test_hinted_extensionless_snippet_is_scanned():
    state = run_review([{"filename": "snippet", "language": "python", "content": HIGH_CODE}])
    assert state["report"]["verdict"] == "request_changes" and state["report"]["files_reviewed"] == 1


def test_scanner_failure_without_findings_is_incomplete(monkeypatch):
    monkeypatch.setenv("SEMGREP_CONFIG", "/nonexistent/rules.yml")           # makes Semgrep fail for real
    state = run_review([{"filename": "ok.py", "content": "x = 1\n"}])
    rep = state["report"]
    assert rep["verdict"] == "incomplete" and any(w.startswith("Semgrep") for w in rep["warnings"])


def test_llm_dismissing_everything_cannot_flip_verdict_to_approve(monkeypatch, sample_code):
    install_fake_llm(monkeypatch, FakeLLM(mark_all_false_positive=True))
    state = run_review(SAMPLE_FILES(sample_code))
    rep = state["report"]
    high = [i for i in rep["security_issues"] if sev(i) in ("high", "critical") and i["source"] in ("bandit", "semgrep")]
    assert high and all(i["false_positive"] is False for i in high)
    assert rep["verdict"] == "request_changes"


def test_full_agent_chain_with_fake_llm(monkeypatch):
    install_fake_llm(monkeypatch)
    code = "import pickle\nimport subprocess\n\ndef load(data):\n    subprocess.run(data, shell=True)\n    return pickle.loads(data)\n"
    state = run_review(SAMPLE_FILES(code))
    rep = state["report"]
    assert state["error"] is None and rep["verdict"] == "request_changes"
    assert rep["fixes"] and rep["fixes"][0]["validated"] is True
    assert rep["tests"] and rep["tests"][0]["filename"] == "test_app.py"
    assert rep["quality_issues"], "static + fake-LLM quality findings expected"
    assert not any("GROQ_API_KEY" in w for w in rep["warnings"])


def test_diff_aware_pr_review_ignores_untouched_code():
    code = "import pickle\n\ndef a(d):\n    return pickle.loads(d)\n\n\n\n\n\ndef b(d):\n    return pickle.loads(d)\n"
    patch = "@@ -10,0 +11,1 @@\n+    return pickle.loads(d)"        # only line 11 changed
    state = run_review([{"filename": "app.py", "content": code, "patch": patch}])
    lines = {i["line"] for i in state["report"]["security_issues"]}
    assert 11 in lines and 4 not in lines


def test_pipeline_failure_sets_error_and_no_report(monkeypatch):
    def boom(state):
        raise RuntimeError("reviewer exploded")
    monkeypatch.setattr("agents.reviewer_agent.run", boom)
    state = run_review([{"filename": "a.py", "content": "x = 1\n"}])
    assert "RuntimeError" in state["error"] and not state.get("report")
    assert any("Review failed" in e["message"] for e in state["events"])


def test_events_are_streamed_to_callback_in_stage_order():
    seen = []
    run_review([{"filename": "a.py", "content": "x = 1\n"}], on_event=seen.append)
    agents = [e["agent"] for e in seen]
    assert agents[0] == "parser" and agents[-1] == "reviewer" and {"security", "quality", "fix", "test_writer"} <= set(agents)


def test_broken_event_listener_cannot_break_a_review():
    def bad(_):
        raise ValueError("listener bug")
    assert run_review([{"filename": "a.py", "content": "x = 1\n"}], on_event=bad)["report"]


def test_post_comment_false_strips_pr_url(monkeypatch):
    posted = []
    monkeypatch.setattr("agents.reviewer_agent._post_github_comment", lambda url, body: posted.append(url))
    run_review([{"filename": "a.py", "content": "x = 1\n"}], pr_url="https://github.com/a/b/pull/1", post_comment=False)
    assert posted == []
    run_review([{"filename": "a.py", "content": "x = 1\n"}], pr_url="https://github.com/a/b/pull/1", post_comment=True)
    assert posted == ["https://github.com/a/b/pull/1"]


def test_experimental_layer_can_never_drive_the_verdict(monkeypatch):
    """Even with the heuristic layer enabled, clean-by-scanners code must not become request_changes."""
    monkeypatch.setenv("ENABLE_HEURISTIC_SCANNER", "true")
    # `eval(` inside a string literal trips the regex heuristic but not Bandit/Semgrep (it is only text).
    code = 'def f():\n    note = "call eval( carefully"\n    return note\n'
    state = run_review([{"filename": "a.py", "content": code}])
    rep = state["report"]
    heur = [i for i in rep["security_issues"] if i["source"] == "heuristic"]
    assert heur, "heuristic finding expected to be present (informational)"
    assert rep["verdict"] in ("approve", "incomplete") and rep["verdict"] != "request_changes"


def test_initial_warnings_reach_the_report_and_make_it_incomplete():
    state = run_review([{"filename": "ok.py", "content": "x = 1\n"}],
                       initial_warnings=["Only the first 300 of this PR's changed files were reviewed"])
    rep = state["report"]
    assert "Only the first 300" in " ".join(rep["warnings"]) and rep["verdict"] == "incomplete"
