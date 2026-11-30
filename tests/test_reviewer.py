import pytest

from agents import reviewer_agent as r
from graph.state import Verdict

H = {"severity": "high"}
M = {"severity": "medium"}
FP = {"severity": "high", "false_positive": True}
GAP = ["Semgrep did not complete on a.py (exit code 2)"]


def test_verdict_matrix():
    assert r._compute_verdict([], files_scanned=0) == Verdict.INCOMPLETE
    assert r._compute_verdict([], 1, GAP) == Verdict.INCOMPLETE
    assert r._compute_verdict([H], 1, GAP) == Verdict.REQUEST_CHANGES      # real finding beats incompleteness
    assert r._compute_verdict([FP], 1, []) == Verdict.APPROVE
    assert r._compute_verdict([M], 1, []) == Verdict.COMMENT
    assert r._compute_verdict([], 1, ["LLM triage skipped: GROQ_API_KEY is not set"]) == Verdict.APPROVE
    assert r._compute_verdict([]) == Verdict.APPROVE                       # legacy one-argument call
    assert r._compute_verdict([], 1, ["Skipped a.py: no file content was available to scan"]) == Verdict.INCOMPLETE
    assert r._compute_verdict([], 5, ["Only the first 300 of this PR's changed files were reviewed"]) == Verdict.INCOMPLETE


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/octo/repo/pull/12", ("octo/repo", 12)),
    ("https://github.com/octo/repo/pull/12/", ("octo/repo", 12)),
    ("https://evil.com/torvalds/linux/pull/1", None),
    ("https://github.com/a/b/issues/3", None),
    ("https://github.com/a/b/pull/x", None),
    ("http://github.com/a/b/pull/1", None),
    ("javascript:alert(1)", None),
    ("", None),
])
def test_pr_url_parsing_is_strict(url, expected):
    assert r._parse_pr_url(url) == expected


def test_repo_allow_list(monkeypatch):
    assert r._repo_allowed("any/thing")
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "Octo/Repo, other/x")
    assert r._repo_allowed("octo/repo") and r._repo_allowed("OTHER/X") and not r._repo_allowed("evil/repo")


def test_post_refuses_bad_url_and_disallowed_repo_without_network(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "fake")
    assert r._post_github_comment("https://evil.com/a/b/pull/1", "body") is None
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "mine/repo")
    assert r._post_github_comment("https://github.com/other/repo/pull/1", "body") is None


def test_md_safe_defuses_mentions_and_images_and_truncates():
    out = r._md_safe("ping @everyone and @org/team ![x](http://a/b.png)")
    assert "@everyone" not in out and "@org/team" not in out and "![" not in out
    assert len(r._md_safe("x" * 5000, 100)) <= 101


def test_comment_is_capped_below_github_limit():
    issues = [{"severity": "high", "category": "C", "filename": f"f{i}.py", "line": i, "description": "d" * 500}
              for i in range(600)]
    body = r._build_github_comment(Verdict.REQUEST_CHANGES, "s", issues, [], [], 1, "id",
                                   {"critical": 0, "high": 600, "medium": 0, "low": 0}, [])
    assert len(body) < 65_000 and "truncated" in body


def test_comment_includes_incomplete_banner_and_notes():
    body = r._build_github_comment(Verdict.INCOMPLETE, "s", [], [], [], 0, "id",
                                   {"critical": 0, "high": 0, "medium": 0, "low": 0}, GAP)
    assert "INCOMPLETE" in body and "coverage notes" in body and "Semgrep did not complete" in body


def test_pdf_survives_markup_in_filenames_and_text():
    mal = [{"severity": "high", "category": "X", "line": 1, "description": "a < b && <script>",
            "filename": '<img src="http://127.0.0.1:9/x" width="1"/>.py'}]
    path = r._generate_pdf("deadbeef00", "request_changes", "sum <b>", {"critical": 0, "high": 1, "medium": 0, "low": 0},
                           mal, ["note <x>"])
    assert path and path.endswith(".pdf")


def test_run_marks_empty_review_incomplete_and_lists_skipped_files():
    out = r.run({"review_id": "abcdef12", "parsed_files": [], "security_issues": [], "quality_issues": [],
                 "fixes": [], "tests": [], "pr_url": "",
                 "warnings": ["Skipped README.md: unsupported file type", "No supported files were found, so nothing was analysed"]})
    rep = out["report"]
    assert rep["verdict"] == "incomplete" and rep["files_skipped"] == ["README.md"] and "INCOMPLETE" in rep["summary"]
