import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

import api.main as m

GOOD_REPORT = {"review_id": "r", "verdict": "approve", "summary": "s", "security_issues": [], "quality_issues": [],
               "fixes": [], "tests": [], "severity_breakdown": {}, "files_reviewed": 1, "warnings": [],
               "files_skipped": [], "pdf_path": None, "github_comment_url": None}
FILES = {"files": [{"filename": "a.py", "content": "x = 1\n"}]}


@pytest.fixture
def calls():
    return []


@pytest.fixture
def client(monkeypatch, calls):
    m._jobs.clear()

    def fake_run_review(files, pr_url="", on_event=None, post_comment=None, initial_warnings=None):
        calls.append({"files": files, "pr_url": pr_url, "post_comment": post_comment})
        for agent in ("parser", "security", "reviewer"):
            if on_event:
                on_event({"agent": agent, "message": f"{agent} done", "ts": time.time()})
        return {"report": GOOD_REPORT, "error": None, "warnings": ["a note"], "events": []}

    monkeypatch.setattr("graph.pipeline.run_review", fake_run_review)
    return TestClient(m.app)


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


# ── authentication & CORS ────────────────────────────────────────────────────

def test_open_mode_when_no_api_key(client):
    assert client.post("/review", json=FILES).status_code == 200


def test_api_key_required_when_configured(client, monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_API_KEY", "s3cret")
    assert client.post("/review", json=FILES).status_code == 401
    assert client.post("/review", json=FILES, headers={"X-API-Key": "wrong"}).status_code == 401
    ok = client.post("/review", json=FILES, headers={"X-API-Key": "s3cret"})
    assert ok.status_code == 200
    rid = ok.json()["review_id"]
    for path in (f"/status/{rid}", f"/results/{rid}", f"/results/{rid}/pdf", f"/stream/{rid}"):
        assert client.get(path).status_code == 401, path
        assert client.get(path, headers={"X-API-Key": "s3cret"}).status_code != 401, path
    assert client.get("/").status_code == 200            # health stays public


def test_cors_is_not_wildcard(client):
    evil = client.get("/", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers
    local = client.get("/", headers={"Origin": "http://localhost:5173"})
    assert local.headers.get("access-control-allow-origin") == "http://localhost:5173"


# ── the token-abuse path (C2) ────────────────────────────────────────────────

def test_review_never_posts_to_github_in_open_mode(client, calls):
    r = client.post("/review", json={**FILES, "pr_url": "https://github.com/victim/repo/pull/7"})
    assert r.status_code == 200
    assert calls[0]["post_comment"] is False
    events = client.get(f"/status/{r.json()['review_id']}").json()["events"]
    assert any("pr_url ignored" in e["message"] for e in events)


def test_review_may_post_only_when_authenticated_deployment(client, calls, monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_API_KEY", "k")
    client.post("/review", json={**FILES, "pr_url": "https://github.com/me/repo/pull/7"}, headers={"X-API-Key": "k"})
    assert calls[0]["post_comment"] is True


# ── webhook (C3) ─────────────────────────────────────────────────────────────

PR_PAYLOAD = {"action": "opened", "pull_request": {"html_url": "https://github.com/octo/repo/pull/1", "number": 1},
              "repository": {"full_name": "octo/repo"}}


def post_hook(client, payload, secret="whsec", event="pull_request", signature=None):
    body = json.dumps(payload).encode()
    headers = {"X-GitHub-Event": event, "Content-Type": "application/json"}
    if signature is None and secret:
        signature = sign(secret, body)
    if signature:
        headers["X-Hub-Signature-256"] = signature
    return client.post("/webhook/github", content=body, headers=headers)


def test_webhook_disabled_without_secret(client):
    assert post_hook(client, PR_PAYLOAD, secret=None).status_code == 503


def test_webhook_rejects_bad_or_missing_signature(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")
    assert post_hook(client, PR_PAYLOAD, secret=None).status_code == 401
    assert post_hook(client, PR_PAYLOAD, signature="sha256=" + "0" * 64).status_code == 401


def test_webhook_accepts_signed_pr_and_posts_comment(client, calls, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")

    async def fake_fetch(pr, repo):
        return [{"filename": "a.py", "language": "unknown", "content": "x=1", "patch": "", "additions": 1, "deletions": 0}], []
    monkeypatch.setattr(m, "_fetch_pr_files", fake_fetch)
    r = post_hook(client, PR_PAYLOAD)
    assert r.status_code == 200 and r.json()["status"] == "queued"
    assert calls[0]["post_comment"] is True and calls[0]["pr_url"].endswith("/pull/1")


def test_webhook_ignores_other_events_actions_and_repos(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")
    assert "Ignored event" in post_hook(client, PR_PAYLOAD, event="push").json()["message"]
    assert "Ignored PR action" in post_hook(client, {**PR_PAYLOAD, "action": "closed"}).json()["message"]
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "mine/only")
    assert "not allowed" in post_hook(client, PR_PAYLOAD).json()["message"]


def test_webhook_rejects_malformed_payloads(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")
    body = b"{not json"
    r = client.post("/webhook/github", content=body,
                    headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sign("whsec", body)})
    assert r.status_code == 400
    bad = {**PR_PAYLOAD, "pull_request": {"html_url": "https://evil.com/x/y/pull/1", "number": 1}}
    assert post_hook(client, bad).status_code == 400


def test_webhook_returns_502_when_pr_files_cannot_be_fetched(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")

    async def boom(pr, repo):
        raise m.PRFetchError("nope")
    monkeypatch.setattr(m, "_fetch_pr_files", boom)
    assert post_hook(client, PR_PAYLOAD).status_code == 502


# ── job lifecycle (C4) ───────────────────────────────────────────────────────

def test_successful_job_and_live_events(client):
    rid = client.post("/review", json=FILES).json()["review_id"]
    st = client.get(f"/status/{rid}").json()
    assert st["status"] == "complete" and [e["agent"] for e in st["events"]] == ["parser", "security", "reviewer"]
    assert st["warnings"] == ["a note"]
    assert client.get(f"/results/{rid}").json()["verdict"] == "approve"
    assert "source" not in json.dumps(st["state"])           # submitted code is not retained


def test_pipeline_error_marks_job_failed_and_results_are_409(client, monkeypatch):
    monkeypatch.setattr("graph.pipeline.run_review",
                        lambda *a, **k: {"report": None, "error": "KeyError: 'index'", "warnings": []})
    rid = client.post("/review", json=FILES).json()["review_id"]
    st = client.get(f"/status/{rid}").json()
    assert st["status"] == "failed" and "KeyError" in st["error"]
    r = client.get(f"/results/{rid}")
    assert r.status_code == 409 and "Review failed" in r.json()["detail"]
    assert client.get(f"/results/{rid}/pdf").status_code == 409        # was an unhandled AttributeError → 500


def test_unknown_review_is_404_and_running_is_202(client):
    assert client.get("/status/nope").status_code == 404
    m._jobs["q"] = {"status": "running", "pr_url": "", "events": [], "state": None, "error": None,
                    "created": time.time(), "updated": time.time()}
    assert client.get("/results/q").status_code == 202


def test_sse_stream_delivers_events_and_done(client):
    rid = client.post("/review", json=FILES).json()["review_id"]
    with client.stream("GET", f"/stream/{rid}") as resp:
        text = "".join(resp.iter_text())
    assert '"agent": "parser"' in text and '"done": true' in text and '"status": "complete"' in text


# ── limits ───────────────────────────────────────────────────────────────────

def test_request_validation(client):
    assert client.post("/review", json={"files": []}).status_code == 422
    big = {"files": [{"filename": "a.py", "content": "x" * (m.MAX_FILE_CHARS + 1)}]}
    assert client.post("/review", json=big).status_code == 422
    many = {"files": [{"filename": f"{i}.py", "content": "x"} for i in range(m.MAX_FILES + 1)]}
    assert client.post("/review", json=many).status_code == 422


def test_invalid_language_hint_is_normalised(client, calls):
    client.post("/review", json={"files": [{"filename": "a", "language": "cobol", "content": "x"}]})
    assert calls[0]["files"][0]["language"] == "unknown"


def test_too_many_active_reviews_returns_429(client, monkeypatch):
    monkeypatch.setattr(m, "MAX_ACTIVE_REVIEWS", 1)
    m._jobs["busy"] = {"status": "running", "pr_url": "", "events": [], "state": None, "error": None,
                       "created": time.time(), "updated": time.time()}
    assert client.post("/review", json=FILES).status_code == 429


def test_finished_jobs_expire_and_store_is_bounded(client, monkeypatch):
    monkeypatch.setattr(m, "JOB_TTL_SECONDS", 10)
    m._jobs["old"] = {"status": "complete", "pr_url": "", "events": [], "state": {}, "error": None,
                      "created": 0, "updated": time.time() - 100}
    client.post("/review", json=FILES)
    assert "old" not in m._jobs
    monkeypatch.setattr(m, "MAX_JOBS", 3)
    for _ in range(6):
        client.post("/review", json=FILES)
    assert len(m._jobs) <= 3


# ── PDF endpoint ─────────────────────────────────────────────────────────────

def test_pdf_served_only_from_reports_dir(client, tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    good, outside = reports / "ok.pdf", tmp_path / "secret.pdf"
    good.write_bytes(b"%PDF-1.4 good")
    outside.write_bytes(b"%PDF-1.4 outside")
    for path, expected in ((good, 200), (outside, 404)):
        monkeypatch.setattr("graph.pipeline.run_review",
                            lambda *a, p=path, **k: {"report": {**GOOD_REPORT, "pdf_path": str(p)}, "error": None, "warnings": []})
        rid = client.post("/review", json=FILES).json()["review_id"]
        assert client.get(f"/results/{rid}/pdf").status_code == expected


# ── GitHub file fetching (httpx mock transport; no network) ──────────────────

import asyncio

import httpx


def _patch_httpx(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


def test_fetch_pr_files_paginates_skips_removed_and_protects_token(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake_token_for_test")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("authorization")))
        if request.url.host == "api.github.com":
            page = int(request.url.params["page"])
            if page == 1:
                files = [{"filename": "a.py", "status": "added", "additions": 1, "deletions": 0, "patch": "@@ -0,0 +1 @@\n+x",
                          "raw_url": "https://raw.githubusercontent.com/o/r/sha/a.py"},
                         {"filename": "gone.py", "status": "removed", "raw_url": "https://raw.githubusercontent.com/o/r/sha/gone.py"},
                         {"filename": "evil.py", "status": "added", "raw_url": "https://evil.example/steal"},
                         {"filename": "broken.py", "status": "added", "raw_url": "https://raw.githubusercontent.com/o/r/sha/broken.py"}]
                files += [{"filename": f"f{i}.md", "status": "removed", "raw_url": ""} for i in range(96)]   # → 100 → forces page 2
                return httpx.Response(200, json=files)
            return httpx.Response(200, json=[{"filename": "p2.py", "status": "modified", "raw_url": "https://raw.githubusercontent.com/o/r/sha/p2.py"}])
        if request.url.path.endswith("broken.py"):
            return httpx.Response(500)
        return httpx.Response(200, text=f"# content of {request.url.path}\n")

    _patch_httpx(monkeypatch, handler)
    monkeypatch.setattr(m, "MAX_PR_FILES", 300)
    files, notes = asyncio.run(m._fetch_pr_files({"number": 7}, {"full_name": "o/r"}))
    assert notes == []

    by_name = {f["filename"]: f for f in files}
    assert set(by_name) == {"a.py", "evil.py", "broken.py", "p2.py"}                 # removed files skipped, page 2 fetched
    assert by_name["a.py"]["content"].startswith("# content of") and by_name["a.py"]["patch"]
    assert by_name["evil.py"]["content"] == "" and by_name["broken.py"]["content"] == ""   # kept (empty) so the review flags them
    assert not any("evil.example" in u for u, _ in seen)                              # never contacted
    assert all(auth == "Bearer ghp_fake_token_for_test" for u, auth in seen)          # token only went to GitHub hosts
    assert [u for u, _ in seen if "api.github.com" in u].__len__() == 2               # exactly two pages


def test_fetch_pr_files_rate_limit_is_explained(monkeypatch):
    _patch_httpx(monkeypatch, lambda req: httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={"message": "rate limit"}))
    with pytest.raises(m.PRFetchError) as err:
        asyncio.run(m._fetch_pr_files({"number": 1}, {"full_name": "a/b"}))
    assert "HTTP 403" in str(err.value) and "rate limit" in str(err.value) and "GITHUB_TOKEN" in str(err.value)


def test_fetch_pr_files_without_token_sends_no_auth_header(monkeypatch):
    seen = []
    _patch_httpx(monkeypatch, lambda req: (seen.append(req.headers.get("authorization")), httpx.Response(200, json=[]))[1])
    assert asyncio.run(m._fetch_pr_files({"number": 1}, {"full_name": "a/b"})) == ([], [])
    assert seen == [None]


def test_fetch_pr_files_reports_truncation_instead_of_silently_dropping(monkeypatch):
    big = [{"filename": f"f{i}.py", "status": "added", "raw_url": ""} for i in range(5)]
    _patch_httpx(monkeypatch, lambda req: httpx.Response(200, json=big))
    monkeypatch.setattr(m, "MAX_PR_FILES", 3)
    files, notes = asyncio.run(m._fetch_pr_files({"number": 1}, {"full_name": "a/b"}))
    assert len(files) == 3 and any("Only the first 3" in n for n in notes)


def test_webhook_passes_fetch_notes_into_the_review(client, calls, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")
    seen = {}

    def spy(files, pr_url="", on_event=None, post_comment=None, initial_warnings=None):
        seen["warnings"] = initial_warnings
        return {"report": GOOD_REPORT, "error": None, "warnings": []}
    monkeypatch.setattr("graph.pipeline.run_review", spy)

    async def fake_fetch(pr, repo):
        return [{"filename": "a.py", "content": "x=1"}], ["Only the first 3 of this PR's changed files were reviewed"]
    monkeypatch.setattr(m, "_fetch_pr_files", fake_fetch)
    assert post_hook(client, PR_PAYLOAD).status_code == 200
    assert seen["warnings"] == ["Only the first 3 of this PR's changed files were reviewed"]
