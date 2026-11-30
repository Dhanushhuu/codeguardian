from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncGenerator

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator

load_dotenv()

logging.basicConfig(
    level=getattr(logging, os.getenv("LOG_LEVEL", "INFO")),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


# ─── Configuration (read per call so tests/deployments can change env vars) ───

def _api_key() -> str:
    return os.getenv("CODEGUARDIAN_API_KEY", "")


def _cors_origins() -> list[str]:
    raw = os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return [o.strip() for o in raw.split(",") if o.strip()]


MAX_FILES            = int(os.getenv("MAX_FILES", "50"))
MAX_FILE_CHARS       = int(os.getenv("MAX_FILE_CHARS", "500000"))
MAX_PR_FILES         = int(os.getenv("MAX_PR_FILES", "300"))
JOB_TTL_SECONDS      = int(os.getenv("JOB_TTL_SECONDS", "3600"))
MAX_JOBS             = int(os.getenv("MAX_JOBS", "200"))
MAX_ACTIVE_REVIEWS   = int(os.getenv("MAX_ACTIVE_REVIEWS", "4"))

_SUPPORTED_LANGS = {"python", "javascript", "typescript", "jsx", "tsx", "unknown"}
_REPO_RE   = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PR_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/\d+/?$")
_GITHUB_FILE_HOSTS = ("https://raw.githubusercontent.com/", "https://github.com/")


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    if not _api_key():
        logger.warning(
            "CODEGUARDIAN_API_KEY is not set: review endpoints are OPEN (fine for local "
            "development only) and POST /review will NOT post GitHub comments."
        )
    if not os.getenv("GITHUB_WEBHOOK_SECRET"):
        logger.warning("GITHUB_WEBHOOK_SECRET is not set: POST /webhook/github is disabled.")
    yield


app = FastAPI(
    title="CodeGuardian",
    description="Autonomous Code Security & Quality Review Agent",
    version="1.1.0",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)


# ─── Authentication ───────────────────────────────────────────────────────────

async def require_api_key(request: Request) -> None:
    """If CODEGUARDIAN_API_KEY is configured, every guarded route needs a matching X-API-Key."""
    key = _api_key()
    if not key:
        return
    supplied = request.headers.get("X-API-Key", "")
    if not hmac.compare_digest(supplied.encode(), key.encode()):
        raise HTTPException(status_code=401, detail="Missing or invalid API key")


# ─── In-memory job store (single process; swap for Redis/SQLite to scale out) ─

_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()
_FINISHED = ("complete", "failed")


def _prune_jobs_locked(reserve: int = 0) -> None:
    """Drops expired finished jobs, then the oldest finished jobs until there is room for ``reserve`` more."""
    now = time.time()
    for rid in [r for r, j in _jobs.items()
                if j["status"] in _FINISHED and now - j["updated"] > JOB_TTL_SECONDS]:
        _jobs.pop(rid, None)
    overflow = len(_jobs) + reserve - MAX_JOBS
    if overflow > 0:                                # still too many → drop oldest finished
        finished = sorted((j["updated"], r) for r, j in _jobs.items() if j["status"] in _FINISHED)
        for _, rid in finished[:overflow]:
            _jobs.pop(rid, None)


def _create_job(pr_url: str = "") -> str:
    """Registers a queued job, or raises 429 if too many reviews are already in flight."""
    with _jobs_lock:
        _prune_jobs_locked(reserve=1)
        active = sum(1 for j in _jobs.values() if j["status"] not in _FINISHED)
        if active >= MAX_ACTIVE_REVIEWS:
            raise HTTPException(status_code=429, detail="Too many reviews in progress — retry shortly")
        review_id = str(uuid.uuid4())
        now = time.time()
        _jobs[review_id] = {
            "status": "queued", "pr_url": pr_url, "events": [], "state": None,
            "error": None, "created": now, "updated": now,
        }
        return review_id


def _update_job(review_id: str, **fields: Any) -> None:
    with _jobs_lock:
        job = _jobs.get(review_id)
        if job is not None:
            job.update(fields)
            job["updated"] = time.time()


def _add_event(review_id: str, agent: str, message: str) -> None:
    with _jobs_lock:
        job = _jobs.get(review_id)
        if job is not None:
            job["events"].append({"agent": agent, "message": message, "ts": time.time()})
            job["updated"] = time.time()


def _get_job(review_id: str) -> dict[str, Any]:
    with _jobs_lock:
        job = _jobs.get(review_id)
        if not job:
            raise HTTPException(status_code=404, detail="Review not found")
        return {**job, "events": list(job["events"])}      # snapshot


# ─── Request / response models ────────────────────────────────────────────────

class PRFileRequest(BaseModel):
    filename:  str = Field(min_length=1, max_length=500)
    language:  str = "unknown"      # hint only; the file extension wins (see tools/pr_parser.py)
    content:   str = Field(max_length=MAX_FILE_CHARS)
    patch:     str = Field(default="", max_length=MAX_FILE_CHARS)
    additions: int = 0
    deletions: int = 0

    @field_validator("language")
    @classmethod
    def _normalise_language(cls, v: str) -> str:
        v = (v or "").strip().lower()
        return v if v in _SUPPORTED_LANGS else "unknown"


class ReviewRequest(BaseModel):
    files:  list[PRFileRequest] = Field(min_length=1, max_length=MAX_FILES)
    pr_url: str = Field(default="", max_length=300)   # optional; see POST /review


class ReviewResponse(BaseModel):
    review_id: str
    status:    str = "queued"


# ─── Background review runner ─────────────────────────────────────────────────

def _run_review_sync(review_id: str, files: list[dict], pr_url: str = "", post_comment: bool = False,
                     initial_warnings: list[str] | None = None) -> None:
    """Runs the full pipeline synchronously in a worker thread."""
    from graph.pipeline import run_review

    _update_job(review_id, status="running")
    try:
        state = run_review(
            files,
            pr_url=pr_url,
            on_event=lambda ev: _add_event(review_id, ev.get("agent", "pipeline"), ev.get("message", "")),
            post_comment=post_comment,
            initial_warnings=initial_warnings,
        )
    except Exception as exc:                        # run_review catches its own; belt and braces
        logger.exception("Review %s crashed: %s", review_id, exc)
        _update_job(review_id, status="failed", error=f"{type(exc).__name__}: {exc}")
        return

    # Keep only what the API serves — never the submitted source code.
    slim_state = {
        "report":   state.get("report"),
        "error":    state.get("error"),
        "warnings": state.get("warnings", []),
    }
    if state.get("error") or not state.get("report"):
        err = state.get("error") or "Pipeline produced no report"
        logger.error("Review %s failed: %s", review_id, err)
        _update_job(review_id, status="failed", error=err, state=slim_state)
        return

    _update_job(review_id, status="complete", state=slim_state)
    logger.info("Review %s complete", review_id)


async def _run_review_async(review_id: str, files: list[dict], pr_url: str = "", post_comment: bool = False,
                            initial_warnings: list[str] | None = None) -> None:
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, _run_review_sync, review_id, files, pr_url, post_comment, initial_warnings)


# ─── Webhook signature verification ──────────────────────────────────────────

def _verify_github_signature(payload: bytes, signature_header: str | None) -> bool:
    """Fail closed: without a configured secret nothing can be verified, so nothing is accepted."""
    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    if not secret:
        return False
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, digestmod=hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def _repo_allowed(repo_full: str) -> bool:
    raw = os.getenv("GITHUB_ALLOWED_REPOS", "").strip()
    if not raw:
        return True
    return repo_full.lower() in {r.strip().lower() for r in raw.split(",") if r.strip()}


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.get("/", tags=["Health"])
async def root():
    return {
        "service": "CodeGuardian",
        "status": "ok",
        "version": app.version,
        "auth_required": bool(_api_key()),
        "webhook_enabled": bool(os.getenv("GITHUB_WEBHOOK_SECRET")),
    }


class PRFetchError(Exception):
    """The PR's files could not be retrieved from GitHub."""


@app.post("/webhook/github", tags=["Webhook"])
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    """
    Receives GitHub PR webhook events and reviews the PR on opened / synchronize /
    reopened. Requires GITHUB_WEBHOOK_SECRET; requests are rejected without it.
    """
    if not os.getenv("GITHUB_WEBHOOK_SECRET"):
        raise HTTPException(status_code=503, detail="Webhook disabled: GITHUB_WEBHOOK_SECRET is not configured")

    payload_bytes = await request.body()
    if not _verify_github_signature(payload_bytes, request.headers.get("X-Hub-Signature-256")):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    event = request.headers.get("X-GitHub-Event", "")
    if event != "pull_request":
        return {"message": f"Ignored event: {event}"}

    try:
        payload = json.loads(payload_bytes)
        if not isinstance(payload, dict):
            raise ValueError("payload is not an object")
    except ValueError:
        raise HTTPException(status_code=400, detail="Malformed JSON payload")

    action = payload.get("action", "")
    if action not in ("opened", "synchronize", "reopened"):
        return {"message": f"Ignored PR action: {action}"}

    pr     = payload.get("pull_request") or {}
    repo   = payload.get("repository") or {}
    pr_url = str(pr.get("html_url", ""))
    repo_full = str(repo.get("full_name", ""))

    if not _PR_URL_RE.match(pr_url) or not _REPO_RE.match(repo_full):
        raise HTTPException(status_code=400, detail="Payload is missing a valid pull request / repository")
    if not _repo_allowed(repo_full):
        logger.warning("Webhook ignored for repository not in GITHUB_ALLOWED_REPOS: %s", repo_full)
        return {"message": "Ignored: repository is not allowed"}

    review_id = _create_job(pr_url)            # may raise 429
    try:
        files_raw, fetch_notes = await _fetch_pr_files(pr, repo)
    except PRFetchError as exc:
        logger.error("Webhook: %s", exc)
        _update_job(review_id, status="failed", error=str(exc))
        raise HTTPException(status_code=502, detail=f"Could not fetch the pull request's files from GitHub: {exc}")

    background_tasks.add_task(_run_review_async, review_id, files_raw, pr_url, True, fetch_notes)
    logger.info("Queued review %s for PR %s (%d file(s))", review_id, pr_url, len(files_raw))
    return ReviewResponse(review_id=review_id, status="queued")


async def _fetch_pr_files(pr: dict, repo: dict) -> tuple[list[dict], list[str]]:
    """
    Fetches the PR's changed files (paginated, up to MAX_PR_FILES) and their contents.

    Returns ``(files, notes)``. ``notes`` are warnings for the final report, e.g. when the
    PR has more files than MAX_PR_FILES. Raises PRFetchError if the file list cannot be
    retrieved. A file whose content cannot be downloaded is still returned (empty
    content) so the review can say it was not scanned instead of silently dropping it.
    """
    import httpx

    token   = os.getenv("GITHUB_TOKEN", "")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    repo_full = repo.get("full_name", "")
    pr_number = int(pr.get("number", 0) or 0)
    files_url = f"https://api.github.com/repos/{repo_full}/pulls/{pr_number}/files"

    files: list[dict] = []
    notes: list[str] = []
    try:
        async with httpx.AsyncClient(follow_redirects=False) as client:
            page = 1
            listed: list[dict] = []
            more_exist = False
            while True:
                resp = await client.get(files_url, headers=headers, timeout=15,
                                        params={"per_page": 100, "page": page})
                resp.raise_for_status()
                batch = resp.json()
                if not isinstance(batch, list) or not batch:
                    break
                listed.extend(batch)
                if len(batch) < 100:
                    break                                   # last page
                if len(listed) >= MAX_PR_FILES:
                    more_exist = True                       # a full page and we are at the cap: probe below
                    probe = await client.get(files_url, headers=headers, timeout=15,
                                             params={"per_page": 100, "page": page + 1})
                    probe.raise_for_status()
                    more_exist = bool(probe.json())
                    break
                page += 1

            if len(listed) > MAX_PR_FILES or more_exist:
                notes.append(
                    f"Only the first {MAX_PR_FILES} of this PR's changed files were reviewed "
                    "(raise MAX_PR_FILES to review more)"
                )
            listed = listed[:MAX_PR_FILES]

            for f in listed:
                if f.get("status") == "removed":
                    continue
                raw_url = str(f.get("raw_url", ""))
                content = ""
                if raw_url.startswith(_GITHUB_FILE_HOSTS):     # never send the token elsewhere
                    try:
                        cr = await client.get(raw_url, headers=headers, timeout=15, follow_redirects=True)
                        if cr.status_code == 200 and len(cr.text) <= MAX_FILE_CHARS:
                            content = cr.text
                        elif cr.status_code == 200:
                            logger.warning("Skipping oversized file %s", f.get("filename"))
                    except httpx.HTTPError as exc:
                        logger.warning("Could not download %s: %s", f.get("filename"), exc)

                files.append({
                    "filename":  f.get("filename", ""),
                    "language":  "unknown",          # detected from the file extension
                    "content":   content,
                    "patch":     f.get("patch", "") or "",
                    "additions": f.get("additions", 0),
                    "deletions": f.get("deletions", 0),
                })
    except httpx.HTTPStatusError as exc:
        hint = ""
        if exc.response.headers.get("x-ratelimit-remaining") == "0":
            hint = " (GitHub API rate limit reached; set GITHUB_TOKEN for a higher limit)"
        elif exc.response.status_code in (401, 403, 404):
            hint = " (check GITHUB_TOKEN permissions and that the repository/PR exists)"
        raise PRFetchError(f"Failed to list PR files: HTTP {exc.response.status_code}{hint}") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise PRFetchError(f"Failed to list PR files: {type(exc).__name__}") from exc

    return files, notes


@app.post("/review", response_model=ReviewResponse, tags=["Review"], dependencies=[Depends(require_api_key)])
async def manual_review(body: ReviewRequest, background_tasks: BackgroundTasks):
    """
    Manual review trigger — useful for testing without a GitHub webhook.
    Accepts file content directly in the request body.

    ``pr_url`` (optional): the review is posted as a comment on that PR only when
    the API is protected by CODEGUARDIAN_API_KEY (i.e. the caller is authenticated)
    and, if set, the repository is in GITHUB_ALLOWED_REPOS.
    """
    post_comment = bool(body.pr_url) and bool(_api_key())
    review_id = _create_job(body.pr_url)
    files = [f.model_dump() for f in body.files]

    if body.pr_url and not post_comment:
        _add_event(review_id, "api",
                   "pr_url ignored: set CODEGUARDIAN_API_KEY to allow posting GitHub comments from /review")

    background_tasks.add_task(_run_review_async, review_id, files, body.pr_url, post_comment)
    logger.info("Manual review queued: %s", review_id)
    return ReviewResponse(review_id=review_id, status="queued")


@app.get("/status/{review_id}", tags=["Review"], dependencies=[Depends(require_api_key)])
async def get_status(review_id: str):
    """Current status and the live event log. `state` is filled in once the review has finished."""
    job   = _get_job(review_id)
    state = job.get("state") or {}
    return {
        "review_id": review_id,
        "status":    job["status"],
        "events":    job["events"],
        "error":     job.get("error") or state.get("error"),
        "warnings":  state.get("warnings", []),
        "state":     state,
    }


@app.get("/stream/{review_id}", tags=["Review"], dependencies=[Depends(require_api_key)])
async def stream_events(review_id: str):
    """
    Server-Sent Events stream of agent progress. Events are published as each pipeline
    stage finishes. (Browsers' EventSource cannot send the X-API-Key header, so the web UI
    polls /status instead; this endpoint is for curl and other clients.)
    """
    _get_job(review_id)                                  # 404 early

    async def event_generator() -> AsyncGenerator[str, None]:
        last_sent = 0
        while True:
            try:
                job = _get_job(review_id)
            except HTTPException:
                yield 'data: {"error": "not found"}\n\n'
                break

            for event in job["events"][last_sent:]:
                yield f"data: {json.dumps(event)}\n\n"
                last_sent += 1

            if job["status"] in _FINISHED:
                yield f"data: {json.dumps({'done': True, 'status': job['status']})}\n\n"
                break
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _finished_report(job: dict[str, Any]) -> dict:
    """Returns the report of a finished job or raises the right HTTP error."""
    status = job["status"]
    if status == "failed":
        raise HTTPException(status_code=409, detail=f"Review failed: {job.get('error') or 'unknown error'}")
    if status != "complete":
        raise HTTPException(status_code=202, detail=f"Review status: {status}")
    report = (job.get("state") or {}).get("report")
    if not report:
        raise HTTPException(status_code=500, detail="Report is empty — check server logs for pipeline errors")
    return report


@app.get("/results/{review_id}", tags=["Review"], dependencies=[Depends(require_api_key)])
async def get_results(review_id: str):
    """Returns the full review report once the review has finished."""
    return _finished_report(_get_job(review_id))


@app.get("/results/{review_id}/pdf", tags=["Review"], dependencies=[Depends(require_api_key)])
async def download_pdf(review_id: str):
    """Downloads the PDF report for a completed review."""
    report   = _finished_report(_get_job(review_id))
    pdf_path = report.get("pdf_path")

    reports_dir = Path(os.getenv("REPORT_OUTPUT_DIR", "data/reports")).resolve()
    if not pdf_path:
        raise HTTPException(status_code=404, detail="No PDF was generated for this review")
    resolved = Path(pdf_path).resolve()
    if reports_dir not in resolved.parents or not resolved.exists():
        raise HTTPException(status_code=404, detail="PDF not found (it may have been cleaned up, or could not be generated)")

    return FileResponse(
        path       = str(resolved),
        media_type = "application/pdf",
        filename   = f"codeguardian_{review_id[:8]}.pdf",
    )
