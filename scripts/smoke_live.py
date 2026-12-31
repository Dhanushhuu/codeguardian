"""
Live smoke tests for the two paths the automated suite cannot cover (it uses a fake LLM and fake
GitHub payloads). Run them yourself, with your own keys:

    python scripts/smoke_live.py groq
        Runs the full pipeline in-process on data/samples/vulnerable_example.py with the REAL Groq
        API and reports whether each LLM stage actually worked. Needs GROQ_API_KEY.

    python scripts/smoke_live.py webhook --repo OWNER/REPO --pr N [--i-understand-this-may-comment]
        Sends a correctly SIGNED pull_request webhook to a running API (CODEGUARDIAN_URL, default
        http://localhost:8000), so the server fetches the real PR from GitHub, reviews it, and (if
        GITHUB_TOKEN is configured) POSTS A COMMENT on that PR. Needs GITHUB_WEBHOOK_SECRET set to
        the same value the server uses. Without GITHUB_TOKEN nothing is posted (read-only).

Both read .env like the API does. Exit code 0 = everything checked passed.
These checks print what they observed; they do not measure accuracy.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")


# Warning prefixes that mean "a static scanner did not really scan" (same list the reviewer uses).
SCANNER_PREFIXES = ("Bandit", "Semgrep", "Security scan crashed", "Fine-tuned CodeBERT", "CodeBERT inference failed")


def _sev(issue: dict) -> str:
    return str(getattr(issue["severity"], "value", issue["severity"]))


def check_groq() -> int:
    if not os.getenv("GROQ_API_KEY"):
        print("GROQ_API_KEY is not set (put it in .env or the environment). Nothing to check.")
        return 2

    from graph.pipeline import run_review

    code = (ROOT / "data" / "samples" / "vulnerable_example.py").read_text(encoding="utf-8")
    print("Running the full pipeline with the real Groq API (this can take a minute)...")
    started = time.time()
    state = run_review([{"filename": "app.py", "content": code}])
    elapsed = time.time() - started

    report = state.get("report")
    if state.get("error") or not report:
        print(f"FAIL: pipeline error: {state.get('error')}")
        return 1

    issues = report["security_issues"]
    dismissed = [i for i in issues if i["false_positive"]]
    llm_found = [i for i in issues if i["source"] == "llm"]
    fixes = report["fixes"]
    tests = report["tests"]
    llm_problems = [
        w for w in report["warnings"]
        if any(k in w for k in ("LLM", "Fix generation", "Test generation", "unusable", "discarded"))
    ]

    print(f"\nFinished in {elapsed:.0f}s. Verdict: {report['verdict']}")
    print(f"  security findings        : {len(issues)}  (LLM-dismissed: {len(dismissed)}, LLM-added: {len(llm_found)})")
    print(f"  quality findings         : {len(report['quality_issues'])}")
    print(f"  fixes (validated)        : {len(fixes)} ({sum(1 for f in fixes if f['validated'])})")
    print(f"  test files               : {len(tests)}")
    for f in fixes:
        note = f" — {f['validation_note']}" if f.get("validation_note") else ""
        print(f"    fix {f['issue_id'][:8]} {'ok ' if f['validated'] else 'REVIEW'}{note}")
    if llm_problems:
        print("\nLLM-stage problems reported by the pipeline:")
        for w in llm_problems:
            print(f"  - {w}")

    # Static scanners must have really run too: an empty/partial scan is not a clean result.
    scanner_gaps = [w for w in report["warnings"] if w.startswith(SCANNER_PREFIXES)]
    if scanner_gaps:
        print("\nScanner problems (the findings above are INCOMPLETE):")
        for w in scanner_gaps:
            print(f"  - {w}")

    ok = not any(("skipped" in w or "failed" in w or "unusable" in w) for w in llm_problems)
    ok = ok and bool(fixes) and bool(tests) and not scanner_gaps
    print("\nRESULT:", "PASS (scanners and all LLM stages produced output)" if ok else "ATTENTION (see problems above)")
    return 0 if ok else 1


def check_webhook(repo: str, pr: int, acknowledged: bool) -> int:
    import httpx

    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    if not secret:
        print("GITHUB_WEBHOOK_SECRET is not set; it must match the value the running API uses.")
        return 2
    if os.getenv("GITHUB_TOKEN") and not acknowledged:
        print(
            "GITHUB_TOKEN is configured, so the server WILL POST A COMMENT on "
            f"https://github.com/{repo}/pull/{pr}.\nRe-run with --i-understand-this-may-comment to proceed."
        )
        return 2

    base = os.getenv("CODEGUARDIAN_URL", "http://localhost:8000").rstrip("/")
    key = os.getenv("CODEGUARDIAN_API_KEY")
    headers = {"X-API-Key": key} if key else {}

    payload = {
        "action": "opened",
        "pull_request": {"html_url": f"https://github.com/{repo}/pull/{pr}", "number": pr},
        "repository": {"full_name": repo},
    }
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    with httpx.Client(base_url=base, timeout=30) as client:
        health = client.get("/").json()
        print(f"API at {base}: auth_required={health.get('auth_required')} webhook_enabled={health.get('webhook_enabled')}")
        if not health.get("webhook_enabled"):
            print("FAIL: the API reports its webhook is disabled (GITHUB_WEBHOOK_SECRET not set on the server).")
            return 1

        print("Sending a bad signature (must be rejected)...")
        bad = client.post("/webhook/github", content=body,
                          headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=" + "0" * 64})
        print(f"  -> HTTP {bad.status_code} (expected 401)")
        if bad.status_code != 401:
            return 1

        print(f"Sending a signed webhook for {repo}#{pr} ...")
        resp = client.post("/webhook/github", content=body,
                           headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": signature,
                                    "Content-Type": "application/json"})
        print(f"  -> HTTP {resp.status_code} {resp.text[:200]}")
        if resp.status_code != 200:
            print("FAIL: webhook not accepted. A 502 means the server could not fetch the PR's files from GitHub "
                  "(see the reason above; unauthenticated GitHub calls are limited to 60/hour, so set GITHUB_TOKEN).")
            return 1
        review_id = resp.json()["review_id"]

        seen = 0
        deadline = time.time() + 300
        while time.time() < deadline:
            st = client.get(f"/status/{review_id}", headers=headers).json()
            for ev in st["events"][seen:]:
                print(f"  [{ev['agent']:12s}] {ev['message']}")
                seen += 1
            if st["status"] in ("complete", "failed"):
                break
            time.sleep(2)
        else:
            print("FAIL: timed out waiting for the review")
            return 1

        if st["status"] == "failed":
            print(f"FAIL: review failed: {st.get('error')}")
            return 1
        report = client.get(f"/results/{review_id}", headers=headers).json()

    print(f"\nVerdict: {report['verdict']}  | files reviewed: {report['files_reviewed']}  | skipped: {report['files_skipped']}")
    print(f"Security issues: {len(report['security_issues'])}  | quality issues: {len(report['quality_issues'])}")
    for w in report["warnings"]:
        print(f"  note: {w}")
    url = report.get("github_comment_url")
    print(f"GitHub comment: {url or 'none posted (no GITHUB_TOKEN on the server, or posting was refused)'}")
    print("\nRESULT: PASS (signed webhook accepted, PR fetched from GitHub, review completed)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("groq", help="real-Groq pipeline run")
    wh = sub.add_parser("webhook", help="signed webhook against a running API and a real PR")
    wh.add_argument("--repo", required=True, help="owner/repo")
    wh.add_argument("--pr", required=True, type=int)
    wh.add_argument("--i-understand-this-may-comment", action="store_true", dest="ack")
    args = parser.parse_args()
    return check_groq() if args.cmd == "groq" else check_webhook(args.repo, args.pr, args.ack)


if __name__ == "__main__":
    sys.exit(main())
