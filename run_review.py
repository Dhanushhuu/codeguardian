"""
Submit a file to a running CodeGuardian API, follow its progress, and save the report.

    python run_review.py                       # reviews data/samples/vulnerable_example.py
    python run_review.py path/to/file.py       # reviews your own file

Environment:
    CODEGUARDIAN_URL      API base URL           (default http://localhost:8000)
    CODEGUARDIAN_API_KEY  sent as X-API-Key       (needed if the server sets one)
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import httpx

BASE_URL = os.getenv("CODEGUARDIAN_URL", "http://localhost:8000").rstrip("/")
HEADERS = {"X-API-Key": os.environ["CODEGUARDIAN_API_KEY"]} if os.getenv("CODEGUARDIAN_API_KEY") else {}
POLL_SECONDS = 2


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "data/samples/vulnerable_example.py")
    code = path.read_text(encoding="utf-8")
    payload = {"files": [{"filename": path.name, "content": code}]}

    with httpx.Client(base_url=BASE_URL, headers=HEADERS, timeout=15) as client:
        print(f"Submitting {path} ...")
        resp = client.post("/review", json=payload)
        resp.raise_for_status()
        review_id = resp.json()["review_id"]
        print(f"Review ID : {review_id}\n")

        seen = 0
        while True:
            try:
                status_data = client.get(f"/status/{review_id}").json()
            except httpx.HTTPError as exc:
                print(f"Poll error: {exc}")
                time.sleep(POLL_SECONDS)
                continue

            for event in status_data.get("events", [])[seen:]:
                print(f"  [{event.get('agent', '?'):12s}] {event.get('message', '')}")
                seen += 1

            status = status_data.get("status", "unknown")
            if status in ("complete", "failed"):
                break
            time.sleep(POLL_SECONDS)

        print(f"\nFinal status: {status}")
        if status == "failed":
            print(f"FAILED: {status_data.get('error') or 'unknown error'}")
            return 1

        result = client.get(f"/results/{review_id}")
        if result.status_code != 200:
            print(f"/results returned HTTP {result.status_code}: {result.text[:300]}")
            return 1
        report = result.json()

    print("=" * 60)
    print("  CODEGUARDIAN REPORT")
    print("=" * 60)
    print(f"  Verdict  : {report.get('verdict', 'N/A').upper()}")
    print(f"  Summary  : {report.get('summary', 'N/A')}\n")

    bd = report.get("severity_breakdown", {})
    print("  Severity breakdown: " + ", ".join(f"{k}={bd.get(k, 0)}" for k in ("critical", "high", "medium", "low")))

    issues = report.get("security_issues", [])
    real = [i for i in issues if not i.get("false_positive")]
    print(f"  Security issues : {len(real)} real, {len(issues) - len(real)} dismissed")
    print(f"  Quality issues  : {len(report.get('quality_issues', []))}")
    print(f"  Fixes / tests   : {len(report.get('fixes', []))} / {len(report.get('tests', []))}\n")

    for issue in real:
        print(f"    [{str(issue['severity']).upper():8s}] {issue['category']} (line {issue['line']}) [{issue['source']}]")

    if report.get("warnings"):
        print("\n  Coverage notes:")
        for w in report["warnings"]:
            print(f"    - {w}")

    out = Path("review_result.json")
    out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\n  Saved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
