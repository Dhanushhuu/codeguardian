"""
Check on (or wait for) a review you already submitted.

    python check_result.py <review_id>

Environment: CODEGUARDIAN_URL (default http://localhost:8000), CODEGUARDIAN_API_KEY.
"""
from __future__ import annotations

import json
import os
import sys
import time

import httpx

BASE_URL = os.getenv("CODEGUARDIAN_URL", "http://localhost:8000").rstrip("/")
HEADERS = {"X-API-Key": os.environ["CODEGUARDIAN_API_KEY"]} if os.getenv("CODEGUARDIAN_API_KEY") else {}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    review_id = sys.argv[1]
    seen = 0
    with httpx.Client(base_url=BASE_URL, headers=HEADERS, timeout=15) as client:
        while True:
            data = client.get(f"/status/{review_id}").json()
            if "status" not in data:
                print("Unexpected response:", data)
                return 1
            for event in data.get("events", [])[seen:]:
                print(f"  [{event['agent']}] {event['message']}")
                seen += 1
            if data["status"] == "failed":
                print("Review failed:", data.get("error"))
                return 1
            if data["status"] == "complete":
                print("\n--- FULL RESULTS ---")
                print(json.dumps(client.get(f"/results/{review_id}").json(), indent=2))
                return 0
            time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
