"""Synthetic test, deliberately contains no existing AEGIS code or config."""
import hashlib
import json
import os
from pathlib import Path

def main():
    data = b"abc"
    if hashlib.sha256(data).hexdigest() != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
        raise SystemExit("synthetic smoke failed")
    report = {
        "schema": 1, "suite": "synthetic-smoke", "result": "pass",
        "repository": os.environ["GITHUB_REPOSITORY"],
        "commit": os.environ["GITHUB_SHA"],
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
    }
    Path("report.json").write_text(json.dumps(report, sort_keys=True)+"\n", encoding="utf-8")

if __name__ == "__main__":
    main()
