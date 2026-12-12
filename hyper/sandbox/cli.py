"""Runs INSIDE the Vercel Sandbox microVM: analyse one URL with the isolated browser and print the result as JSON on stdout.
    python -I cli.py <url>
The microVM is the outer boundary; runner.analyze() adds the empty network namespace + validating egress proxy; Chromium keeps its own sandbox (non-root)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from hyper.sandbox import runner  # noqa: E402

if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(runner.analyze(url, timeout=int(os.environ.get("SANDBOX_TIMEOUT", "25")))))
