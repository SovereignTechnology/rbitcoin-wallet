#!/usr/bin/env python3
"""Take the run summaries out of a job log (conformance/harness/run_functional.py --emit).

    extract_summary.py LOG --out DIR

Each summary sits between marker lines as gzip + base64. A kata-run log prefixes every line with a timestamp
and a stream tag; anything before the base64 text on a line is dropped. Writes DIR/<label>.json and prints
one line per summary. Reads only its input.
"""

import argparse
import base64
import gzip
import json
import re
import sys
from pathlib import Path

BEGIN, END = "=== RBW-SUMMARY-BEGIN ===", "=== RBW-SUMMARY-END ==="
B64 = re.compile(r"([A-Za-z0-9+/]+={0,2})\s*$")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    chunks, current = [], None
    for line in args.log.read_text(encoding="utf-8", errors="replace").splitlines():
        if BEGIN in line:
            current = []
        elif END in line and current is not None:
            chunks.append("".join(current))
            current = None
        elif current is not None:
            match = B64.search(line)
            if match:
                current.append(match.group(1))
    if not chunks:
        print("no summary found in the log", file=sys.stderr)
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    for i, chunk in enumerate(chunks):
        summary = json.loads(gzip.decompress(base64.b64decode(chunk)))
        label = re.sub(r"[^A-Za-z0-9._-]", "_", summary.get("label") or f"summary-{i}")
        path = args.out / f"{label}.json"
        path.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        totals = ", ".join(f"{k} {v}" for k, v in sorted(summary["totals"].items()))
        print(f"{path}: tree {summary['tree']}, {len(summary['tests'])} tests: {totals}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
