#!/usr/bin/env python3
"""Take what a lab job printed between marker lines out of its log.

    extract_summary.py LOG --out DIR [--texts DIR]

Two kinds of block, each gzip + base64:
  RBW-SUMMARY   a run summary of conformance/harness/run_functional.py --emit   -> DIR/<label>.json
  RBW-TEXTS     the texts of conformance/harness/record_core_texts.py --emit    -> <texts DIR>/<name>

A kata-run log prefixes every line with a timestamp and a stream tag; anything before the base64 text on a
line is dropped. Prints one line per item written. Reads only its input.
"""

import argparse
import base64
import gzip
import json
import re
import sys
from pathlib import Path

KINDS = ("SUMMARY", "TEXTS")
B64 = re.compile(r"([A-Za-z0-9+/]+={0,2})\s*$")
SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def blocks(log_text):
    """(kind, decoded object) for every complete block in the log."""
    kind, current = None, None
    for line in log_text.splitlines():
        started = next((k for k in KINDS if f"=== RBW-{k}-BEGIN ===" in line), None)
        if started:
            kind, current = started, []
        elif kind and f"=== RBW-{kind}-END ===" in line:
            yield kind, json.loads(gzip.decompress(base64.b64decode("".join(current))))
            kind, current = None, None
        elif kind:
            match = B64.search(line)
            if match:
                current.append(match.group(1))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", type=Path)
    ap.add_argument("--out", required=True, type=Path, help="directory for run summaries")
    ap.add_argument("--texts", type=Path, help="directory for recorded texts")
    args = ap.parse_args()
    found = 0
    for i, (kind, obj) in enumerate(blocks(args.log.read_text(encoding="utf-8", errors="replace"))):
        found += 1
        if kind == "SUMMARY":
            args.out.mkdir(parents=True, exist_ok=True)
            label = re.sub(r"[^A-Za-z0-9._-]", "_", obj.get("label") or f"summary-{i}")
            path = args.out / f"{label}.json"
            path.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            totals = ", ".join(f"{k} {v}" for k, v in sorted(obj["totals"].items()))
            print(f"{path}: tree {obj['tree']}, {len(obj['tests'])} tests: {totals}")
        elif args.texts is None:
            print("a TEXTS block is in the log; give --texts DIR to write it", file=sys.stderr)
        else:
            args.texts.mkdir(parents=True, exist_ok=True)
            for name, text in sorted(obj.items()):
                if not SAFE_NAME.match(name):
                    print(f"skipping a text with an unexpected name: {name!r}", file=sys.stderr)
                    continue
                (args.texts / name).write_text(text, encoding="utf-8")
                print(f"{args.texts / name}: {len(text.encode())} bytes")
    if not found:
        print("no block found in the log", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
