#!/usr/bin/env python3
"""Record what Bitcoin Core's release binaries print for -help, -help-debug and -version.

    record_core_texts.py --bindir DIR [--emit]

The launcher has to print the same option set (spec/07 LA-040, LA-045) and Core's tests read these texts
(`feature_help.py`), so they are kept as data under conformance/data/core-32.1/texts/. Runs ONLY in a throwaway
VM: it executes the downloaded binaries, each with one informational flag, no datadir and no network use.
`--emit` prints the texts, gzip and base64, between marker lines for conformance/tools/extract_summary.py.
"""

import argparse
import base64
import gzip
import json
import subprocess
import sys
from pathlib import Path

CALLS = {
    "bitcoind-help.txt": ["bitcoind", "-help"],
    "bitcoind-help-debug.txt": ["bitcoind", "-help-debug"],
    "bitcoind-version.txt": ["bitcoind", "-version"],
    "bitcoin-cli-help.txt": ["bitcoin-cli", "-help"],
    "bitcoin-cli-version.txt": ["bitcoin-cli", "-version"],
}
BEGIN, END = "=== RBW-TEXTS-BEGIN ===", "=== RBW-TEXTS-END ==="


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bindir", required=True, type=Path)
    ap.add_argument("--emit", action="store_true")
    args = ap.parse_args()
    texts = {}
    for name, (binary, flag) in CALLS.items():
        proc = subprocess.run([str(args.bindir / binary), flag], capture_output=True, timeout=60)
        if proc.returncode != 0 or proc.stderr:
            print(f"{binary} {flag}: exit {proc.returncode}, {len(proc.stderr)} bytes on stderr", file=sys.stderr)
            return 1
        texts[name] = proc.stdout.decode("utf-8")
        print(f"{name}: {len(proc.stdout)} bytes, {texts[name].count(chr(10))} lines")
    if args.emit:
        blob = base64.encodebytes(gzip.compress(json.dumps(texts, sort_keys=True).encode(), mtime=0)).decode()
        print(BEGIN)
        print(blob, end="")
        print(END, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
