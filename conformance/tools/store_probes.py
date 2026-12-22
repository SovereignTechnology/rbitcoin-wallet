#!/usr/bin/env python3
"""Put what `conformance/oracles/probes.py` saw Bitcoin Core do into the probe results.

    store_probes.py LOG           write conformance/probes/core-32.1/results/wallet.json
    store_probes.py LOG --check   write nothing; fail if a stored answer is another than the log's

LOG is the output of a run of that script, by `conformance/harness/lab_gate.sh oracles` or by `run_oracle.py`. Each of
its lines `NOTE probe {"name": ..., "core": {...}}` is one probe. A probe the log does not have keeps the answer it had,
so a run of some probes stores those. Answers of chance (which texts a poll saw, how many kills left what) differ
between runs: `--check` names every difference, and whoever runs it reads them.
"""
import argparse
import json
import re
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parents[1] / "probes" / "core-32.1" / "results"
LINE = re.compile(r"NOTE probe (\{.*\})\s*$")
# What no stored answer may hold: an address, an extended or private key, a hash or a public key.
KEY_SHAPED = re.compile(r"\b(bcrt|tb|bc)1[0-9a-z]{20,}|\b[0-9a-fA-F]{40,}\b|[1-9A-HJ-NP-Za-km-z]{30,}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    seen = {}
    for line in args.log.read_text(encoding="utf-8", errors="replace").splitlines():
        if match := LINE.search(line):
            entry = json.loads(match[1])
            seen[entry["name"]] = entry["core"]
    if not seen:
        raise SystemExit(f"{args.log} has no probe in it")
    if found := KEY_SHAPED.search(json.dumps(seen)):
        raise SystemExit(f"an answer holds something shaped like a key, at character {found.start()}: not stored")

    path = RESULTS / "wallet.json"
    pin = json.loads((RESULTS / "results.json").read_text())["pin"]
    stored = json.loads(path.read_text())["probes"] if path.exists() else {}
    if args.check:
        other = [name for name, answer in sorted(seen.items()) if stored.get(name) != answer]
        for name in other:
            print(f"ERROR {name}: another answer than the stored one")
        print(f"checked {len(seen)} probes of {len(stored)}")
        return 1 if other else 0
    probes = dict(sorted({**stored, **seen}.items()))
    path.write_text(json.dumps({"pin": pin, "probes": probes}, indent=1, sort_keys=False, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    print(f"stored {len(seen)} probes, {len(probes)} in all")
    return 0


if __name__ == "__main__":
    sys.exit(main())
