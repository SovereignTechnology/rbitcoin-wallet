#!/usr/bin/env python3
"""Print the tests of conformance/inventory.toml that a run should cover.

    select_tests.py --tree v32_1 --gate G-b            everything gate G-b requires, cumulative
    select_tests.py --tree nodepin --gate M1 --skip-same    the second pass: only scripts that differ
    select_tests.py --tree v32_1 --name wallet_basic   one test, whatever its status
    select_tests.py --tree nodepin --g9                the tests rbitcoin skips as no-wallet

One line per test: name, profile, status (run, not-yet, or the skip reason), gate. `--tokens` prints what
Core's test_runner.py takes instead, one per line. Read-only. Standard library only.
"""

import argparse
import sys

import inventory as inv


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tree", required=True, choices=inv.TREES)
    ap.add_argument("--gate", choices=inv.GATES)
    ap.add_argument("--name", action="append", default=[])
    ap.add_argument("--g9", action="store_true", help="only tests rbitcoin skips as no-wallet")
    ap.add_argument("--scope", choices=("required", "run", "all"), default="required")
    ap.add_argument("--skip-same", action="store_true")
    ap.add_argument("--profile", help="only rows with this profile (`default` for rows with none)")
    ap.add_argument("--tokens", action="store_true")
    args = ap.parse_args()

    rows = inv.load_rows()
    try:
        chosen = inv.select(rows, tree=args.tree, gate=args.gate, names=args.name,
                            skip_same=args.skip_same, scope=args.scope)
    except KeyError as exc:
        print(f"no such test in the inventory: {exc.args[0]}", file=sys.stderr)
        return 2
    if args.g9:
        chosen = [r for r in chosen if r["upstream"] == "no-wallet"]
    if args.profile:
        chosen = [r for r in chosen if r.get("profile", "default") == args.profile]
    for row in chosen:
        if args.tokens:
            for token in inv.runner_tokens(row):
                print(token)
        else:
            status = "run" if row["status"] == "run" else row["reason"]
            print("\t".join([row["name"], row.get("profile", "default"), status, row.get("gate", "-")]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
