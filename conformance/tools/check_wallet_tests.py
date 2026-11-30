#!/usr/bin/env python3
"""Check goal G9's list: conformance/wallet-tests.toml against rbitcoin's own inventory.

Every test that rbitcoin's `scripts/core-functional/inventory.toml` skips with reason `no-wallet` must have
a row here that either names the milestone at which the whole script is expected green, or carries a closed
skip reason with a note. A test that rbitcoin has since moved out of `no-wallet` is reported, not failed.

Usage:
    check_wallet_tests.py --inventory PATH
    check_wallet_tests.py --git REPO [--ref upstream/master]

Read-only. Standard library only.
"""

import argparse
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAPPING = HERE.parent / "wallet-tests.toml"
MILESTONES = {"M0", "M1", "M2", "M3", "M4"}
CLOSED_SKIPS = {"node-gap", "legacy-wallet", "previous-releases", "node-dialect", "harness", "gui"}
INVENTORY_PATH = "scripts/core-functional/inventory.toml"


def load_inventory(args: argparse.Namespace) -> dict:
    if args.inventory:
        return tomllib.loads(Path(args.inventory).read_text(encoding="utf-8"))
    out = subprocess.run(
        ["git", "-C", args.git, "show", f"{args.ref}:{INVENTORY_PATH}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return tomllib.loads(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--inventory", help="path to a copy of rbitcoin's inventory.toml")
    src.add_argument("--git", help="path to an rbitcoin checkout")
    ap.add_argument("--ref", default="upstream/master", help="git ref to read with --git")
    args = ap.parse_args()

    inventory = load_inventory(args)
    upstream = {t["name"]: t for t in inventory["test"]}
    no_wallet = sorted(n for n, t in upstream.items() if t.get("reason") == "no-wallet")

    mapping = tomllib.loads(MAPPING.read_text(encoding="utf-8"))
    rows = {t["name"]: t for t in mapping["test"]}
    errors: list[str] = []
    notes: list[str] = []

    if len(rows) != len(mapping["test"]):
        errors.append("duplicate test names in wallet-tests.toml")

    for name in no_wallet:
        if name not in rows:
            errors.append(f"{name}: skipped upstream as no-wallet, missing here")

    for name, row in rows.items():
        status, reason = row.get("status"), row.get("reason")
        if status == "run":
            if "reason" in row or "milestone" not in row:
                errors.append(f"{name}: a run row carries its milestone and no reason")
        elif status == "skip" and reason == "not-yet":
            if row.get("milestone") not in MILESTONES:
                errors.append(f"{name}: not-yet needs a milestone from {sorted(MILESTONES)}")
        elif status == "skip" and reason in CLOSED_SKIPS:
            if not row.get("note"):
                errors.append(f"{name}: a closed skip needs a note naming what is missing")
        else:
            errors.append(f"{name}: status/reason {status!r}/{reason!r} is not allowed")
        up = upstream.get(name)
        if up is None:
            notes.append(f"{name}: no longer in rbitcoin's inventory")
        elif row.get("upstream") == "no-wallet" and up.get("reason") != "no-wallet":
            notes.append(f"{name}: upstream is now {up.get('status')}/{up.get('reason')}")

    counts = Counter(
        ("run " if r["status"] == "run" else "") + r.get("milestone", r.get("reason", "?"))
        for r in rows.values()
    )
    print(f"rbitcoin inventory: {len(no_wallet)} tests skipped as no-wallet (Core test pin {inventory.get('core_commit', '?')[:12]})")
    print(f"wallet-tests.toml: {len(rows)} rows: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    green = sum(1 for n in no_wallet if rows.get(n, {}).get("status") == "run")
    print(f"goal G9: {green} of {len(no_wallet)} green")
    for n in notes:
        print(f"note: {n}")
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
