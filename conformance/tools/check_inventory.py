#!/usr/bin/env python3
"""Check conformance/inventory.toml: its own rules, rbitcoin's inventory, and the two Core test trees.

With no option it checks the schema only (offline; part of tools/check.sh). The options add what needs another
repository:

    check_inventory.py
    check_inventory.py --upstream PATH                 a copy of rbitcoin's inventory.toml
    check_inventory.py --git REPO [--ref REF]          an rbitcoin checkout (default ref: the pinned commit)
    check_inventory.py --tree v32_1=PATH --tree nodepin=PATH    Core checkouts at the pinned commits

Against rbitcoin's inventory: every test it lists has a row here; every test it skips as `no-wallet` (goal G9)
is green here, or names its milestone, or carries a closed reason with a note; the `upstream` column is what
rbitcoin says at the pinned commit. Read at any other ref, differences are printed as notes, not errors: they
are the reminder to move the pin.

Against a Core tree: the checkout is at the pinned commit, the rows' `trees` equal the files that exist, and
`same` is true exactly when the two trees hold the same blob.

When conformance/baseline/ holds the recorded oracle runs it also checks the rows against them (see
check_baseline). Prints the counts and "goal G9: N of M green". Read-only. Standard library only.
"""

import argparse
import subprocess
import sys
from collections import Counter
from pathlib import Path

import inventory as inv


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def tree_blobs(repo, rev):
    """Script name -> blob id for the top-level .py files of test/functional at `rev`."""
    blobs = {}
    for line in git(repo, "ls-tree", "-r", rev, "--", "test/functional/").splitlines():
        meta, path = line.split("\t", 1)
        rest = path.removeprefix("test/functional/")
        if "/" not in rest and rest.endswith(".py"):
            blobs[rest] = meta.split()[2]
    return blobs


def check_upstream(rows, upstream, pinned, errors, notes):
    up = {t["name"]: t for t in upstream["test"]}
    ours = {r["name"]: r for r in rows}
    sink = errors if pinned else notes
    for name, t in sorted(up.items()):
        row = ours.get(name)
        if row is None:
            errors.append(f"{name}: in rbitcoin's inventory, missing here")
            continue
        theirs = "run" if t["status"] == "run" else t.get("reason", "?")
        mine = "run" if row["upstream"] == "run-on-stand-in" else row["upstream"]
        if theirs != mine:
            sink.append(f"{name}: upstream is {theirs}, the row says {row['upstream']}")
    for name, row in ours.items():
        if "nodepin" in row["trees"] and name not in up:
            sink.append(f"{name}: not in rbitcoin's inventory, but the row lists the nodepin tree")
        if name in up and row["upstream"] == "absent":
            sink.append(f"{name}: the row says absent upstream")
    no_wallet = sorted(n for n, t in up.items() if t.get("reason") == "no-wallet")
    green = 0
    by_milestone = Counter()
    for name in no_wallet:
        row = ours.get(name)
        if row is None:
            continue
        if row["status"] == "run":
            green += 1
        by_milestone[inv.milestone_of(row) or row.get("reason", "?")] += 1
    print(f"rbitcoin inventory: {len(up)} tests, {len(no_wallet)} skipped as no-wallet"
          f" (Core test pin {upstream.get('core_commit', '?')[:12]})")
    print("goal G9 by milestone: " + ", ".join(f"{k} {v}" for k, v in sorted(by_milestone.items())))
    print(f"goal G9: {green} of {len(no_wallet)} green")
    return upstream.get("core_commit")


def check_trees(rows, checkouts, pins, errors):
    blobs = {}
    for tree, path in checkouts.items():
        want = pins["tree"][tree]["commit"]
        try:
            git(path, "cat-file", "-e", want + "^{commit}")
        except subprocess.CalledProcessError:
            errors.append(f"tree {tree}: {path} does not have the pinned commit {want}")
            continue
        blobs[tree] = tree_blobs(path, want)
        listed = {r["name"] for r in rows if tree in r["trees"]}
        for name in sorted(set(blobs[tree]) - listed):
            errors.append(f"{name}: exists in tree {tree}, the row does not list it (or there is no row)")
        for name in sorted(listed - set(blobs[tree])):
            errors.append(f"{name}: the row lists tree {tree}, which has no such file")
        print(f"tree {tree}: {len(blobs[tree])} scripts at {want[:12]}")
    if len(blobs) == 2:
        a, b = (blobs[t] for t in inv.TREES)
        same = 0
        for row in rows:
            name = row["name"]
            if name in a and name in b:
                is_same = a[name] == b[name]
                same += is_same
                if row.get("same") != is_same:
                    errors.append(f"{name}: `same` should be {str(is_same).lower()}")
        print(f"both trees: {same} scripts identical")


def check_baseline(rows, errors):
    """The oracle runs against the inventory: what Core's own 32.1 binaries do with each in-scope script.

    A script of the v32.1 tree that Core itself does not pass under our runner must say why (`needs` or `note`).
    A node-pin script that Core 32.1 fails asserts behaviour newer than 32.1: its row must carry `nodepin_needs`,
    and a row may carry `nodepin_needs` only if the oracle run shows that failure.
    """
    import json
    by_name = {r["name"]: r for r in rows}
    results = {}
    for tree in inv.TREES:
        path = inv.BASELINE / f"core-32.1-on-{tree}.json"
        if not path.exists():
            return
        results[tree] = {t["name"]: t["result"] for t in json.loads(path.read_text(encoding="utf-8"))["tests"]}
    for name, result in sorted(results["v32_1"].items()):
        row = by_name.get(name)
        if row is not None and result != "pass" and not (row.get("needs") or row.get("note")):
            errors.append(f"{name}: Core 32.1 does not pass it in the oracle run ({result}); the row must say why")
    failed = {n for n, r in results["nodepin"].items() if r == "fail"}
    marked = {r["name"] for r in rows if "nodepin_needs" in r}
    # A row out of scope says why in its reason; `nodepin_needs` is for those that must pass.
    in_scope = {r["name"] for r in rows if inv.required(r)}
    for name in sorted((failed & in_scope) - marked):
        errors.append(f"{name}: Core 32.1 fails the node-pin script in the oracle run; the row needs `nodepin_needs`")
    for name in sorted(marked - failed):
        errors.append(f"{name}: has `nodepin_needs`, but the oracle run does not show Core 32.1 failing it")
    for tree in inv.TREES:
        counts = Counter(results[tree].values())
        print(f"oracle run, tree {tree}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    g9 = [r for r in rows if r["upstream"] in ("no-wallet", "run-on-stand-in")]
    newer = sorted(r["name"] for r in g9 if r["name"] in failed)
    print(f"goal G9 at the node pin: {len(newer)} of {len(g9)} scripts fail on Core 32.1's own binaries"
          f" (they need behaviour newer than 32.1)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--upstream", help="path to a copy of rbitcoin's inventory.toml")
    ap.add_argument("--git", help="path to an rbitcoin checkout")
    ap.add_argument("--ref", help="git ref to read with --git (default: the pinned inventory commit)")
    ap.add_argument("--tree", action="append", default=[], metavar="NAME=PATH",
                    help="a Bitcoin Core checkout holding the pinned commit of that tree")
    args = ap.parse_args()

    pins = inv.load_toml(inv.PINS)
    profiles = inv.load_toml(inv.PROFILES)["profile"] if inv.PROFILES.exists() else None
    rows = inv.load_rows()
    errors = inv.validate(rows, profiles)
    notes = []

    counts = Counter()
    for r in rows:
        counts[("run " if r["status"] == "run" else "") + (r.get("gate") or r.get("reason", "?"))] += 1
    print(f"inventory: {len(rows)} rows: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))

    upstream = None
    pinned = False
    if args.upstream:
        upstream = inv.load_toml(args.upstream)
    elif args.git:
        ref = args.ref or pins["rbitcoin"]["inventory_commit"]
        pinned = git(args.git, "rev-parse", ref).strip() == pins["rbitcoin"]["inventory_commit"]
        import tomllib
        upstream = tomllib.loads(git(args.git, "show", f"{ref}:{pins['rbitcoin']['inventory_path']}"))
    if upstream is not None:
        core_commit = check_upstream(rows, upstream, pinned, errors, notes)
        if core_commit and core_commit != pins["tree"]["nodepin"]["commit"]:
            (errors if pinned else notes).append(
                f"rbitcoin's Core test pin is {core_commit}, pins.toml [tree.nodepin] says"
                f" {pins['tree']['nodepin']['commit']}")

    checkouts = {}
    for item in args.tree:
        name, _, path = item.partition("=")
        if name not in inv.TREES or not path:
            ap.error(f"--tree takes NAME=PATH with NAME one of {list(inv.TREES)}")
        checkouts[name] = Path(path)
    if checkouts:
        check_trees(rows, checkouts, pins, errors)
    check_baseline(rows, errors)

    for n in notes:
        print(f"note: {n}")
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
