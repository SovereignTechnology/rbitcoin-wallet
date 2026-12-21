#!/usr/bin/env python3
"""Rewrite short-form citations in spec/ to the full pinned form the checker can verify.

A backticked token such as `run.rs:1784-1790` or `kernel/mempool_options.h:19` names a file by its
base name or a path suffix. When exactly one file at the pins matches (Bitcoin Core checkout, or the
rbitcoin tree at the pinned commit), the token becomes `rbitcoin:crates/.../run.rs:1784-1790` or
`core:src/kernel/mempool_options.h:19`. A name that matches several files is resolved only through the
HINTS table below; otherwise it is reported and left alone. Nothing is guessed.

    normalize_citations.py            report what would change
    normalize_citations.py --write    apply
"""
import argparse
import os
import re
import subprocess
import sys

import node_pin

TOKEN = re.compile(r"`([A-Za-z0-9_./-]+\.(?:rs|cpp|h|py|md|toml|ui|sh|cmake|txt)|bitcoind):(\d+(?:-\d+)?)`")

NOISE = re.compile(r"/(tests?|fuzz|bench|leveldb|libmultiprocess|crc32c|minisketch|secp256k1|univalue)/")

# Names that exist more than once at the pins. Value: the one meant, per document ("*" = every document).
HINTS = {
    "*": {
        "bitcoind": "rbitcoin:scripts/core-functional/bitcoind",
    },
}


def load_hints(path):
    if os.path.isfile(path):
        import tomllib
        for doc, table in tomllib.load(open(path, "rb")).items():
            HINTS.setdefault(doc, {}).update(table)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spec", default=os.path.join(here, "..", "..", "spec"))
    ap.add_argument("--core", default=os.path.expanduser("~/Projects/bitcoin-core-v32.1"))
    ap.add_argument("--rbitcoin", default=os.path.expanduser("~/Projects/rbitcoin"))
    ap.add_argument("--rbitcoin-ref", default=node_pin.SHORT)
    ap.add_argument("--hints", default=os.path.join(here, "citation-hints.toml"))
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    load_hints(args.hints)

    index = []
    for base, dirs, files in os.walk(args.core):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            index.append("core:" + os.path.relpath(os.path.join(base, name), args.core))
    listing = subprocess.run(["git", "-C", args.rbitcoin, "ls-tree", "-r", "--name-only", args.rbitcoin_ref],
                             capture_output=True, text=True, check=True).stdout.split("\n")
    index += ["rbitcoin:" + path for path in listing if path]

    def resolve(doc, short):
        for scope in (doc, "*"):
            if short in HINTS.get(scope, {}):
                return [HINTS[scope][short]]
        found = [full for full in index
                 if full.split(":", 1)[1] == short or full.endswith("/" + short)]
        # A test, fuzz or vendored copy is meant only when nothing else carries the name.
        primary = [full for full in found if not NOISE.search(full)]
        return primary or found

    changed, ambiguous, unknown, mapping = 0, {}, {}, {}
    for name in sorted(os.listdir(args.spec)):
        if not name.endswith((".md", ".toml")):
            continue
        path = os.path.join(args.spec, name)
        text = open(path, encoding="utf-8").read()

        def swap(match, doc=name):
            nonlocal changed
            found = resolve(doc, match.group(1))
            if len(found) == 1:
                changed += 1
                mapping[(doc, match.group(1), found[0])] = mapping.get((doc, match.group(1), found[0]), 0) + 1
                return f"`{found[0]}:{match.group(2)}`"
            bucket = ambiguous if found else unknown
            bucket.setdefault((doc, match.group(1)), found)
            return match.group(0)

        new = TOKEN.sub(swap, text)
        if args.write and new != text:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(new)

    print(f"{'rewritten' if args.write else 'would rewrite'}: {changed}")
    if not args.write:
        for (doc, short, full), num in sorted(mapping.items()):
            print(f"MAP {doc}: {short} -> {full} ({num})")
    for (doc, short), found in sorted(ambiguous.items()):
        print(f"AMBIGUOUS {doc}: {short} -> {', '.join(found)}")
    for (doc, short) in sorted(unknown):
        print(f"UNKNOWN {doc}: {short}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
