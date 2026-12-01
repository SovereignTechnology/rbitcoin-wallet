#!/usr/bin/env python3
"""Check that the Bitcoin Core files copied into crate test data are still Core's, byte for byte.

Walks every crates/*/tests/data/core-32.1/ tree. The first directory below core-32.1/ picks a row of SOURCES;
the rest of a file's path is the same on both sides. Compares sha256. PROVENANCE.md files are ours and are
skipped. Reads only.

    python3 conformance/tools/check_vendored.py --core ~/Projects/bitcoin-core-v32.1

Exit status 1 when a file differs from Core's, is not in the Core tree, sits in a directory with no row in
SOURCES, or when there was nothing to compare; 2 when --core is not a Core source tree.
"""
import argparse
import glob
import hashlib
import os
import subprocess
import sys

# The release the copies were taken from (the directory name core-32.1 says the same).
CORE_TAG = "v32.1"
CORE_COMMIT = "f0de87f040621468b956f01f526a43a010310501"

# Directory below tests/data/core-32.1/ -> directory in the Core tree it was copied from.
SOURCES = {
    "functional": "test/functional",
    "functional-data": "test/functional/data",
    "test-data": "src/test/data",
    "unit-tests": "src/test",
    "univalue": "src/univalue/test",
}

OURS = {"PROVENANCE.md"}

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def core_head(core):
    """The checkout's commit, or None when it is not a git checkout (a release tarball is fine)."""
    try:
        p = subprocess.run(["git", "-C", core, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--core", required=True, metavar="PATH", help=f"a Bitcoin Core {CORE_TAG} source tree")
    args = ap.parse_args()
    core = os.path.abspath(os.path.expanduser(args.core))
    if not os.path.isdir(os.path.join(core, "src")):
        print(f"check_vendored: {core} is not a Bitcoin Core source tree (no src/)", file=sys.stderr)
        return 2
    head = core_head(core)
    if head is None:
        print(f"core: {core} (not a git checkout; expecting {CORE_TAG})")
    elif head == CORE_COMMIT:
        print(f"core: {core} at {CORE_TAG} ({head})")
    else:
        print(f"core: {core} at {head}, which is NOT {CORE_TAG} ({CORE_COMMIT})")

    errors = []
    compared = 0
    for tree in sorted(glob.glob(os.path.join(ROOT, "crates", "*", "tests", "data", "core-32.1"))):
        shown = os.path.relpath(tree, ROOT)
        for entry in sorted(os.listdir(tree)):
            path = os.path.join(tree, entry)
            if entry in OURS and os.path.isfile(path):
                continue
            if not os.path.isdir(path):
                errors.append(f"{shown}/{entry}: a file outside any mapped directory")
                continue
            if entry not in SOURCES:
                errors.append(f"{shown}/{entry}/: no row in SOURCES says where in Core this comes from")
                continue
            count = 0
            for dirpath, dirnames, filenames in os.walk(path):
                dirnames.sort()
                for name in sorted(filenames):
                    if name in OURS:
                        continue
                    ours = os.path.join(dirpath, name)
                    rel = os.path.relpath(ours, path)
                    theirs = os.path.join(core, SOURCES[entry], rel)
                    where = f"{shown}/{entry}/{rel}"
                    if os.path.islink(ours) or not os.path.isfile(ours):
                        errors.append(f"{where}: not a regular file")
                    elif not os.path.isfile(theirs):
                        errors.append(f"{where}: no {SOURCES[entry]}/{rel} in the Core tree")
                    elif sha256(ours) != sha256(theirs):
                        errors.append(f"{where}: differs from {SOURCES[entry]}/{rel}")
                    else:
                        count += 1
            compared += count
            print(f"{shown}/{entry} = {SOURCES[entry]}: {count} files identical")

    for error in errors:
        print(f"check_vendored: {error}", file=sys.stderr)
    if not errors and compared == 0:
        print("check_vendored: found no vendored files to compare", file=sys.stderr)
        return 1
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
