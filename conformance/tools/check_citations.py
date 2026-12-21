#!/usr/bin/env python3
"""Check that every source citation in spec/ points at a real file and line at the pinned commits.

    core:<path>:<line>[-<line>]       Bitcoin Core checkout at the pinned tag
    rbitcoin:<path>:<line>[-<line>]   rbitcoin at the pinned ref (read from git objects, no checkout)
    crate:<name-version>/<path>:<line>[-<line>]   a crate in the local cargo registry (unpacked, or its .crate)
    jm: jmng: btcd:                   client sources named in 01-transport.md section 0 (checked when present)
    cpython:                          not checked
    `:<line>`                         shorthand: same file as the citation before it in the paragraph

This proves a citation points somewhere. It does not prove the sentence is right.
Reads files only. Exit status 1 when a citation does not resolve.
"""
import argparse
import glob
import os
import re
import subprocess
import sys

import node_pin

CITE = re.compile(r"\b(core|rbitcoin|crate|jm|jmng|btcd|cpython):([^\s`:,;)\"'\]]+)(?::(\d+)(?:-(\d+))?)?")
SHORT = re.compile(r"`:(\d+)(?:-(\d+))?`")
TOKEN = re.compile(CITE.pattern + "|" + SHORT.pattern)


class Sources:
    def __init__(self, args):
        self.args = args
        self.cache = {}

    def lines(self, kind, path):
        key = (kind, path)
        if key not in self.cache:
            self.cache[key] = self._count(kind, path)
        return self.cache[key]

    def _crate_archive(self, path):
        cache = self.args.registry.replace(os.sep + "src" + os.sep, os.sep + "cache" + os.sep)
        return crate_archive_lines(cache, path)

    def _count(self, kind, path):
        if kind == "rbitcoin":
            res = subprocess.run(["git", "-C", self.args.rbitcoin, "show", f"{self.args.rbitcoin_ref}:{path}"],
                                 capture_output=True)
            return res.stdout.count(b"\n") + 1 if res.returncode == 0 else None
        if kind == "cpython":
            return UNCHECKED
        root = {"core": self.args.core, "crate": self.args.registry, "jm": self.args.jm, "jmng": self.args.jmng,
                "btcd": self.args.btcd}[kind]
        if kind in ("jm", "jmng", "btcd") and not os.path.isdir(root):
            return UNCHECKED
        full = os.path.join(root, path)
        if kind == "crate" and not os.path.exists(full):
            return self._crate_archive(path)
        if os.path.isdir(full):
            return 0  # a directory may be cited, but not with a line number
        if not os.path.isfile(full):
            return None
        with open(full, "rb") as handle:
            return handle.read().count(b"\n") + 1


UNCHECKED = -1


def crate_archive_lines(cache_dir, path):
    """Line count of a file inside <cache>/<name-version>.crate, or None."""
    import tarfile
    name = path.split("/", 1)[0]
    archive = os.path.join(cache_dir, name + ".crate")
    if not os.path.isfile(archive):
        return None
    with tarfile.open(archive) as tar:
        if path.rstrip("/") == name:
            return 0
        try:
            member = tar.extractfile(path)
        except KeyError:
            return None
        return member.read().count(b"\n") + 1 if member else 0


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spec", default=os.path.join(here, "..", "..", "spec"))
    ap.add_argument("--core", default=os.path.expanduser("~/Projects/bitcoin-core-v32.1"))
    ap.add_argument("--rbitcoin", default=os.path.expanduser("~/Projects/rbitcoin"))
    ap.add_argument("--rbitcoin-ref", default=node_pin.SHORT)
    ap.add_argument("--jm", default=os.path.expanduser("~/Projects/joinmarket-clientserver-0.9.12"))
    ap.add_argument("--jmng", default=os.path.expanduser("~/Projects/joinmarket-ng/jmwallet/src/jmwallet/backends"))
    ap.add_argument("--btcd", default=os.path.expanduser(
        "~/go/pkg/mod/github.com/btcsuite/btcd@v0.25.1-0.20260310163610-1c55c7c18179"))
    ap.add_argument("--registry", default=(glob.glob(os.path.expanduser("~/.cargo/registry/src/*")) or [""])[0])
    args = ap.parse_args()
    sources = Sources(args)

    total, bad, per_kind, unchecked = 0, [], {}, 0
    for name in sorted(os.listdir(args.spec)):
        if not name.endswith((".md", ".toml")):
            continue
        last = None
        with open(os.path.join(args.spec, name), encoding="utf-8") as handle:
            for lineno, text in enumerate(handle, 1):
                if not text.strip():
                    last = None
                    continue
                for match in TOKEN.finditer(text):
                    if match.group(1):
                        kind, path = match.group(1), match.group(2).rstrip(".")
                        first, end = match.group(3), match.group(4)
                        if path.startswith("<"):  # a placeholder in the conventions text
                            continue
                        last = (kind, path)
                    else:
                        if last is None:
                            bad.append(f"{name}:{lineno}: shorthand `:{match.group(5)}` with no citation before it")
                            continue
                        kind, path = last
                        first, end = match.group(5), match.group(6)
                    total += 1
                    per_kind[kind] = per_kind.get(kind, 0) + 1
                    count = sources.lines(kind, path)
                    if count == UNCHECKED:
                        unchecked += 1
                        continue
                    if count is None:
                        bad.append(f"{name}:{lineno}: {kind}:{path} does not exist at the pin")
                        continue
                    if count == 0 and first:
                        bad.append(f"{name}:{lineno}: {kind}:{path} is a directory but a line is cited")
                        continue
                    for num in (first, end):
                        if num and count and int(num) > count:
                            bad.append(f"{name}:{lineno}: {kind}:{path}:{num} is past the end ({count} lines)")
                    if first and end and int(end) < int(first):
                        bad.append(f"{name}:{lineno}: {kind}:{path}:{first}-{end} is a backwards range")

    print(f"citations checked: {total} " + " ".join(f"{k}={v}" for k, v in sorted(per_kind.items())))
    for line in bad:
        print("UNRESOLVED " + line)
    print(f"unresolved: {len(bad)}; not checkable here: {unchecked}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
