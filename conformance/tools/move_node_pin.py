#!/usr/bin/env python3
"""Move the `rbitcoin:<path>:<line>` citations of this repository from one commit of the node to another.

    move_node_pin.py --node PATH --from OLD --to NEW            report what would move and what needs a reader
    move_node_pin.py --node PATH --from OLD --to NEW --write    rewrite the citations whose lines did not change

A citation moves by itself only when every line it names is the same at both commits: then only the numbers change. One
whose lines were edited, or that has new lines inside it, is listed with the text at both commits and left alone: whether
the sentence that cites it is still true is for a reader to say. A cited file that is gone is listed too.

The shorthand `:<line>` belongs to the citation before it in the paragraph, as in check_citations.py. Read-only without
--write. Reads the node with `git show` and `git diff`: nothing is checked out, built or run there. Standard library
only.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CITE = re.compile(r"\b(core|rbitcoin|crate|jm|jmng|btcd|cpython):([^\s`:,;)\"'\]]+)(?::(\d+)(?:-(\d+))?)?")
SHORT = re.compile(r"`:(\d+)(?:-(\d+))?`")
TOKEN = re.compile(CITE.pattern + "|" + SHORT.pattern)
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# Where citations are written by hand, or in data that a generator reads. Generated files follow their sources.
PLACES = ("spec", "docs", "crates", "conformance", "tools", "README.md")
SUFFIXES = {".md", ".toml", ".rs", ".py", ".sh", ".txt", ".allow"}
SKIP = {"target", "__pycache__", "results", "texts"}


class Node:
    def __init__(self, path, old, new):
        self.path, self.old, self.new = path, old, new
        self.hunks, self.texts = {}, {}
        self.renames = {}
        for row in self.git("diff", "-M", "--name-status", old, new).splitlines():
            cells = row.split("\t")
            if cells[0].startswith("R"):
                self.renames[cells[1]] = cells[2]

    def git(self, *args):
        done = subprocess.run(["git", "-C", str(self.path), *args], capture_output=True, check=False)
        if done.returncode != 0:
            raise SystemExit(f"git {' '.join(args)}: {done.stderr.decode(errors='replace').strip()}")
        return done.stdout.decode("utf-8", errors="replace")

    def lines(self, commit, path):
        """The lines of a file at a commit; `None` when it is not there."""
        key = (commit, path)
        if key not in self.texts:
            done = subprocess.run(
                ["git", "-C", str(self.path), "show", f"{commit}:{path}"], capture_output=True, check=False
            )
            gone = done.returncode != 0
            self.texts[key] = None if gone else done.stdout.decode("utf-8", errors="replace").split("\n")
        return self.texts[key]

    def moved(self, path, first, last):
        """(new path, new first, new last, the lines are the same) for lines first-last of `path`."""
        target = self.renames.get(path, path)
        if self.lines(self.old, path) is None or self.lines(self.new, target) is None:
            return None
        if path not in self.hunks:
            text = self.git("diff", "-M", "-U0", self.old, self.new, "--", path, target)
            self.hunks[path] = [
                tuple(int(n) if n else 1 for n in m.groups()) for m in map(HUNK.match, text.splitlines()) if m
            ]
        same = True
        offsets = []
        for number in (first, last):
            offset = 0
            for start, count, _, added in self.hunks[path]:
                # With a count of 0 the hunk adds lines after `start`.
                end = start + count - 1 if count else start
                if end < number:
                    offset += added - count
                elif count and start <= number:
                    # Inside an edited run: the same distance into the new one, as far as that goes.
                    offset += min(number - start, max(added - 1, 0)) - (number - start)
            offsets.append(number + offset)
        for start, count, _, _ in self.hunks[path]:
            if count and start <= last and start + count - 1 >= first:
                same = False
            if not count and first <= start < last:
                same = False
        return target, offsets[0], max(offsets), same


def files():
    for place in PLACES:
        top = ROOT / place
        for path in [top] if top.is_file() else sorted(top.rglob("*")):
            if path.is_file() and path.suffix in SUFFIXES and not SKIP.intersection(path.parts):
                yield path


def span(first, last):
    return f"{first}" if last is None or last == first else f"{first}-{last}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--node", type=Path, required=True, help="an rbitcoin checkout that holds both commits")
    parser.add_argument("--from", dest="old", required=True)
    parser.add_argument("--to", dest="new", required=True)
    parser.add_argument("--write", action="store_true", help="rewrite the citations whose lines are the same")
    parser.add_argument("--context", type=int, default=12, help="the most lines shown of each side (12)")
    args = parser.parse_args()
    node = Node(args.node, args.old, args.new)
    kept, moved, review = 0, 0, []
    for path in files():
        text = path.read_text(encoding="utf-8")
        if "rbitcoin:" not in text:
            continue
        out, last_cite = [], None
        for number, line in enumerate(text.split("\n"), 1):
            # A paragraph ends at an empty line, in a comment as in a document.
            if not line.strip(" /!#*"):
                last_cite = None

            def swap(match, number=number, line=line):
                nonlocal last_cite, kept, moved
                short = match.group(1) is None
                if not short:
                    kind, cited = match.group(1), match.group(2)
                    last_cite = (kind, cited.rstrip("."))
                    first, end = match.group(3), match.group(4)
                else:
                    first, end = match.group(5), match.group(6)
                if last_cite is None or last_cite[0] != "rbitcoin" or last_cite[1].startswith("<"):
                    return match.group(0)
                source = last_cite[1]
                if first is None:
                    if "." in source.rsplit("/", 1)[-1] and node.lines(args.new, source) is None:
                        review.append((path, number, line, source, None, None, None))
                    return match.group(0)
                a, b = int(first), int(end or first)
                got = node.moved(source, a, b)
                if got is None or not got[3]:
                    review.append((path, number, line, source, a, b, got))
                    return match.group(0)
                if got[:3] == (source, a, b):
                    kept += 1
                    return match.group(0)
                moved += 1
                where = span(got[1], got[2] if end else None)
                return f"`:{where}`" if short else f"rbitcoin:{got[0]}:{where}"

            out.append(TOKEN.sub(swap, line))
        new_text = "\n".join(out)
        if args.write and new_text != text:
            path.write_text(new_text, encoding="utf-8")
    for path, number, line, source, a, b, got in review:
        where = f"{path.relative_to(ROOT)}:{number}"
        if a is None or got is None:
            print(f"\n## {where}: rbitcoin:{source} is gone at {args.new}\n   {line.strip()[:300]}")
            continue
        target, first, last, _ = got
        print(f"\n## {where}: rbitcoin:{source}:{span(a, b)} -> {target}:{span(first, last)}?\n   {line.strip()[:400]}")
        for commit, name, x, y in ((args.old, source, a, b), (args.new, target, first, last)):
            body = node.lines(commit, name)[x - 1 : y]
            for i, row in enumerate(body[: args.context]):
                print(f"   {commit[:9]} {x + i:5} {row[:160]}")
            if len(body) > args.context:
                print(f"   {commit[:9]}   ... {len(body) - args.context} more")
    verb = "moved" if args.write else "to move"
    print(f"\nrbitcoin citations with the same lines: {kept} in place, {moved} {verb}; for a reader: {len(review)}")
    return 1 if review else 0


if __name__ == "__main__":
    sys.exit(main())
