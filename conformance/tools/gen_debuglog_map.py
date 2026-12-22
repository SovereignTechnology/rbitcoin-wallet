#!/usr/bin/env python3
"""rbitcoin's map from the node's log lines to the lines Core's functional tests look for in `debug.log`, as a Rust
table for the conformance launcher (conformance/conformance-mode.toml CM-020).

    gen_debuglog_map.py                       write crates/rbw-launcher-conformance/src/debuglog_map.rs
    gen_debuglog_map.py --check               fail if that file is not what the vendored map gives
    gen_debuglog_map.py --rbitcoin PATH       first copy the map at the node pin from the checkout at PATH
    gen_debuglog_map.py --rbitcoin PATH --check   also fail if the vendored map differs from the one at the pin

The map is `scripts/core-functional/debuglog_map.toml` of rbitcoin at the commit the launcher is pinned to, vendored
byte for byte as conformance/data/rbitcoin-<commit>/debuglog_map.toml; rbitcoin's own adapter applies it in the same
place (rbitcoin:scripts/core-functional/bitcoind:912-977, rbitcoin:docs/core-functional.md:290-300). The source is
read with `git show <commit>:<path>`: nothing is checked out, built or run there.

The patterns are Python's; the launcher compiles them with the `regex` crate. The two read the constructs the map
uses the same way. Anything where they differ (lookaround, backreferences, `\\Z`, possessive or atomic groups) stops
the generator, so that a rule never silently means something else.

Each rule gets the longest fixed text of its pattern beside it. The launcher looks for that first: the node logs some
thousand lines for a wallet that reads a large mempool, and 53 patterns tried on each took a quarter of a millisecond.

Read-only apart from its output files. Standard library only.
"""

import argparse
import hashlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import node_pin

ROOT = Path(__file__).resolve().parent.parent.parent
# The node's commit, from conformance/pins.toml.
PIN = node_pin.COMMIT
UPSTREAM = "scripts/core-functional/debuglog_map.toml"
DATA = ROOT / "conformance" / "data" / f"rbitcoin-{PIN[:9]}" / "debuglog_map.toml"
OUT = ROOT / "crates" / "rbw-launcher-conformance" / "src" / "debuglog_map.rs"

# Python's syntax that the `regex` crate reads differently or not at all.
UNPORTABLE = [
    (r"\(\?[=!]", "lookahead"),
    (r"\(\?<[=!]", "lookbehind"),
    (r"\(\?P=", "named backreference"),
    (r"\\[1-9]", "backreference"),
    (r"\\Z", "\\Z"),
    (r"\(\?>", "atomic group"),
    (r"[*+?}]\+", "possessive quantifier"),
]


def fail(message):
    print(f"gen_debuglog_map: {message}", file=sys.stderr)
    sys.exit(1)


def raw(text):
    """A Rust raw string literal holding `text`."""
    hashes = 0
    while f'"{"#" * hashes}' in text:
        hashes += 1
    fence = "#" * hashes
    return f'r{fence}"{text}"{fence}'


def fixed_text(pattern):
    """The longest text that is in every line the pattern is found in, or "": a run of plain characters outside every
    group, repetition and alternative."""
    # The parser of `re` itself (Python 3.11 and later, as tomllib is), so that nothing is read in another way than there.
    parsed = re._parser.parse(pattern)
    if parsed.state.flags & re.IGNORECASE:
        return ""
    runs = [""]
    for operation, argument in parsed:
        if operation is re._constants.LITERAL:
            runs[-1] += chr(argument)
        else:
            runs.append("")
    return max(runs, key=len)


def rules_of(content):
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        fail(f"{DATA}: {error}")
    if set(data) != {"rule"}:
        fail(f"{DATA}: expected only [[rule]] tables, found {sorted(data)}")
    rules = []
    for index, row in enumerate(data["rule"], start=1):
        if set(row) != {"match", "emit"}:
            fail(f"rule {index}: expected the keys match and emit, found {sorted(row)}")
        pattern, emit = row["match"], row["emit"]
        if not isinstance(pattern, str) or not isinstance(emit, list) or not emit:
            fail(f"rule {index}: match must be a string and emit a list of strings")
        if not all(isinstance(line, str) and line for line in emit):
            fail(f"rule {index}: every emitted line must be a non-empty string")
        try:
            groups = re.compile(pattern).groups
        except re.error as error:
            fail(f"rule {index}: {pattern!r} is no pattern: {error}")
        for check, name in UNPORTABLE:
            if re.search(check, pattern):
                fail(f"rule {index}: {pattern!r} uses a {name}, which the regex crate reads differently")
        for line in emit:
            for number in re.findall(r"\{(\d+)\}", line):
                if not 1 <= int(number) <= groups:
                    fail(f"rule {index}: {line!r} names group {number}, the pattern has {groups}")
        needs = fixed_text(pattern)
        if not needs:
            fail(f"rule {index}: {pattern!r} has no fixed text to look for first")
        rules.append((pattern, needs, emit))
    return rules


def render(content):
    digest = hashlib.sha256(content).hexdigest()
    rules = rules_of(content)
    out = [
        "//! rbitcoin's map from the node's log lines to the lines Core's functional tests look for in `debug.log`",
        "//! (`conformance/conformance-mode.toml` CM-020): `rbitcoin:scripts/core-functional/debuglog_map.toml` at the node",
        f"//! pin, vendored as `conformance/data/rbitcoin-{PIN[:9]}/debuglog_map.toml` (sha256 {digest[:16]}…).",
        "//!",
        "//! Generated by `conformance/tools/gen_debuglog_map.py`; do not edit.",
        "",
        "/// One rule: a pattern in Python's syntax, which the `regex` crate reads the same way for every construct the map",
        "/// uses (the generator refuses the others), and the lines it adds, with `{1}`, `{2}`, … for its groups.",
        "pub struct Rule {",
        "    /// Searched for anywhere in the line.",
        "    pub pattern: &'static str,",
        "    /// In every line the pattern is found in: what is looked for first, because it costs far less.",
        "    pub needs: &'static str,",
        "    /// Added after the line, in this order, when the pattern is found.",
        "    pub emit: &'static [&'static str],",
        "}",
        "",
        "/// The rules, in the map's order: every rule whose pattern is found adds its lines.",
        f"pub const RULES: [Rule; {len(rules)}] = [",
    ]
    for pattern, needs, emit in rules:
        out.append("    Rule {")
        out.append(f"        pattern: {raw(pattern)},")
        out.append(f"        needs: {raw(needs)},")
        # rustfmt's layout (max_width 100): on one line when it fits, else one element per line.
        one_line = f"        emit: &[{', '.join(raw(line) for line in emit)}],"
        if len(one_line) <= 100:
            out.append(one_line)
        else:
            out.append("        emit: &[")
            out.extend(f"            {raw(line)}," for line in emit)
            out.append("        ],")
        out.append("    },")
    out.append("];")
    return ("\n".join(out) + "\n").encode()


def upstream(checkout):
    try:
        return subprocess.run(
            ["git", "-C", str(checkout), "show", f"{PIN}:{UPSTREAM}"],
            check=True,
            capture_output=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        fail(f"cannot read {UPSTREAM} at {PIN[:9]} from {checkout}: {error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="change nothing; fail on a difference")
    parser.add_argument("--rbitcoin", type=Path, help="an rbitcoin checkout that has the pinned commit")
    args = parser.parse_args()

    if args.rbitcoin:
        pinned = upstream(args.rbitcoin)
        if args.check:
            if DATA.read_bytes() != pinned:
                fail(f"{DATA.relative_to(ROOT)} differs from {UPSTREAM} at {PIN[:9]}")
        else:
            DATA.write_bytes(pinned)
    content = DATA.read_bytes()
    generated = render(content)
    if args.check:
        if not OUT.is_file() or OUT.read_bytes() != generated:
            fail(f"{OUT.relative_to(ROOT)} is not what {DATA.relative_to(ROOT)} gives: run the generator")
        print(f"gen_debuglog_map: {len(rules_of(content))} rules, {OUT.relative_to(ROOT)} up to date")
        return
    OUT.write_bytes(generated)
    print(f"gen_debuglog_map: wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
