#!/usr/bin/env python3
"""The conf keys of `rbitcoin-node` at the pinned commit, and the check of the launcher's share of them.

    gen_node_keys.py --node PATH            write conformance/data/rbitcoin-<commit>/conf-keys.txt
    gen_node_keys.py --node PATH --check    fail if that file is not what the node's source gives
    gen_node_keys.py --check                check only what this repository holds (no node checkout)

The node has no machine-readable list of its flags or conf keys (upstream issue rbitcoin#2234), so the list
is read from its source: the top-level arms of `apply_kv` in `crates/rbitcoin-node/src/config.rs`, the one
function through which every conf key and every command line flag passes (spec/07-launcher.md section 4.1).
The source is read with `git show <commit>:<path>` from the checkout at PATH: nothing is checked out, built
or run there. The generator stops at anything it cannot fully describe (an arm with a guard, a pattern that
is not a string literal).

Beside the generated file lies the hand-kept overlay `launcher-keys.txt`: one line per key the launcher can
write into `rbw-node.conf`, with the key's type. `--check` without `--node` proves that the two files agree
with each other; it needs no network and no node checkout and runs in `tools/check.sh`. `--node PATH --check`
needs the node's source and runs in `conformance/differential/run-all.sh`. The launcher reads both files at
compile time (`crates/rbw-launcher-core/src/node_keys.rs`), and its tests prove that every key it can emit is
in both.

Read-only apart from its output file. Standard library only.
"""

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

import node_pin

ROOT = Path(__file__).resolve().parent.parent.parent
# The node's commit, from conformance/pins.toml.
PIN = node_pin.COMMIT
DATA = ROOT / "conformance" / "data" / f"rbitcoin-{PIN[:9]}"
KEYS = DATA / "conf-keys.txt"
OVERLAY = DATA / "launcher-keys.txt"
CONFIG_RS = "crates/rbitcoin-node/src/config.rs"
CLI_RS = "crates/rbitcoin-node/src/cli.rs"
# What `--version` prints (rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98).
VERSION_PRINT = 'concat!("rbitcoin-node ", env!("CARGO_PKG_VERSION"))'
# The types a key of the overlay may have (`KeyType` in node_keys.rs).
TYPES = (
    "bool", "int", "text", "secret", "path", "socketaddr", "socketaddrorpath", "endpoint", "listen", "permissionbind",
    "network",
)
# The table of every key in the specification, with who sets it in its last column (spec/08-gui.md section 4.2).
SPEC = ROOT / "spec" / "08-gui.md"
SPEC_ROW = re.compile(r"^\| (`[^|]*`) \|.*\|([^|]*)\|$")
KEY = re.compile(r"[a-z0-9_]+")
LITERAL = re.compile(r'"([^"\\]*)"')


def fail(message):
    print(f"gen_node_keys: {message}", file=sys.stderr)
    sys.exit(1)


def show(node, path):
    """The file at the pinned commit, as bytes."""
    done = subprocess.run(
        ["git", "-C", str(node), "show", f"{PIN}:{path}"], capture_output=True, check=False
    )
    if done.returncode != 0:
        fail(f"git show {PIN[:9]}:{path} in {node}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def arms(source):
    """The top-level arms of the `match` in `apply_kv`: (first line, last line, [[key, ...], ...])."""
    lines = source.split("\n")
    start = next((i for i, line in enumerate(lines) if "pub fn apply_kv(" in line), None)
    if start is None:
        fail(f"{CONFIG_RS}: no `pub fn apply_kv(`")
    head = next((i for i in range(start, len(lines)) if lines[i].strip().startswith("match ")), None)
    if head is None or not lines[head].rstrip().endswith("{"):
        fail(f"{CONFIG_RS}: no `match` after apply_kv")
    indent = len(lines[head]) - len(lines[head].lstrip())
    arm_indent = " " * (indent + 4)
    found, pattern, wildcard, i = [], None, False, head + 1
    while i < len(lines):
        line = lines[i]
        if line.startswith(" " * indent + "}") and len(line) - len(line.lstrip()) == indent:
            break
        at_arm = line.startswith(arm_indent) and not line.startswith(arm_indent + " ")
        text = line.strip()
        if pattern is None and at_arm and text.startswith('"'):
            pattern = ""
        if pattern is None and at_arm and text.startswith("_ =>"):
            if "ConfApply::Unknown" not in text:
                fail(f"{CONFIG_RS}:{i + 1}: the wildcard arm does not answer Unknown")
            wildcard = True
        elif pattern is None and at_arm and not text.startswith(("}", "//")):
            fail(f"{CONFIG_RS}:{i + 1}: an arm that is not a string pattern: {text}")
        if pattern is not None:
            before, arrow, _ = line.partition("=>")
            pattern += before
            if arrow:
                keys = LITERAL.findall(pattern)
                rest = LITERAL.sub("", pattern).replace("|", "").strip()
                if rest or not keys or not all(KEY.fullmatch(k) for k in keys):
                    fail(f"{CONFIG_RS}:{i + 1}: cannot read the arm's pattern: {pattern.strip()}")
                found.append(keys)
                pattern = None
        i += 1
    if pattern is not None or not wildcard or i == len(lines):
        fail(f"{CONFIG_RS}: the match in apply_kv did not end as expected")
    return start + 1, i + 1, found


def generate(node):
    """The text of conf-keys.txt from the node's source at the pin."""
    raw = show(node, CONFIG_RS)
    first, last, found = arms(raw.decode("utf-8"))
    keys = [key for arm in found for key in arm]
    if len(set(keys)) != len(keys):
        fail(f"{CONFIG_RS}: a key appears in two arms")
    cargo = show(node, "Cargo.toml").decode("utf-8")
    package = cargo.partition("[workspace.package]")[2].partition("\n[")[0]
    version = re.search(r'^version = "([0-9A-Za-z.+-]+)"$', package, re.M)
    if not version:
        fail("Cargo.toml: no version under [workspace.package]")
    if "version.workspace = true" not in show(node, "crates/rbitcoin-node/Cargo.toml").decode("utf-8"):
        fail("crates/rbitcoin-node/Cargo.toml does not take the workspace version")
    if VERSION_PRINT not in show(node, CLI_RS).decode("utf-8"):
        fail(f"{CLI_RS}: `--version` no longer prints {VERSION_PRINT}")
    head = [
        "# The conf keys of rbitcoin-node: every string in the top-level arms of `apply_kv`, one per line, sorted.",
        "# GENERATED by conformance/tools/gen_node_keys.py --node <rbitcoin checkout>. Do not edit.",
        f"# commit {PIN}",
        f"# version {version.group(1)}",
        f"# source {CONFIG_RS} lines {first}-{last} sha256 {hashlib.sha256(raw).hexdigest()}",
        f"# keys {len(keys)} arms {len(found)}",
    ]
    return "\n".join(head + sorted(keys)) + "\n"


def read_keys():
    """The committed key list and its header fields."""
    if not KEYS.is_file():
        fail(f"{KEYS.relative_to(ROOT)} is missing: run with --node")
    fields, keys = {}, []
    for line in KEYS.read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            name, _, value = line[2:].partition(" ")
            fields[name] = value
        elif line:
            keys.append(line)
    return fields, keys


def check_repository():
    """What can be checked without the node: the two files agree with themselves and with each other."""
    errors = []
    fields, keys = read_keys()
    rel = KEYS.relative_to(ROOT)
    if fields.get("commit") != PIN:
        errors.append(f"{rel}: commit is {fields.get('commit')}, the pin is {PIN}")
    if fields.get("version") != node_pin.VERSION:
        errors.append(f"{rel}: version is {fields.get('version')}, the pin is {node_pin.VERSION}")
    if fields.get("keys", "").split(" ")[0] != str(len(keys)):
        errors.append(f"{rel}: the header counts {fields.get('keys')!r}, the file has {len(keys)} keys")
    if keys != sorted(set(keys)) or not all(KEY.fullmatch(key) for key in keys):
        errors.append(f"{rel}: the keys are not sorted, unique and of [a-z0-9_]")
    rel = OVERLAY.relative_to(ROOT)
    seen = set()
    for number, line in enumerate(OVERLAY.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        cells = line.split()
        if len(cells) < 2 or cells[1] not in TYPES:
            errors.append(f"{rel}:{number}: expected `key type note`, type one of {', '.join(TYPES)}")
            continue
        if cells[0] in seen:
            errors.append(f"{rel}:{number}: {cells[0]} is listed twice")
        seen.add(cells[0])
        if cells[0] not in keys:
            errors.append(f"{rel}:{number}: {cells[0]} is not a conf key of rbitcoin-node at {PIN[:9]}")
    for key in ("alert_notify", "startup_notify"):
        if key in seen:
            errors.append(f"{rel}: {key} must never be written (spec/07-launcher.md LA-071)")
    errors += check_spec(keys, seen)
    return errors, len(keys), len(seen)


def check_spec(keys, written):
    """The table of spec/08-gui.md has every key, and its last column says who sets it: a Core option or -rbwnode-."""
    rel = SPEC.relative_to(ROOT)
    text = SPEC.read_text(encoding="utf-8")
    table = text.partition("### 4.2 Key table")[2].partition("\n### ")[0]
    errors, shown = [], {}
    for row in filter(None, map(SPEC_ROW.match, table.splitlines())):
        for key in re.findall(r"`([a-z0-9_]+)`", row[1]):
            shown[key] = row[2].strip().partition(":")[0]
    errors += [f"{rel}: the key {key} is not in the table of section 4.2" for key in keys if key not in shown]
    errors += [f"{rel}: {key} is no conf key of rbitcoin-node" for key in shown if key not in keys]
    own = {line.split()[0] for line in OVERLAY.read_text(encoding="utf-8").splitlines() if " -rbwnode-" in line}
    for key, how in shown.items():
        if (how in ("shown", "adv")) != (key in own):
            option = "an option" if key in own else "no option"
            errors.append(f"{rel}: {key} is marked {how!r}, and -rbwnode-{key} is {option}")
        if how == "Core" and key not in written and key != "no_listen":
            errors.append(f"{rel}: {key} is marked 'Core', and the launcher never writes it")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--node", type=Path, help="an rbitcoin checkout that holds the pinned commit")
    parser.add_argument("--check", action="store_true", help="compare, write nothing")
    args = parser.parse_args()
    if args.node is None and not args.check:
        parser.error("give --node PATH, --check, or both")
    if args.node is not None:
        text = generate(args.node)
        if not args.check:
            DATA.mkdir(parents=True, exist_ok=True)
            KEYS.write_text(text, encoding="utf-8")
        elif not KEYS.is_file() or KEYS.read_text(encoding="utf-8") != text:
            fail(f"{KEYS.relative_to(ROOT)} is not what the node's source at {PIN[:9]} gives: run without --check")
    errors, keys, written = check_repository()
    for error in errors:
        print(f"gen_node_keys: {error}", file=sys.stderr)
    if errors:
        sys.exit(1)
    verb = "checked" if args.check else "wrote"
    against = "against the node's source" if args.node is not None else "without the node's source"
    print(f"gen_node_keys: {verb} {keys} conf keys, {written} of them written by the launcher ({against})")


if __name__ == "__main__":
    main()
