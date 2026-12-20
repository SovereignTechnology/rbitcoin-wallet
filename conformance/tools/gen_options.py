#!/usr/bin/env python3
"""Generate the launcher's option table: every option `bitcoind` 32.1 registers, and what we do with it.

    python3 conformance/tools/gen_options.py            write the outputs
    python3 conformance/tools/gen_options.py --check    fail if a committed output is stale

Inputs (the table carries the sha256 of each):
  conformance/data/core-32.1/options.json                 what Core registers in the release build: name,
                                                          placeholder, flags, category, source line
                                                          (written by gen_core_options.py from Core's source)
  conformance/data/core-32.1/texts/bitcoind-help-debug.txt  stdout of the release binary's `bitcoind -help-debug`
  conformance/data/core-32.1/texts/bitcoind-help.txt        stdout of its `bitcoind -help`
  spec/07-options-overlay.toml                            owner, disposition, default, mapping, refusal reason
                                                          of each option (hand-kept)
Read and compared, but not hashed, because it changes for many other reasons:
  spec/07-launcher.md section 3                           the owner and disposition cells of its tables

Outputs (deterministic):
  spec/07-options.toml                                    the merged table, for people and tools
  crates/rbw-launcher-core/src/options_gen.rs             the same as Rust data

Where each fact comes from, and what proves it:

  option set, flags, category   options.json. Proved equal to the overlay's rows and, for the visible options,
                                to the names the binary prints under each heading.
  registration string           name and placeholder of options.json; where that has no placeholder (the name is
                                built by an expression in Core's source) the one the binary prints.
  help text                     the binary's `-help-debug` text. An option's lines are joined back into the one
                                paragraph Core registers, and that is accepted only if Core's own formatting of
                                it (`HelpMessageOpt` over `FormatParagraph`, ported below) gives the recorded
                                lines again. Both recorded texts are then rebuilt whole from the table, heading
                                by heading, and must come out byte for byte.
  owner, disposition, ...       the overlay. Owner and disposition are also compared with spec/07 section 3.

The generator stops at the first thing it cannot fully describe. It never guesses. Standard library only.
"""
import hashlib
import json
import os
import re
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
OPTIONS_JSON = "conformance/data/core-32.1/options.json"
HELP_DEBUG = "conformance/data/core-32.1/texts/bitcoind-help-debug.txt"
HELP = "conformance/data/core-32.1/texts/bitcoind-help.txt"
OVERLAY = "spec/07-options-overlay.toml"
SPEC = "spec/07-launcher.md"
INPUTS = [OPTIONS_JSON, HELP_DEBUG, HELP, OVERLAY]
OUT_TOML = "spec/07-options.toml"
OUT_RUST = "crates/rbw-launcher-core/src/options_gen.rs"

# OptionsCategory in the order of Core's enum (core:src/common/args.h:53), which is the order of the help:
# options.json name -> (Rust variant, heading of core:src/common/args.cpp:739, printed only with -help-debug)
CATEGORIES = {
    "OPTIONS": ("Options", "Options:", False),
    "CONNECTION": ("Connection", "Connection options:", False),
    "WALLET": ("Wallet", "Wallet options:", False),
    "WALLET_DEBUG_TEST": ("WalletDebugTest", "Wallet debugging/testing options:", True),
    "ZMQ": ("Zmq", "ZeroMQ notification options:", False),
    "DEBUG_TEST": ("DebugTest", "Debugging/Testing options:", False),
    "CHAINPARAMS": ("Chainparams", "Chain selection options:", False),
    "NODE_RELAY": ("NodeRelay", "Node relay options:", False),
    "BLOCK_CREATION": ("BlockCreation", "Block creation options:", False),
    "RPC": ("Rpc", "RPC server options:", False),
    "HIDDEN": ("Hidden", None, False),
}
FLAGS = ["ALLOW_ANY", "DISALLOW_NEGATION", "DISALLOW_ELISION", "DEBUG_ONLY", "NETWORK_ONLY", "SENSITIVE"]
OWNERS = {"launcher": "Launcher", "edge": "Edge", "node": "Node", "walletd": "Walletd", "gui": "Gui",
          "launcher+walletd": "LauncherWalletd", "launcher+edge": "LauncherEdge", "node+walletd": "NodeWalletd"}
DISPOSITIONS = {"mapped": "Mapped", "emulated": "Emulated", "refused": "Refused",
                "accepted-no-effect": "AcceptedNoEffect"}
CONVERSIONS = {"bool": "Bool", "not": "NotBool", "int": "Int", "str": "Str", "chain": "Chain", "fn": "Function"}
# spec/07 section 3 cells -> overlay values
SPEC_OWNERS = {"launcher": "launcher", "node": "node", "walletd": "walletd", "edge": "edge", "edge (later)": "edge",
               "launcher + walletd": "launcher+walletd", "launcher + edge": "launcher+edge",
               "node + walletd": "node+walletd", "GUI only": "gui"}
SPEC_DISPOSITIONS = {"mapped": "mapped", "emulated": "emulated", "refused": "refused",
                     "accepted-no-effect": "accepted-no-effect", "warned": "accepted-no-effect",
                     "mapped / refused": "mapped"}
OVERLAY_KEYS = {"owner", "disposition", "requirement", "default", "default_varies", "default_amount", "reason", "silent", "mapping",
                "conversion", "node_key", "refused_when", "function", "warning", "registered", "note", "node_does",
                "node_follows"}
# What `bitcoind -help` prints before the option list (core:src/bitcoind.cpp:141-158), for the release binary.
USAGE_HEAD = (
    "Bitcoin Core daemon version v32.1.0 bitcoind\n"
    "\n"
    "The Bitcoin Core daemon (bitcoind) is a headless program that connects to the Bitcoin network to validate"
    " and relay transactions and blocks, as well as relaying addresses.\n\n"
    "It provides the backbone of the Bitcoin network and its RPC, REST and ZMQ services can provide various"
    " transaction, block and address-related services.\n\n"
    "There is an optional wallet component which provides transaction services.\n\n"
    "It can be used in a headless environment or as part of a server setup.\n"
    "\n"
    "Usage: bitcoind [options]\n"
    "\n")
EXPECTED_OPTIONS = 197


class Fail(Exception):
    pass


def fail(msg):
    raise Fail(msg)


def read(rel):
    with open(os.path.join(ROOT, rel), "rb") as f:
        return f.read()


# ------------------------------------------------------------------------------------- Core's help format
def format_paragraph(text, width, indent):
    """Port of FormatParagraph (core:src/util/strencodings.cpp:201)."""
    out = []
    ptr = 0
    indented = 0
    while ptr < len(text):
        lineend = text.find("\n", ptr)
        if lineend == -1:
            lineend = len(text)
        rem_width = width - indented
        if lineend - ptr <= rem_width:
            out.append(text[ptr:lineend + 1])
            ptr = lineend + 1
            indented = 0
            continue
        limit = min(ptr + rem_width, len(text) - 1)
        finalspace = max(text.rfind(" ", 0, limit + 1), text.rfind("\n", 0, limit + 1))
        if finalspace < ptr:
            # No place to break; just include the entire word and move on
            ahead = [i for i in (text.find(" ", ptr), text.find("\n", ptr)) if i != -1]
            if not ahead:
                out.append(text[ptr:])
                break
            finalspace = min(ahead)
        out.append(text[ptr:finalspace] + "\n")
        if text[finalspace] == "\n":
            indented = 0
        elif indent:
            out.append(" " * indent)
            indented = indent
        ptr = finalspace + 1
    return "".join(out)


def help_message_opt(option, message):
    """Port of HelpMessageOpt (core:src/common/args.cpp:827) for an option that is not a sub-option."""
    return "  " + option + "\n" + " " * 7 + format_paragraph(message, 79 - 7, 7) + "\n\n"


def parse_help(rel):
    """The recorded help text as {option name: (placeholder, paragraph, heading)}."""
    text = read(rel).decode("ascii")
    if not text.startswith(USAGE_HEAD):
        fail(f"{rel}: the text before the option list is not the one bitcoind 32.1 prints")
    headings = {heading for _, heading, _ in CATEGORIES.values() if heading}
    found = {}
    heading = None
    blocks = text[len(USAGE_HEAD):].split("\n\n")
    if blocks[-1] != "":
        fail(f"{rel}: does not end with an empty line")
    for block in blocks[:-1]:
        if block in headings:
            heading = block
            continue
        lines = block.split("\n")
        m = re.fullmatch(r"  (-[a-z0-9?-]+)(.*)", lines[0])
        if not m or heading is None or len(lines) < 2:
            fail(f"{rel}: cannot read the block starting {lines[0]!r}")
        for line in lines[1:]:
            if not line.startswith(" " * 7) or line.startswith(" " * 8):
                fail(f"{rel}: {m.group(1)}: a help line is not indented by exactly 7: {line!r}")
        # A line break of FormatParagraph replaces one space and is followed by the indent.
        paragraph = " ".join(line[7:] for line in lines[1:])
        if help_message_opt(m.group(1) + m.group(2), paragraph) != block + "\n\n":
            fail(f"{rel}: {m.group(1)}: Core's formatting of the joined help text does not give the recorded lines")
        if m.group(1) in found:
            fail(f"{rel}: {m.group(1)} is printed twice")
        found[m.group(1)] = (m.group(2), paragraph, heading)
    return found


def render_help(rows, debug):
    """What Core prints for the registered options: GetHelpMessage (core:src/common/args.cpp:720)."""
    out = [USAGE_HEAD]
    for category, (_, heading, debug_heading) in CATEGORIES.items():
        members = sorted((r for r in rows if r["category"] == category), key=lambda r: r["name"].encode())
        if not members or heading is None:
            continue
        if debug or not debug_heading:
            out.append(heading + "\n\n")
        for row in members:
            if debug or "DEBUG_ONLY" not in row["flags"]:
                out.append(help_message_opt(row["registration"], row["help"]))
    return "".join(out)


# ----------------------------------------------------------------------------------------------- the spec
def spec_cells():
    """{option name: (owner cell, disposition cell)} of the tables in spec/07 section 3."""
    text = read(SPEC).decode("utf-8")
    section = text[text.index("## 3. Every option"):text.index("## 4. The node side")]
    cells = {}
    for line in section.splitlines():
        if not line.startswith("| `-"):
            continue
        parts = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
        for name in re.findall(r"`(-[a-z0-9?-]+)", parts[0]):
            if name in cells:
                fail(f"{SPEC}: {name} has two rows in section 3")
            cells[name] = (parts[2], parts[3])
    return cells


# -------------------------------------------------------------------------------------------- the overlay
def check_overlay_row(name, row, flags):
    where = f"{OVERLAY}: {name}"
    unknown = set(row) - OVERLAY_KEYS
    if unknown:
        fail(f"{where}: unknown keys {sorted(unknown)}")
    if row.get("owner") not in OWNERS:
        fail(f"{where}: owner {row.get('owner')!r}")
    disposition = row.get("disposition")
    if disposition not in DISPOSITIONS:
        fail(f"{where}: disposition {disposition!r}")
    if not re.fullmatch(r"LA-\d{3}", row.get("requirement", "")):
        fail(f"{where}: requirement {row.get('requirement')!r}")
    default = row.get("default")
    if default is not None and not isinstance(default, (bool, int, str)):
        fail(f"{where}: default must be a boolean, an integer or a string")
    given = [key for key in ("default", "default_amount") if key in row] + (["default_varies"] if row.get("default_varies") else [])
    if len(given) > 1:
        fail(f"{where}: default, default_varies and default_amount exclude each other")
    amount = row.get("default_amount")
    if amount is not None and (isinstance(amount, bool) or not isinstance(amount, int) or not 0 <= amount < 10**8):
        fail(f"{where}: default_amount is an amount in satoshis below 1 BTC")
    allowed = {
        "emulated": set(),
        "refused": {"default", "default_varies", "default_amount", "reason"},
        "accepted-no-effect": {"default", "default_varies", "reason", "silent", "node_does", "node_follows"},
        "mapped": {"default", "default_varies", "mapping", "conversion", "node_key", "refused_when", "function",
                   "warning"},
    }[disposition] | {"owner", "disposition", "requirement", "note"}
    if set(row) - allowed:
        fail(f"{where}: keys {sorted(set(row) - allowed)} do not belong to a row that is {disposition}")
    if disposition == "refused" and not row.get("reason"):
        fail(f"{where}: a refused row needs a reason")
    if disposition == "mapped":
        if not row.get("mapping") or row.get("conversion") not in CONVERSIONS:
            fail(f"{where}: a mapped row needs a mapping id and a conversion")
        if row["conversion"] != "fn" and not re.fullmatch(r"[a-z0-9_]+", row.get("node_key", "")):
            fail(f"{where}: conversion {row['conversion']} needs a node_key")
        if row["conversion"] != "fn" and ("refused_when" in row or "function" in row):
            fail(f"{where}: refused_when and function belong to a conversion that is `fn`")
        if row["conversion"] == "fn" and not re.fullmatch(r"[a-z0-9]+", row["mapping"]):
            fail(f"{where}: the id of a `fn` mapping names a Rust function: lower-case letters and digits")
        kinds = {"bool": bool, "not": bool, "int": int}
        if row["conversion"] in kinds and type(default) is not kinds[row["conversion"]]:
            fail(f"{where}: conversion {row['conversion']} needs a default of that type")
    if "node_does" in row and (type(row["node_does"]) is not bool or type(default) is not bool
                               or row["node_does"] == default):
        fail(f"{where}: node_does is a boolean other than the boolean default")
    if "node_follows" in row and (type(default) is not bool or "node_does" in row
                                  or not re.fullmatch(r"-[a-z0-9]+", str(row["node_follows"]))):
        fail(f"{where}: node_follows names an option, on a row with a boolean default and no node_does")
    for key in ("reason", "warning"):
        if "\n" in row.get(key, "") or not row.get(key, "x").isascii():
            fail(f"{where}: {key} must be one line of ASCII")
    if "SENSITIVE" in flags and disposition in ("refused", "accepted-no-effect"):
        fail(f"{where}: a SENSITIVE option cannot be refused or warned about: the text would name its value")


def build():
    data = json.loads(read(OPTIONS_JSON))
    core = [o for o in data["options"] if o["release"]]
    names = [o["name"] for o in core]
    if len(names) != EXPECTED_OPTIONS or len(set(names)) != len(names):
        fail(f"{OPTIONS_JSON}: {len(names)} options in the release build, {len(set(names))} distinct;"
             f" expected {EXPECTED_OPTIONS}")
    overlay = tomllib.loads(read(OVERLAY).decode("utf-8"))
    printed = parse_help(HELP_DEBUG)
    cells = spec_cells()

    not_registered = {name for name, row in overlay.items() if row.get("registered") is False}
    for name in sorted(not_registered & set(names)):
        fail(f"{OVERLAY}: {name} is marked as not registered, but the release build registers it")
    for name in sorted(set(overlay) - set(names) - not_registered):
        fail(f"{OVERLAY}: {name} has a row, but bitcoind does not register it in the release build")
    for name in names:
        if name not in overlay:
            fail(f"{OVERLAY}: {name} is registered by bitcoind and has no row")
    for name in sorted(set(cells) - set(overlay)):
        fail(f"{SPEC}: {name} has a row in section 3 and none in the overlay")

    rows = []
    for option in core:
        name = option["name"]
        for flag in option["flags"]:
            if flag not in FLAGS:
                fail(f"{OPTIONS_JSON}: {name}: unknown flag {flag}")
        if option["category"] not in CATEGORIES or option["hidden"] != (option["category"] == "HIDDEN"):
            fail(f"{OPTIONS_JSON}: {name}: category {option['category']} with hidden={option['hidden']}")
        param, text = option["param"], ""
        if option["hidden"]:
            if name in printed or param is None:
                fail(f"{name}: a hidden option that is printed, or that has no placeholder in {OPTIONS_JSON}")
        else:
            if name not in printed:
                fail(f"{HELP_DEBUG}: {name} is visible in Core's source and not printed by the binary")
            printed_param, text, heading = printed[name]
            if param is None:
                param = printed_param  # the name is built by an expression in Core's source
            if param != printed_param:
                fail(f"{name}: placeholder {param!r} in {OPTIONS_JSON}, {printed_param!r} printed")
            if heading != CATEGORIES[option["category"]][1]:
                fail(f"{name}: category {option['category']}, but printed under {heading!r}")
        over = overlay[name]
        check_overlay_row(name, over, option["flags"])
        if name not in cells:
            fail(f"{SPEC}: {name} has no row in section 3")
        owner_cell, disposition_cell = cells[name]
        if SPEC_OWNERS.get(owner_cell) != over["owner"]:
            fail(f"{name}: owner {over['owner']!r} in the overlay, {owner_cell!r} in {SPEC}")
        if SPEC_DISPOSITIONS.get(disposition_cell) != over["disposition"]:
            fail(f"{name}: disposition {over['disposition']!r} in the overlay, {disposition_cell!r} in {SPEC}")
        if (disposition_cell == "mapped / refused") != ("refused_when" in over):
            fail(f"{name}: refused_when must be given exactly when {SPEC} says `mapped / refused`")
        rows.append({
            "name": name, "registration": name + param, "flags": option["flags"], "category": option["category"],
            "hidden": option["hidden"], "core": f"{option['file']}:{option['line']}", "help": text, **over,
        })
    for name in sorted(set(printed) - set(names)):
        fail(f"{HELP_DEBUG}: {name} is printed by the binary and not registered in Core's source")
    defaults = {row["name"]: row.get("default") for row in rows}
    for row in rows:
        if "node_follows" in row and type(defaults.get(row["node_follows"])) is not bool:
            fail(f"{OVERLAY}: {row['name']}: node_follows names no option with a boolean default")

    if render_help(rows, True) != read(HELP_DEBUG).decode("ascii"):
        fail(f"{HELP_DEBUG}: the table does not rebuild the recorded text")
    if render_help(rows, False) != read(HELP).decode("ascii"):
        fail(f"{HELP}: the table does not rebuild the recorded text")

    hashes = [(rel, hashlib.sha256(read(rel)).hexdigest()) for rel in INPUTS]
    extra = [(name, overlay[name]) for name in sorted(not_registered)]
    return {OUT_TOML: render_toml(rows, extra, hashes), OUT_RUST: render_rust(rows, hashes)}, rows


# ------------------------------------------------------------------------------------------------- output
def quoted(text):
    """A string literal that is both TOML and Rust: one line, ASCII only."""
    out = ['"']
    for ch in text:
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 0x20 <= ord(ch) < 0x7f:
            out.append(ch)
        else:
            fail(f"cannot write {text!r}: only printable ASCII is expected in the table")
    out.append('"')
    return "".join(out)


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(quoted(v) for v in value) + "]"
    return quoted(value)


def render_toml(rows, extra, hashes):
    out = [
        "# GENERATED by conformance/tools/gen_options.py. Do not edit: edit spec/07-options-overlay.toml (or the",
        "# generator, or its recorded inputs) and run it again; `gen_options.py --check` fails when this file is",
        "# stale. Every option `bitcoind` 32.1 registers in the release build, in the order Core registers them:",
        "# what Core says of it (registration, flags, category, hidden, core = file:line of the AddArg call, help",
        "# = the paragraph the release binary prints) and what we do with it (the overlay's keys, explained there).",
        "",
        "[inputs]",
    ]
    out += [f"{quoted(rel)} = {quoted(digest)}" for rel, digest in hashes]
    keys = ["registration", "flags", "category", "hidden", "core", "help", "owner", "disposition", "requirement",
            "default", "default_varies", "default_amount", "reason", "node_does", "node_follows", "silent", "mapping",
            "conversion",
            "node_key",
            "refused_when", "function", "warning", "note"]
    for row in rows:
        out += ["", f"[options.{quoted(row['name'])}]"]
        out += [f"{key} = {toml_value(row[key])}" for key in keys if key in row]
    for name, row in extra:
        out += ["", f"[not_registered.{quoted(name)}]"]
        out += [f"{key} = {toml_value(row[key])}" for key in keys if key in row]
    return "\n".join(out) + "\n"


def rust_default(row):
    default = row.get("default")
    if row.get("default_varies"):
        return "CoreDefault::Varies"
    if "default_amount" in row:
        return f"CoreDefault::Amount({row['default_amount']})"
    if default is None:
        return "CoreDefault::Unset"
    if isinstance(default, bool):
        return f"CoreDefault::Bool({'true' if default else 'false'})"
    if isinstance(default, int):
        if not -2**63 <= default < 2**63:
            fail(f"{row['name']}: default {default} does not fit Core's int64_t")
        return f"CoreDefault::Int({default})"
    return f"CoreDefault::Str({quoted(default)})"


def render_rust(rows, hashes):
    out = [
        "// GENERATED by conformance/tools/gen_options.py. Do not edit: edit spec/07-options-overlay.toml (or the",
        "// generator, or its recorded inputs) and run it again. `gen_options.py --check` fails when this file is",
        "// stale, and tests/options.rs fails when an input no longer has the hash recorded below.",
        "//",
        "// Not formatted by rustfmt (`#[rustfmt::skip]` on the `mod` line in lib.rs): one option per block and one",
        "// help text per line keep the diff of a regeneration readable.",
        "",
        "use rbw_args::{ArgsManager, OptionsCategory};",
        "",
        "use crate::options::{Conversion, CoreDefault, Disposition, Mapping, OptionRow, Owner};",
        "",
        "/// sha256 of each generator input, by path from the repository root.",
        "pub(crate) const INPUTS: &[(&str, &str)] = &[",
    ]
    out += [f"    ({quoted(rel)}, {quoted(digest)})," for rel, digest in hashes]
    out += ["];", "",
            "/// Every option `bitcoind` 32.1 registers in the release build, in the order Core registers them.",
            f"pub(crate) static OPTIONS: [OptionRow; {len(rows)}] = ["]
    for row in rows:
        flags = " | ".join(f"ArgsManager::{flag}" for flag in row["flags"])
        mapping = "None"
        node_does = f"Some({toml_value(row['node_does'])})" if "node_does" in row else "None"
        node_follows = f"Some({quoted(row['node_follows'])})" if "node_follows" in row else "None"
        if "mapping" in row:
            mapping = (f"Some(Mapping {{ id: {quoted(row['mapping'])}, conversion: Conversion::"
                       f"{CONVERSIONS[row['conversion']]}, node_key: {quoted(row.get('node_key', ''))} }})")
        out += [
            "    OptionRow {",
            f"        name: {quoted(row['name'])},",
            f"        registration: {quoted(row['registration'])},",
            f"        flags: {flags},",
            f"        category: OptionsCategory::{CATEGORIES[row['category']][0]},",
            f"        hidden: {toml_value(row['hidden'])},",
            f"        help: {quoted(row['help'])},",
            f"        core: {quoted(row['core'])},",
            f"        owner: Owner::{OWNERS[row['owner']]},",
            f"        disposition: Disposition::{DISPOSITIONS[row['disposition']]},",
            f"        requirement: {quoted(row['requirement'])},",
            f"        default: {rust_default(row)},",
            f"        mapping: {mapping},",
            f"        reason: {quoted(row.get('reason', ''))},",
            f"        warning: {quoted(row.get('warning', ''))},",
            f"        silent: {toml_value(row.get('silent', False))},",
            f"        node_does: {node_does},",
            f"        node_follows: {node_follows},",
            "    },",
        ]
    out += ["];", ""]
    return "\n".join(out)


def main(argv):
    flags = set(argv[1:])
    if flags - {"--check"}:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        outputs, rows = build()
    except (Fail, OSError, KeyError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    stale = []
    for rel, text in outputs.items():
        path = os.path.join(ROOT, rel)
        data = text.encode("ascii")
        if "--check" in flags:
            if not os.path.exists(path) or open(path, "rb").read() != data:
                stale.append(rel)
        else:
            with open(path, "wb") as f:
                f.write(data)
    if stale:
        print("ERROR stale, run the generator again: " + ", ".join(stale), file=sys.stderr)
        return 1
    count = {}
    for row in rows:
        count[row["disposition"]] = count.get(row["disposition"], 0) + 1
    functions = sum(1 for row in rows if row.get("conversion") == "fn")
    verb = "checked" if "--check" in flags else "wrote"
    print(f"{verb} {len(rows)} options ({sum(not r['hidden'] for r in rows)} visible): "
          + ", ".join(f"{k}={v}" for k, v in sorted(count.items()))
          + f"; {count.get('mapped', 0) - functions} mappings are data, {functions} are functions")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
