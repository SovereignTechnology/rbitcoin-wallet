#!/usr/bin/env python3
"""Read every option `bitcoind` registers from Bitcoin Core's source at the pinned tag.

    gen_core_options.py --core PATH [--check]

Parses the `AddArg`, `AddHiddenArgs` and `hidden_args` statements of the functions that set up bitcoind's
options and writes conformance/data/core-32.1/options.json: one entry per registration, in source order, with
the option's name, its value placeholder (null where Core builds it at run time), flags, category, whether it is hidden, the file and line, and the
preprocessor or `if` condition it sits under. `release` says whether the entry is registered in the Linux
release binary, given the build facts in RELEASE_DEFINES below; the visible ones among them are checked
against the binary's own `-help-debug` text by check_core_options.py.

The help TEXT is not taken from here: most of it is built at run time. The recorded `-help-debug` output is
the source for that (conformance/data/core-32.1/texts/).

`--check` compares with the committed file and writes nothing. Read-only apart from its output file.
Standard library only.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory as inv  # noqa: E402  (for the pins)

OUT = inv.CONFORMANCE / "data" / "core-32.1" / "options.json"

# (file, first line, last line or None): the functions bitcoind calls to register options.
#   SetupHelpOptions            core:src/common/args.cpp
#   SetupServerArgs             core:src/init.cpp (calls the three below)
#   AddLoggingArgs              core:src/init/common.cpp
#   SetupChainParamsBaseOptions core:src/chainparamsbase.cpp
#   WalletInit::AddWalletOptions core:src/wallet/init.cpp (the release is built with the wallet;
#                               core:src/dummywallet.cpp is the list used without it and is not read)
SOURCES = [
    "src/common/args.cpp",
    "src/init.cpp",
    "src/init/common.cpp",
    "src/chainparamsbase.cpp",
    "src/wallet/init.cpp",
]

# What is true in the Linux x86_64 release build. A condition not listed here stops the generator.
RELEASE_DEFINES = {
    "WIN32": False,
    "ENABLE_ZMQ": True,
    "HAVE_SYSTEM": True,
    "HAVE_SOCKADDR_UN": True,
    "HAVE_DECL_FORK": True,
    "ENABLE_EMBEDDED_ASMAP": True,
    "ENABLE_EXTERNAL_SIGNER": True,
    "USE_SYSCALL_SANDBOX": False,
    # `if (can_listen_ipc)`: false for bitcoind (core:src/init.cpp:751-753, core:src/interfaces/init.h:49).
    "can_listen_ipc": False,
}

STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
CALL = re.compile(r"\b\w+\s*(?:\.|->)\s*AddArg\s*\(")


def strip_comment(line):
    """The line without a trailing // comment (quotes respected)."""
    in_string, i = False, 0
    while i < len(line):
        c = line[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def balanced_args(text, start):
    """Top-level arguments of the call whose opening parenthesis is at text[start - 1]; and the end offset."""
    args, depth, in_string, current, i = [], 0, False, [], start
    while i < len(text):
        c = text[i]
        if in_string:
            current.append(c)
            if c == "\\":
                i += 1
                current.append(text[i])
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
            current.append(c)
        elif c in "([{":
            depth += 1
            current.append(c)
        elif c in ")]}":
            if depth == 0:
                args.append("".join(current).strip())
                return args, i
            depth -= 1
            current.append(c)
        elif c == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(c)
        i += 1
    raise SystemExit("unbalanced call")


def split_name(literal):
    """`-name=<placeholder>` -> (`-name`, `=<placeholder>`)."""
    name, sep, rest = literal.partition("=")
    return name, sep + rest


def eval_condition(stack):
    """Whether every condition on the stack holds in the release build."""
    for name, wanted in stack:
        if name not in RELEASE_DEFINES:
            raise SystemExit(f"condition {name!r} is not in RELEASE_DEFINES")
        if RELEASE_DEFINES[name] != wanted:
            return False
    return True


def render_condition(stack):
    return " && ".join(name if wanted else f"!{name}" for name, wanted in stack) or None


def parse_file(core, rel):
    """Registrations in one file, in source order."""
    lines = (core / rel).read_text(encoding="utf-8").split("\n")
    text_lines = [strip_comment(line) for line in lines]
    entries = []
    pp_stack = []  # (name, wanted) per open #if
    if_stack = []  # (name, brace depth at which the block opened)
    depth = 0
    hidden_block = False  # inside `std::vector<std::string> hidden_args = { ... };`
    offsets, pos = [], 0
    for line in text_lines:
        offsets.append(pos)
        pos += len(line) + 1
    joined = "\n".join(text_lines)

    def add(literal, flags, category, hidden, line_no):
        name, param = split_name(literal)
        stack = pp_stack + [(n, True) for n, _ in if_stack]
        entries.append({
            "name": name,
            "param": param,
            "flags": flags,
            "category": category,
            "hidden": hidden,
            "file": rel,
            "line": line_no,
            "condition": render_condition(stack),
            "release": eval_condition(stack),
        })

    skip_until = -1
    for idx, line in enumerate(text_lines):
        stripped = line.strip()
        directive = re.match(r"#\s*(if|ifdef|ifndef|else|endif|elif)\b\s*(.*)", stripped)
        if directive:
            kind, rest = directive.group(1), directive.group(2).strip()
            if kind == "ifdef":
                pp_stack.append((rest, True))
            elif kind == "ifndef":
                pp_stack.append((rest, False))
            elif kind == "if":
                m = re.fullmatch(r"(!?)\s*(?:defined\s*\(?\s*)?(\w+)\s*\)?", rest)
                if not m:
                    raise SystemExit(f"{rel}:{idx + 1}: cannot read the condition {rest!r}")
                pp_stack.append((m.group(2), m.group(1) != "!"))
            elif kind == "else":
                name, wanted = pp_stack.pop()
                pp_stack.append((name, not wanted))
            elif kind == "elif":
                raise SystemExit(f"{rel}:{idx + 1}: #elif is not handled")
            else:
                pp_stack.pop()
            continue
        if idx <= skip_until:
            depth += line.count("{") - line.count("}")
            continue
        guard = re.match(r"if\s*\(\s*(\w+)\s*\)\s*\{\s*$", stripped)
        if guard and re.search(r"AddArg|hidden_args", "\n".join(text_lines[idx + 1: idx + 4])):
            if_stack.append((guard.group(1), depth))
        if re.search(r"std::vector<std::string>\s+hidden_args\s*=\s*\{", line):
            hidden_block = True
        if hidden_block:
            for literal in STRING.findall(line.split("=", 1)[1] if "hidden_args" in line else line):
                add(literal, ["ALLOW_ANY"], "HIDDEN", True, idx + 1)
            if "};" in line:
                hidden_block = False
        else:
            emplace = re.search(r'hidden_args\.emplace_back\(\s*"((?:[^"\\]|\\.)*)"\s*\)', line)
            if emplace:
                add(emplace.group(1), ["ALLOW_ANY"], "HIDDEN", True, idx + 1)
            inline = re.search(r"AddHiddenArgs\(\s*\{", line)
            if inline:
                args, end = balanced_args(joined, offsets[idx] + inline.end())
                for arg in args:
                    literal = STRING.fullmatch(arg)
                    if not literal:
                        raise SystemExit(f"{rel}:{idx + 1}: a hidden name that is not a string literal")
                    add(literal.group(1), ["ALLOW_ANY"], "HIDDEN", True, idx + 1)
            call = CALL.search(line)
            if call and "ArgsManager::AddArg" not in line:
                args, end = balanced_args(joined, offsets[idx] + call.end())
                if len(args) != 4:
                    raise SystemExit(f"{rel}:{idx + 1}: AddArg with {len(args)} arguments")
                literal = STRING.match(args[0])
                if not literal or not literal.group(1).startswith("-"):
                    raise SystemExit(f"{rel}:{idx + 1}: the option name does not start with a string literal")
                # `"-proxy=" + proxy_doc_for_value + "[=<network>]"`: the name is fixed, the placeholder is
                # built at run time and is read from the binary's help text instead.
                computed = literal.end() != len(args[0])
                if computed and not literal.group(1).endswith("="):
                    raise SystemExit(f"{rel}:{idx + 1}: a computed option name")
                flags = [f.strip().removeprefix("ArgsManager::") for f in args[2].split("|")]
                if not all(re.fullmatch(r"[A-Z_]+", f) for f in flags):
                    raise SystemExit(f"{rel}:{idx + 1}: cannot read the flags {args[2]!r}")
                category = re.fullmatch(r"OptionsCategory::([A-Z_]+)", args[3])
                if not category:
                    raise SystemExit(f"{rel}:{idx + 1}: cannot read the category {args[3]!r}")
                add(literal.group(1), flags, category.group(1), category.group(1) == "HIDDEN", idx + 1)
                if computed:
                    entries[-1]["param"] = None
                # A call can span lines; do not look for another registration inside it.
                skip_until = joined.count("\n", 0, end)
        depth += line.count("{") - line.count("}")
        while if_stack and depth <= if_stack[-1][1]:
            if_stack.pop()
    if pp_stack:
        raise SystemExit(f"{rel}: unbalanced preprocessor conditions")
    return entries


def build(core):
    entries = []
    for rel in SOURCES:
        entries += parse_file(core, rel)
    registered = [e for e in entries if e["release"]]
    names = [e["name"] for e in registered]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise SystemExit(f"registered twice in the release build: {duplicates}")
    return {
        "core_commit": inv.load_toml(inv.PINS)["tree"]["v32_1"]["commit"],
        "sources": SOURCES,
        "release_defines": RELEASE_DEFINES,
        "options": entries,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--core", required=True, type=Path, help="a Bitcoin Core checkout at the pinned v32.1 commit")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    want = inv.load_toml(inv.PINS)["tree"]["v32_1"]["commit"]
    head = subprocess.run(["git", "-C", str(args.core), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != want:
        print(f"{args.core} is at {head or 'no commit'}, the pin is {want}", file=sys.stderr)
        return 2
    data = build(args.core)
    text = json.dumps(data, indent=1) + "\n"
    options = data["options"]
    registered = [o for o in options if o["release"]]
    print(f"{len(options)} registrations in source; in the release build {len(registered)}:"
          f" {sum(not o['hidden'] for o in registered)} visible, {sum(o['hidden'] for o in registered)} hidden")
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT} is stale: run gen_core_options.py --core PATH", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
