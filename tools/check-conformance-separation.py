#!/usr/bin/env python3
"""Proves that the release binaries hold no conformance behaviour (spec/07-launcher.md LA-140, decision D14 of
docs/m0-plan.md; the strings check of probe:no-conformance-in-release). tools/check-deps.sh is the other half:
the conformance crates are in no release binary's dependency tree.

1. The binaries, as `cargo build --bins` left them in DIR: the product's rbw-launcher, rbw-edge, rbw-util,
   rbw-chain and rbw-walletd contain none of the markers below, and each conformance binary contains its own, so that the check is known to see them.
   A marker is a string only a conformance crate has: its crate name, which every one of its symbols carries,
   and the texts and names of the rows of conformance/conformance-mode.toml.
2. The sources of the release binaries' own crates (the rbw-* lines of their deps/*.allow files), test modules
   left out: no environment variable is read but HOME, XDG_DATA_HOME and XDG_RUNTIME_DIR at run time (spec/07
   LA-062, LA-063, decision D15), and CARGO_PKG_VERSION and RBW_BUILD_ID at build time (LA-217). A conformance
   row may never come in through the environment.

Usage: tools/check-conformance-separation.py DIR
Exit status 1 with one line per finding.
"""
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

LAUNCHER_MARKERS = [
    b"rbw_launcher_conformance",
    b"rbw-edge-conformance",
    b"rbw-conformance-client-name",
    b"rbw-conformance-no-wallet",
    b"rbw-conformance-shared-fs",
    b"RBITCOIN_RPC_WAIT_TIP_IDLE",
    b"RBITCOIN_RPC_PACKAGE_DIALECT",
    b"Conformance mode: ",
    b"it does not run on mainnet",
    b"accepted by the conformance build",
]
EDGE_MARKERS = [b"rbw_edge_conformance", b"returned incorrect type"]
# Each binary: the markers it must hold, and the ones it must not.
BINARIES = {
    "rbw-launcher": ([], LAUNCHER_MARKERS + EDGE_MARKERS),
    "rbw-edge": ([], LAUNCHER_MARKERS + EDGE_MARKERS),
    "rbw-util": ([], LAUNCHER_MARKERS + EDGE_MARKERS),
    "rbw-chain": ([], LAUNCHER_MARKERS + EDGE_MARKERS),
    "rbw-walletd": ([], LAUNCHER_MARKERS + EDGE_MARKERS),
    "rbw-launcher-conformance": (LAUNCHER_MARKERS, EDGE_MARKERS),
    "rbw-edge-conformance": (EDGE_MARKERS, [b"rbw_launcher_conformance"]),
}

RUN_TIME = {"HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"}
BUILD_TIME = {"CARGO_PKG_VERSION", "RBW_BUILD_ID"}
READ = re.compile(r"\b(env::(?:var|var_os|vars|vars_os|temp_dir|home_dir)\b|option_env!|env!|environ\b)\s*(\(\s*(\"[^\"]*\")?)?")
# An import that lets a read be written without `env::` before it, or under another name.
IMPORT = re.compile(r"\buse\s+(?:::)?std::(?:env::|env\s+as\b|\{[^}]*\benv\s*(?:::|as\b))")
# The one read whose name is not a literal: Environment::from_process reads its three variables through a
# closure, `read("HOME")` and the others, in this file.
INDIRECT = ("crates/rbw-launcher-core/src/start.rs", "env::var_os", re.compile(r"\bread\(\"([^\"]*)\"\)"))


def product_crates():
    crates = set()
    for binary in ("rbw-launcher", "rbw-edge", "rbw-util", "rbw-chain", "rbw-walletd"):
        with open(os.path.join(ROOT, "deps", f"{binary}.allow"), encoding="utf-8") as allow:
            for line in allow:
                name = line.strip()
                if name.startswith("rbw-") and os.path.isdir(os.path.join(ROOT, "crates", name)):
                    crates.add(name)
    return sorted(crates)


def code(path):
    """The file's lines up to its test module, without whole-line comments, as (number, text). Only a
    `#[cfg(test)]` on a module ends the file: one on anything else hides nothing from the check."""
    lines = []
    with open(path, encoding="utf-8") as source:
        text = source.read().splitlines()
    for number, line in enumerate(text, 1):
        if line.strip() == "#[cfg(test)]" and number < len(text) and text[number].startswith("mod "):
            break
        if not line.lstrip().startswith("//"):
            lines.append((number, line))
    return lines


def check_sources(errors):
    seen = 0
    for crate in product_crates():
        src = os.path.join(ROOT, "crates", crate, "src")
        for dirpath, _, names in os.walk(src):
            for name in sorted(names):
                if not name.endswith(".rs"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, ROOT)
                lines = code(path)
                for number, line in lines:
                    if IMPORT.search(line):
                        errors.append(f"{rel}:{number}: imports from std::env; write the read as env::...")
                    for match in READ.finditer(line):
                        seen += 1
                        what, literal = match.group(1), match.group(3)
                        where = f"{rel}:{number}"
                        if what in ("option_env!", "env!"):
                            allowed = BUILD_TIME
                        elif what in ("env::var", "env::var_os"):
                            allowed = RUN_TIME
                        else:
                            errors.append(f"{where}: {what} reads the environment")
                            continue
                        if literal is not None:
                            if literal.strip('"') not in allowed:
                                errors.append(f"{where}: {what} reads {literal}")
                        elif (rel, what) == INDIRECT[:2]:
                            names = set()
                            for _, other in lines:
                                names.update(INDIRECT[2].findall(other))
                            if not names or not names <= RUN_TIME:
                                errors.append(f"{where}: {what} through read() of {sorted(names)}")
                        else:
                            errors.append(f"{where}: {what} with a name that is not a literal")
    return seen


def check_binaries(directory, errors):
    for binary, (present, absent) in BINARIES.items():
        path = os.path.join(directory, binary)
        try:
            with open(path, "rb") as file:
                content = file.read()
        except OSError as error:
            errors.append(f"{path}: {error.strerror}")
            continue
        for marker in present:
            if marker not in content:
                errors.append(f"{binary}: lacks its marker {marker.decode()!r}, so the check cannot see it")
        for marker in absent:
            if marker in content:
                errors.append(f"{binary}: holds the marker {marker.decode()!r} of a conformance build")


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    errors = []
    check_binaries(sys.argv[1], errors)
    seen = check_sources(errors)
    for error in errors:
        print(f"check-conformance-separation: {error}", file=sys.stderr)
    if errors:
        return 1
    print(
        f"check-conformance-separation: {len(BINARIES)} binaries, "
        f"{len(LAUNCHER_MARKERS) + len(EDGE_MARKERS)} markers; "
        f"{seen} environment reads in {len(product_crates())} product crates, all allowed"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
