#!/usr/bin/env python3
"""Check the option table of spec/07 against what Bitcoin Core registers and prints.

Three sets must agree (spec/07 LA-040, LA-045):
  1. the options registered in the release build, from Core's source at the pin
     (conformance/data/core-32.1/options.json, written by gen_core_options.py);
  2. the rows of the tables in spec/07-launcher.md section 3;
  3. for visible options, the names in the release binary's own `-help-debug` output
     (conformance/data/core-32.1/texts/bitcoind-help-debug.txt, recorded by the oracle job). Skipped with a
     notice while that file has not been recorded.

Options the spec lists on purpose although bitcoind does not register them are in NOT_REGISTERED.
Read-only. Standard library only.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OPTIONS = ROOT / "conformance" / "data" / "core-32.1" / "options.json"
HELP_DEBUG = ROOT / "conformance" / "data" / "core-32.1" / "texts" / "bitcoind-help-debug.txt"
SPEC = ROOT / "spec" / "07-launcher.md"

# spec/07 LA-040: `-ipcbind` has a row saying it must fail as an invalid parameter.
NOT_REGISTERED = {"-ipcbind"}


def spec_rows():
    text = SPEC.read_text(encoding="utf-8")
    section = text[text.index("## 3. Every option"):text.index("## 4. The node side")]
    names = set()
    for line in section.splitlines():
        if line.startswith("| `-"):
            first_cell = line.strip("|").split("|")[0]
            names.update(re.findall(r"`(-[a-z0-9?-]+)", first_cell))
    return names


def main():
    data = json.loads(OPTIONS.read_text(encoding="utf-8"))
    registered = {o["name"]: o for o in data["options"] if o["release"]}
    errors = []

    rows = spec_rows()
    for name in sorted(set(registered) - rows):
        errors.append(f"{name}: registered by bitcoind, no row in spec/07 section 3")
    for name in sorted(rows - set(registered) - NOT_REGISTERED):
        errors.append(f"{name}: a row in spec/07 section 3, not registered in the release build")
    for name in sorted(NOT_REGISTERED & set(registered)):
        errors.append(f"{name}: listed as not registered, but the source registers it")
    print(f"options: {len(registered)} registered in the release build"
          f" ({sum(not o['hidden'] for o in registered.values())} visible), {len(rows)} names in spec/07 section 3")

    if HELP_DEBUG.exists():
        printed = set(re.findall(r"^  (-[a-z0-9?-]+)", HELP_DEBUG.read_text(encoding="utf-8"), re.M))
        visible = {n for n, o in registered.items() if not o["hidden"]}
        for name in sorted(visible - printed):
            errors.append(f"{name}: visible in the source, not printed by the binary's -help-debug")
        for name in sorted(printed - visible):
            errors.append(f"{name}: printed by the binary's -help-debug, not a visible option in the source")
        print(f"options: {len(printed)} names in the binary's -help-debug text")
    else:
        print("options: the binary's -help-debug text is not recorded yet; that comparison is skipped")

    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
