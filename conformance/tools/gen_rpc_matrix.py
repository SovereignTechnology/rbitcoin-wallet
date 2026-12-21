#!/usr/bin/env python3
"""Generate spec/02-rpc-matrix.toml and spec/02-rpc-matrix.md.

    gen_rpc_matrix.py            write the two files
    gen_rpc_matrix.py --check    fail if a committed one is not what the inputs give

Inputs (all committed):
  conformance/probes/core-32.1/results/help.json     help dump of the pinned Core binary (probe.py)
  conformance/probes/rbitcoin-<pin>/methods.txt      the node's METHOD_LIST at the pinned commit
  conformance/probes/rbitcoin-<pin>/methods-hidden.txt   methods the node dispatches but does not list
  spec/02-rpc-overlay.toml                           the hand-kept half: owner, milestone, spec, consumers

The run fails when the three disagree: a method Core has that the overlay lacks (or the reverse), or an
owner that contradicts whether the node serves the method. Output is deterministic.
"""
import hashlib
import json
import os
import re
import sys
import tomllib

import node_pin

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
NODE_PIN = node_pin.SHORT
NODE_SERVED = {"proxy", "proxy-observed", "rewrite", "local"}
NOT_NODE_SERVED = {"wallet", "gapfill", "node-absent"}
ARG = re.compile(r"^(\d+)\. (\S+)\s+\((.*?)\)(?=\s|$)")
NAMED_ARG = re.compile(r"^(\S+)\s+\((.*?)\)(?=\s|$)")
TOP_FIELD = re.compile(r'^  "([^"]+)" : ')


def parse_spec(spec):
    parts = [p.strip() for p in spec.split(",")]
    entry = {"type": parts[0], "required": "required" in parts}
    for part in parts[1:]:
        if part.startswith("default="):
            entry["default"] = part[len("default="):]
    return entry


def parse_help(text):
    lines = text.splitlines()
    out = {"usage": lines[0].strip() if lines else "", "args": [], "named_args": [], "result_variants": 0,
           "result_fields": []}
    section = None
    for line in lines[1:]:
        head = line.strip()
        if head == "Arguments:":
            section = "args"
            continue
        if head == "Named Arguments:":
            section = "named"
            continue
        if head.startswith("Result"):
            section = "result"
            out["result_variants"] += 1
            continue
        if head.startswith("Examples:"):
            section = None
            continue
        if section == "args":
            match = ARG.match(line)
            if match:
                out["args"].append({"name": match.group(2), **parse_spec(match.group(3))})
        elif section == "named":
            match = NAMED_ARG.match(line)
            if match and not line.startswith(" "):
                out["named_args"].append({"name": match.group(1), **parse_spec(match.group(2))})
        elif section == "result":
            match = TOP_FIELD.match(line)
            if match and match.group(1) not in out["result_fields"]:
                out["result_fields"].append(match.group(1))
    return out


def q(text):
    return json.dumps(text, ensure_ascii=True)


def arg_toml(arg):
    parts = [f"name = {q(arg['name'])}", f"type = {q(arg['type'])}", f"required = {'true' if arg['required'] else 'false'}"]
    if "default" in arg:
        parts.append(f"default = {q(arg['default'])}")
    return "{ " + ", ".join(parts) + " }"


def put(name, text, check):
    """Writes a file of spec/, or says whether it is already what it should be."""
    path = os.path.join(ROOT, "spec", name)
    if not check:
        with open(path, "w", encoding="utf-8") as out:
            out.write(text)
        return True
    with open(path, encoding="utf-8") as kept:
        same = kept.read() == text
    if not same:
        print(f"ERROR spec/{name} is not what its inputs give: run gen_rpc_matrix.py, and edit the overlay, not the file")
    return same


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit(__doc__)
    check = bool(sys.argv[1:])
    probe_dir = os.path.join(ROOT, "conformance", "probes", "core-32.1", "results")
    node_dir = os.path.join(ROOT, "conformance", "probes", f"rbitcoin-{NODE_PIN}")
    helpdump = json.load(open(os.path.join(probe_dir, "help.json")))
    results = json.load(open(os.path.join(probe_dir, "results.json")))
    overlay = tomllib.load(open(os.path.join(ROOT, "spec", "02-rpc-overlay.toml"), "rb"))
    node = set(open(os.path.join(node_dir, "methods.txt")).read().split())
    node_hidden = set(open(os.path.join(node_dir, "methods-hidden.txt")).read().split())

    category = {}
    for cat, names in helpdump["categories"].items():
        for name in names:
            if isinstance(helpdump["help"].get(name), str):  # a hidden name with no help text is not an RPC
                category.setdefault(name, cat.lower())
    errors = []
    for name in sorted(set(category) - set(overlay["rpc"])):
        errors.append(f"Core has {name} ({category[name]}) but the overlay does not")
    for name in sorted(set(overlay["rpc"]) - set(category)):
        errors.append(f"the overlay has {name} but the pinned Core binary does not")

    rows = []
    for name in sorted(set(category) & set(overlay["rpc"])):
        entry = overlay["rpc"][name]
        served = "present" if name in node else "hidden" if name in node_hidden else "absent"
        owner = entry.get("owner")
        if owner in NODE_SERVED and served == "absent":
            errors.append(f"{name}: owner {owner} but the node does not serve it")
        if owner in NOT_NODE_SERVED and served != "absent":
            errors.append(f"{name}: owner {owner} but the node serves it ({served})")
        if owner not in NODE_SERVED | NOT_NODE_SERVED:
            errors.append(f"{name}: unknown owner {owner!r}")
        if owner != "node-absent" and "milestone" not in entry:
            errors.append(f"{name}: no milestone")
        for key in entry.get("consumers", []):
            if key not in overlay["consumers"]:
                errors.append(f"{name}: unknown consumer key {key}")
        text = helpdump["help"][name]
        rows.append({"name": name, "category": category[name], "node": served, **entry, **parse_help(text),
                     "help_sha256": hashlib.sha256(text.encode()).hexdigest()})
    if errors:
        for line in errors:
            print("ERROR " + line)
        return 1

    core = results.get("versions", {}).get("getnetworkinfo", {})
    head = [
        "# GENERATED by conformance/tools/gen_rpc_matrix.py. Do not edit; edit 02-rpc-overlay.toml.",
        f"# Bitcoin Core: subversion {core.get('subversion')} version {core.get('version')}, "
        f"release sha256 {results['pin']['sha256']}",
        f"# rbitcoin method list: commit {NODE_PIN}",
        "",
    ]
    body = []
    for row in rows:
        body.append("[[rpc]]")
        for key in ("name", "category", "owner", "node", "milestone", "spec", "capability", "note"):
            if key in row:
                body.append(f"{key} = {q(row[key])}")
        if row.get("consumers"):
            body.append("consumers = [" + ", ".join(q(c) for c in row["consumers"]) + "]")
        body.append(f"usage = {q(row['usage'])}")
        for key in ("args", "named_args"):
            if row[key]:
                body.append(f"{key} = [")
                body.extend(f"  {arg_toml(arg)}," for arg in row[key])
                body.append("]")
        if row["result_fields"]:
            body.append("result_fields = [" + ", ".join(q(f) for f in row["result_fields"]) + "]")
        body.append(f"result_variants = {row['result_variants']}")
        body.append(f"help_sha256 = {q(row['help_sha256'])}")
        body.append("")
    current = put("02-rpc-matrix.toml", "\n".join(head + body), check)

    def count(key):
        tally = {}
        for row in rows:
            tally[row.get(key, "-")] = tally.get(row.get(key, "-"), 0) + 1
        return tally

    md = ["# 02 RPC matrix", "",
          "Generated by `conformance/tools/gen_rpc_matrix.py` from the pinned Core binary's help, the node's",
          "method list at the pinned commit, and the hand-kept `02-rpc-overlay.toml`. Do not edit this file.",
          "The machine-readable form, with every argument and result field, is `02-rpc-matrix.toml`.", "",
          f"Bitcoin Core `{core.get('subversion')}` (version {core.get('version')}); rbitcoin `{NODE_PIN}`.", "",
          "## Owners", "",
          "| Owner | Meaning | Methods |", "|---|---|---|"]
    meaning = {
        "wallet": "answered by `rbw-walletd`",
        "gapfill": "the node lacks it; answered by the front (tier T2)",
        "local": "the node has it, but the front answers itself and never forwards",
        "rewrite": "forwarded; named reply fields replaced (`01-transport.md` TR-086)",
        "proxy": "forwarded; the node's result or error value returned byte for byte",
        "proxy-observed": "as proxy; the reply is held until the wallet has processed the effect",
        "node-absent": "the node lacks it and the front does not supply it; the edge answers `Method not found`",
    }
    owners = count("owner")
    for owner in ("wallet", "gapfill", "local", "rewrite", "proxy-observed", "proxy", "node-absent"):
        md.append(f"| `{owner}` | {meaning[owner]} | {owners.get(owner, 0)} |")
    md += ["", f"Total: {len(rows)} methods.", "", "## By milestone", "", "| Milestone | Methods |", "|---|---|"]
    for milestone, num in sorted(count("milestone").items()):
        md.append(f"| {milestone} | {num} |")
    md += ["", "## Consumers", ""]
    for key, text in overlay["consumers"].items():
        md.append(f"- `{key}`: {text}")
    for owner in ("wallet", "gapfill", "local", "rewrite", "proxy-observed", "proxy", "node-absent"):
        md += ["", f"## `{owner}`", "", "| Method | Core category | Node | Milestone | Spec | Needs | Consumers | Note |",
               "|---|---|---|---|---|---|---|---|"]
        for row in rows:
            if row["owner"] == owner:
                md.append(f"| `{row['name']}` | {row['category']} | {row['node']} | {row.get('milestone', '')} | "
                          f"{row.get('spec', '')} | {row.get('capability', '')} | "
                          f"{', '.join(row.get('consumers', []))} | {row.get('note', '')} |")
    current = put("02-rpc-matrix.md", "\n".join(md) + "\n", check) and current
    if not current:
        return 1
    print(f"{'checked' if check else 'wrote'} {len(rows)} methods: " + ", ".join(f"{k}={v}" for k, v in sorted(owners.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
