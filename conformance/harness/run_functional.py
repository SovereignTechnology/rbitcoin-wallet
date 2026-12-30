#!/usr/bin/env python3
"""Run Bitcoin Core's functional tests from one test tree against a set of binaries, per inventory row.

Runs ONLY inside a throwaway VM (a lab guest or kata-run), never on a workstation. The Core tree is used
read-only: an out-of-tree build directory whose `test/functional/` holds links to the tree's files, with a
rendered `test/config.ini`, is the layout Core's own build makes and `test_runner.py` supports. Nothing of Core's is copied or edited
(spec/09 CF-020).

    run_functional.py --tree v32_1 --tree-dir CORE --bindir BIN --gate G-b --client-name NAME --out OUT
    run_functional.py --tree v32_1 --tree-dir CORE --bindir BIN --name wallet_basic --wallet --out OUT
    run_functional.py --tree v32_1 --tree-dir CORE --bindir BIN --first-tranche --scope run --wallet --out OUT

Selection is the inventory's (conformance/tools/inventory.py). Rows are grouped by profile
(conformance/harness/profiles.toml) and each group is one `test_runner.py` call.

Result per row: `pass` only if every runner entry of the script passed. A script that skipped itself is
`skipped`, which is not green. Against the inventory: a `run` row that is not `pass` is a REGRESSION and makes
the exit status 1; a `skip` row is recorded as `xpass` or `xfail` (expected-fail mode: any test can be tried
before its milestone, and three `xpass` in a row is the ratchet signal of CF-022).

A `run` row with `by_chance` names a gap of the node that fails its script in some runs. When the node's own log proves
that gap for a failed run, the script is run again, up to RUNS_MAX times in all. The summary has the number of runs.

Writes OUT/summary.json, OUT/runner-<group>.log and OUT/results-<group>.csv. `--emit` also prints the summary,
gzip and base64, between marker lines: the only way out of a guest whose sole output is its log.
"""

import argparse
import base64
import csv
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import inventory as inv  # noqa: E402

# Environment variables Core's framework reads for each binary (core:test/functional/test_framework/util.py:332).
BINARIES = {
    "bitcoind": "BITCOIND",
    "bitcoin-cli": "BITCOINCLI",
    "bitcoin-tx": "BITCOINTX",
    "bitcoin-util": "BITCOINUTIL",
    "bitcoin-wallet": "BITCOINWALLET",
}
BEGIN, END = "=== RBW-SUMMARY-BEGIN ===", "=== RBW-SUMMARY-END ==="
# How often a script is run at most when a gap of the node fails it by chance: U54 failed 8 runs of 12 on a slow
# machine, and ten in a row are then one in fifty.
RUNS_MAX = 10
# What Core's framework writes to a test's log when it failed
# (core:test/functional/test_framework/test_framework.py:310).
FAILED_TEXT = "Test failed."


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def render_config(profiles, profile, *, wallet, client_name, tree_dir, build_dir):
    """The text of test/config.ini for one profile (core:test/config.ini.in)."""
    spec = profiles["profile"][profile]
    components = dict(profiles["base"])
    components["ENABLE_WALLET"] = wallet
    components.update(spec.get("set", {}))
    name = "Bitcoin Core" if spec["client"] == "core" else client_name
    lines = [
        "# Written by conformance/harness/run_functional.py. Not a product of Core's build.",
        "[environment]",
        f"CLIENT_NAME={name}",
        "CLIENT_BUGREPORT=https://example.invalid/issues",
        f"SRCDIR={tree_dir}",
        f"BUILDDIR={build_dir}",
        "EXEEXT=",
        f"RPCAUTH={tree_dir}/share/rpcauth/rpcauth.py",
        "",
        "[components]",
    ]
    lines += [f"{key}={'true' if value else 'false'}" for key, value in components.items()]
    return "\n".join(lines) + "\n"


def unmet_needs(spec, args, binaries):
    """Which of a profile's `needs` the guest lacks."""
    missing = []
    for need in spec.get("needs", []):
        if need == "python-zmq":
            try:
                __import__("zmq")
            except ImportError:
                missing.append(need)
        elif need == "previous-releases":
            if not (args.previous_releases and Path(args.previous_releases).is_dir()):
                missing.append(need)
        elif need not in binaries:
            missing.append(need)
    return missing


def prepare_build_dir(out, group, tree_dir, config_text):
    """An out-of-tree build directory for one group, the layout Core's own build makes.

    `test/functional/` is a real directory holding one link per entry of the tree's directory. It cannot be
    one link to the whole directory: `test_runner.py` finds its configuration at `<its directory>/../config.ini`
    (core:test/functional/test_runner.py:461), and `..` after a linked directory is the tree's `test/`, not ours.
    """
    build = out / "build" / group
    test = build / "test"
    functional = test / "functional"
    if functional.is_symlink():
        functional.unlink()
    elif functional.exists():
        shutil.rmtree(functional)
    functional.mkdir(parents=True)
    for entry in sorted((tree_dir / "test" / "functional").iterdir()):
        if entry.name != "__pycache__":
            (functional / entry.name).symlink_to(entry)
    (test / "config.ini").write_text(config_text, encoding="utf-8")
    # Later trees load a module that Core's build renders from a template beside it.
    template = tree_dir / "test" / "with_sanitizer_env.py.in"
    if template.exists():
        text = template.read_text(encoding="utf-8").replace("@PROJECT_SOURCE_DIR@", str(tree_dir))
        (test / "with_sanitizer_env.py").write_text(text, encoding="utf-8")
    return build


# A test's line when it failed: `  3/32 - wallet_basic.py failed (exit code 1), Duration: 10 s`, with arguments after the name
# for some.
FAILED_LINE = re.compile(r" - ([A-Za-z0-9_]+)\.py(?: [^,]*)? failed ")


def run_group(build, tokens, env, log_path, csv_path, args, reap=None):
    """One test_runner.py call. Returns its exit status and the wall time in seconds.

    `reap` is given the names of the scripts that failed since its last call, at the next test's line: by then
    `test_runner.py` has printed what it prints of a failed test's directory (core:test/functional/test_runner.py:663-690)."""
    cmd = [
        sys.executable,
        str(build / "test" / "functional" / "test_runner.py"),
        f"--jobs={args.jobs}",
        f"--timeout-factor={args.timeout_factor}",
        f"--tmpdirprefix={args.tmpdirprefix}",
        f"--resultsfile={csv_path}",
        f"--combinedlogslen={args.combinedlogslen}",
        *args.pass_arg,
        *tokens,
    ]
    started = time.monotonic()
    with open(log_path, "w", encoding="utf-8", errors="replace") as log:
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace", cwd=str(build))
        failed = []
        for line in proc.stdout:
            log.write(line)
            # The runner prints one such line per finished test; the rest stays in the log file.
            if ", Duration:" in line or line.startswith(("ALL ", "Runtime:", "WARNING")):
                plain = re.sub(r"\x1b\[[0-9;]*m", "", line.rstrip())
                print("  " + plain.encode("ascii", "replace").decode(), flush=True)
                if reap is not None and failed:
                    reap(failed)
                    failed = []
                found = FAILED_LINE.search(plain)
                if found:
                    failed.append(found.group(1))
        proc.stdout.close()
        status = proc.wait()
    return status, round(time.monotonic() - started, 1)


def print_log_tail(log_path, lines=60):
    """Show why a runner call produced nothing: the end of its own output."""
    try:
        tail = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
    except OSError as exc:
        tail = [f"(no runner log: {exc})"]
    print(f"  -- last {len(tail)} lines of {log_path.name}:")
    for line in tail:
        print("  | " + line.encode("ascii", "replace").decode()[:300], flush=True)


def prebuild_cache(build, tree_dir, env, out, args):
    """Run build_cache.py once; returns the cache directory, or None when it failed (the log tail is printed)."""
    cache = out / "cache"
    log_path = out / "build-cache.log"
    cmd = [
        sys.executable,
        str(Path(__file__).resolve().parent / "build_cache.py"),
        f"--tree-dir={tree_dir}",
        f"--cachedir={cache}",
        f"--configfile={build / 'test' / 'config.ini'}",
        f"--tmpdir={args.tmpdirprefix}/cachebuild",
        f"--timeout-factor={args.timeout_factor}",
    ]
    started = time.monotonic()
    with open(log_path, "w", encoding="utf-8", errors="replace") as log:
        status = subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT, cwd=str(build)).returncode
    seconds = round(time.monotonic() - started, 1)
    # The tests' room is small on a tmpfs: what the build left there goes (its log is in `out`).
    shutil.rmtree(Path(args.tmpdirprefix) / "cachebuild", ignore_errors=True)
    if status != 0 or not (cache / "node0").is_dir():
        print(f"== chain cache: NOT built (exit {status}, {seconds} s)", flush=True)
        print_log_tail(log_path, 80)
        return None
    print(f"== chain cache: built in {seconds} s", flush=True)
    return cache


def read_results(csv_path):
    """Runner entry -> (status, seconds), from the runner's own results file."""
    results = {}
    if not csv_path.exists():
        return results
    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if len(row) >= 3 and row[0] not in ("test", "ALL"):
                results[row[0]] = (row[1], row[2])
    return results


def row_result(row, results):
    """`pass`, `fail`, `skipped` or `not-run` for one inventory row, and its runner entries."""
    entries = {k: v for k, v in results.items() if k.split(" ")[0] == row["name"]}
    if "variants" in row:
        wanted = set(inv.runner_tokens(row))
        entries = {k: v for k, v in entries.items() if k in wanted}
    statuses = {status for status, _ in entries.values()}
    if not entries:
        result = "not-run"
    elif "Failed" in statuses:
        result = "fail"
    elif "Skipped" in statuses:
        result = "skipped"
    elif statuses == {"Passed"}:
        result = "pass"
    else:
        result = "fail"
    return result, entries


def mask(text):
    """Blank out anything shaped like an address, a key or a long hash in a diagnostic line.

    Core's tests use throwaway regtest keys, but a log that leaves the guest should not carry key-shaped text
    at all. Used only for the failure excerpts, never for results.
    """
    text = re.sub(r"\b(bcrt|tb|bc)1[0-9a-z]{20,}", "<addr>", text)
    text = re.sub(r"\b[xtuvyz](pub|prv)[1-9A-HJ-NP-Za-km-z]{20,}", "<xkey>", text)
    text = re.sub(r"\b[0-9a-fA-F]{40,}\b", "<hex>", text)
    text = re.sub(r"\b[1-9A-HJ-NP-Za-km-z]{30,}\b", "<b58>", text)
    return text


# Per failed test directory, the masked tail of each node's debug.log: {test: {"node0": [lines]}}.
NODE_TAILS = {}
# Per failed test directory, the gaps of inventory.BY_CHANCE that its nodes' logs prove.
PROVEN = {}


def proven_gaps(test_dir):
    """The gaps that show by chance and whose words are in a log of one of the test's nodes: the launcher's own or the
    one that the node writes itself."""
    found = set()
    for log in [*test_dir.glob("node*/regtest/debug.log"), *test_dir.glob("node*/regtest/rbitcoin/node.log")]:
        with open(log, encoding="utf-8", errors="replace") as lines:
            for line in lines:
                found.update(gap for gap, words in inv.BY_CHANCE.items() if words in line)
    return found


def may_run_again(row, result, entries, proven):
    """Whether a failure is put down to the gap that the row names: only when every entry of the script that failed left
    a directory whose logs prove it."""
    if row["status"] != "run" or "by_chance" not in row or result != "fail":
        return False
    failed = sum(status == "Failed" for status, _ in entries.values())
    own = re.compile(re.escape(row["name"].removesuffix(".py")) + r"_\d+")
    ours = [gaps for name, gaps in proven.items() if own.fullmatch(name)]
    return 0 < failed == len(ours) and all(row["by_chance"] in gaps for gaps in ours)


def keep_failure_log(log, out, limit_lines):
    """The masked tail of a failed test's own log, kept under `out/failed/<its directory>`, and that of each of its
    nodes' `debug.log` without the edge's HTTP lines, which are most of it."""
    text = log.read_text(encoding="utf-8", errors="replace")
    lines = [mask(line)[:400] for line in text.splitlines()[-limit_lines:]]
    dest = out / "failed" / log.parent.name
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "test_framework.log.tail").write_text("\n".join(lines) + "\n", encoding="utf-8")
    nodes = {}
    for debug in sorted(log.parent.glob("node*/regtest/debug.log")):
        node = debug.parent.parent.name
        kept = [line for line in debug.read_text(encoding="utf-8", errors="replace").splitlines() if "[http]" not in line]
        nodes[node] = [mask(line)[:400] for line in kept[-limit_lines:]]
        (dest / f"{node}.debug.log.tail").write_text("\n".join(nodes[node]) + "\n", encoding="utf-8")
    NODE_TAILS[log.parent.name] = nodes
    # A run that passed can leave its directory too (`--nocleanup`), and proves nothing of one that failed.
    if FAILED_TEXT in text:
        PROVEN[log.parent.name] = proven_gaps(log.parent)
    return lines


def keep_failure_logs(tmp_prefix, before, out, limit_lines):
    """Core's framework leaves the directory of a failed test behind. Keep the masked tail of its own log
    for the directories this call created, then remove them."""
    kept = {}
    for run_dir in sorted(Path(tmp_prefix).glob("test_runner_*")):
        if run_dir in before:
            continue
        for log in sorted(run_dir.glob("*/test_framework.log")):
            if log.parent.name == "cache":
                continue
            kept[log.parent.name] = keep_failure_log(log, out, limit_lines)
        shutil.rmtree(run_dir, ignore_errors=True)
    return kept


def reap_failed(names, tmp_prefix, before, binaries, out, limit_lines):
    """What a failed test left while the others run: its daemons end, the tail of its log is kept, and its
    directory goes. Its datadirs hold a copy of the cached chain each (240 MiB with rbitcoin's store), and on a
    tmpfs the failures of one group filled 4 GiB (lab of 2026-12-06, pipeline 8761). A directory is taken only
    once its log says the test failed: another run of the same script may still be going."""
    kept = {}
    for run_dir in sorted(Path(tmp_prefix).glob("test_runner_*")):
        if run_dir in before:
            continue
        for name in names:
            for test_dir in sorted(run_dir.glob(f"{name}_*")):
                log = test_dir / "test_framework.log"
                if not re.fullmatch(rf"{re.escape(name)}_\d+", test_dir.name) or not log.is_file():
                    continue
                if FAILED_TEXT not in log.read_text(encoding="utf-8", errors="replace"):
                    continue
                kill_leftovers(binaries, str(test_dir) + "/")
                kept[test_dir.name] = keep_failure_log(log, out, limit_lines)
                shutil.rmtree(test_dir, ignore_errors=True)
    return kept


def kill_leftovers(binaries, tmp_prefix):
    """End daemons a failed test left running, so that they cannot disturb the next group: every process
    whose executable is one of ours and whose command line names the test directory prefix."""
    ours = {str(path) for path in binaries.values()}
    killed = 0
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            exe = os.readlink(proc / "exe")
            cmdline = (proc / "cmdline").read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        if exe in ours and tmp_prefix in cmdline:
            try:
                os.kill(int(proc.name), signal.SIGKILL)
                killed += 1
            except OSError:
                pass
    return killed


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tree", required=True, choices=inv.TREES)
    ap.add_argument("--tree-dir", required=True, type=Path, help="Core checkout at the tree's pinned commit")
    ap.add_argument("--bindir", type=Path, help="directory with bitcoind, bitcoin-cli and the other tools")
    ap.add_argument("--bin", action="append", default=[], metavar="NAME=PATH", help="one binary, overrides --bindir")
    ap.add_argument("--gate", choices=inv.GATES)
    ap.add_argument("--name", action="append", default=[])
    ap.add_argument("--scope", choices=("required", "run", "all"), default="required")
    ap.add_argument("--first-tranche", action="store_true",
                    help="only rows of the first tranche (spec/09 §4, conformance/tools/inventory.py FIRST_TRANCHE)")
    ap.add_argument("--skip-same", action="store_true")
    wallet = ap.add_mutually_exclusive_group()
    wallet.add_argument("--wallet", dest="wallet", action="store_true", default=None)
    wallet.add_argument("--no-wallet", dest="wallet", action="store_false")
    ap.add_argument("--client-name", default="Bitcoin Core", help="CLIENT_NAME for profiles with client = ours")
    ap.add_argument("--client-name-file", type=Path, metavar="PATH",
                    help="written before each group with the profile's CLIENT_NAME: our conformance launcher reads "
                         "it beside its binary (docs/m0-plan.md D8)")
    ap.add_argument("--no-wallet-file", type=Path, metavar="PATH",
                    help="written before each group without the wallet and removed before each group with it: our "
                         "conformance launcher is then a Core built without the wallet (conformance-mode.toml CM-025)")
    ap.add_argument("--force-profile", help="one profile for every row (the oracle run uses core-release)")
    ap.add_argument("--previous-releases", help="directory of old Core releases (PREVIOUS_RELEASES_DIR)")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--timeout-factor", type=int, default=1)
    # Short on purpose: unix socket paths under the test directories are limited to 108 bytes.
    ap.add_argument("--tmpdirprefix", default="/tmp/f")
    ap.add_argument("--combinedlogslen", type=int, default=0)
    ap.add_argument("--pass-arg", action="append", default=[], help="passed through to test_runner.py")
    ap.add_argument("--prebuild-cache", action="store_true",
                    help="build the 199-block chain cache through the binaries first (build_cache.py); needed for "
                         "ours, whose datadir layout Core's own cache clean-up cannot handle")
    ap.add_argument("--label", default="")
    ap.add_argument("--emit", action="store_true", help="print the summary between marker lines")
    ap.add_argument("--emit-logs", type=int, default=0, metavar="N",
                    help="include the last N lines of each failed test's own log in the summary, masked")
    ap.add_argument("--emit-node-logs", type=int, default=0, metavar="N",
                    help="also the last N lines of each of its nodes' debug.log, masked, without HTTP lines")
    args = ap.parse_args()

    pins = inv.load_toml(inv.PINS)
    profiles = inv.load_toml(inv.PROFILES)
    rows = inv.load_rows()
    errors = inv.validate(rows, profiles["profile"])
    if errors:
        print("the inventory has errors; run conformance/tools/check_inventory.py", file=sys.stderr)
        return 2
    if args.wallet is None:
        if args.gate is None:
            ap.error("--wallet or --no-wallet is needed without --gate")
        args.wallet = inv.gate_uses_wallet(args.gate)

    tree_dir = args.tree_dir.resolve()
    want = pins["tree"][args.tree]["commit"]
    head = subprocess.run(["git", "-C", str(tree_dir), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != want:
        print(f"{tree_dir} is at {head or 'no commit'}, the pin of tree {args.tree} is {want}", file=sys.stderr)
        return 2

    binaries = {}
    if args.bindir:
        for name in BINARIES:
            path = args.bindir.resolve() / name
            if path.is_file():
                binaries[name] = path
    for item in args.bin:
        name, _, path = item.partition("=")
        if name not in BINARIES or not Path(path).is_file():
            ap.error(f"--bin takes NAME=PATH with NAME one of {sorted(BINARIES)} and PATH a file")
        binaries[name] = Path(path).resolve()
    if "bitcoind" not in binaries:
        ap.error("no bitcoind: give --bindir or --bin bitcoind=PATH")

    try:
        chosen = inv.select(rows, tree=args.tree, gate=args.gate, names=args.name,
                            skip_same=args.skip_same, scope=args.scope)
    except KeyError as exc:
        print(f"no such test in the inventory: {exc.args[0]}", file=sys.stderr)
        return 2
    if args.first_tranche:
        chosen = [r for r in chosen if r["name"] in inv.FIRST_TRANCHE]
    if not chosen:
        print("nothing selected")
        return 0

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    Path(args.tmpdirprefix).mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    # The scripts are imported from the tree itself; keep Python from writing its cache into it.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for name, path in binaries.items():
        env[BINARIES[name]] = str(path)
    if args.previous_releases:
        env["PREVIOUS_RELEASES_DIR"] = str(Path(args.previous_releases).resolve())

    groups = {}
    for row in chosen:
        groups.setdefault(args.force_profile or row.get("profile", "default"), []).append(row)

    summary = {
        "schema": 1,
        "label": args.label,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tree": args.tree,
        "tree_commit": want,
        "wallet": args.wallet,
        "client_name": args.client_name,
        "first_tranche": args.first_tranche,
        "jobs": args.jobs,
        "timeout_factor": args.timeout_factor,
        "binaries": {name: sha256_file(path) for name, path in sorted(binaries.items())},
        "python": sys.version.split()[0],
        "groups": {},
        "tests": [],
    }
    regressions = 0
    failure_logs = {}
    cache_tried = False
    for profile, group_rows in sorted(groups.items()):
        group = f"{args.tree}-{profile}-{'wallet' if args.wallet else 'nowallet'}"
        spec = profiles["profile"][profile]
        missing = unmet_needs(spec, args, binaries)
        results, status, seconds, runs = {}, None, 0.0, {}
        if missing:
            print(f"== {group}: {len(group_rows)} tests NOT RUN, the guest lacks {', '.join(missing)}", flush=True)
        else:
            config = render_config(profiles, profile, wallet=args.wallet, client_name=args.client_name,
                                   tree_dir=tree_dir, build_dir=out / "build" / group)
            build = prepare_build_dir(out, group, tree_dir, config)
            if args.client_name_file:
                name = "Bitcoin Core" if spec["client"] == "core" else args.client_name
                args.client_name_file.write_text(name + "\n", encoding="utf-8")
            if args.no_wallet_file:
                if args.wallet:
                    args.no_wallet_file.unlink(missing_ok=True)
                else:
                    args.no_wallet_file.write_text("", encoding="utf-8")
            if args.prebuild_cache and not cache_tried:
                cache_tried = True
                cache = prebuild_cache(build, tree_dir, env, out, args)
                summary["chain_cache"] = "built" if cache else "failed"
                if cache:
                    # test_runner.py puts its own temporary --cachedir first; the last one given wins.
                    args.pass_arg.append(f"--cachedir={cache}")
            tokens = [t for row in group_rows for t in inv.runner_tokens(row)]
            print(f"== {group}: {len(group_rows)} tests, jobs {args.jobs}", flush=True)
            limit = max(args.emit_logs, 400)

            def run(tokens, part, build=build):
                """One call of Core's runner: its results by entry, its exit status and its time."""
                csv_path, log_path = out / f"results-{part}.csv", out / f"runner-{part}.log"
                before = set(Path(args.tmpdirprefix).glob("test_runner_*"))
                PROVEN.clear()
                # What an earlier call with this `--out` left is no result of this one.
                csv_path.unlink(missing_ok=True)

                def reap(names):
                    failure_logs.update(reap_failed(names, args.tmpdirprefix, before, binaries, out, limit))

                status, seconds = run_group(build, tokens, env, log_path, csv_path, args, reap)
                results = read_results(csv_path)
                if not results:
                    print(f"  the runner exited {status} after {seconds} s without a result", flush=True)
                    print_log_tail(log_path)
                killed = kill_leftovers(binaries, args.tmpdirprefix)
                if killed:
                    print(f"  ended {killed} daemon(s) a failed test left running", flush=True)
                failure_logs.update(keep_failure_logs(args.tmpdirprefix, before, out, limit))
                return results, status, seconds

            results, status, seconds = run(tokens, group)
            first = dict(PROVEN)
            for row in group_rows:
                proven = first
                for number in range(2, RUNS_MAX + 1):
                    result, entries = row_result(row, results)
                    if not may_run_again(row, result, entries, proven):
                        break
                    print(f"  {row['name']}: the node's log shows {row['by_chance']},"
                          f" run {number} of at most {RUNS_MAX}", flush=True)
                    again, _, more = run(inv.runner_tokens(row), f"{group}-{row['name'].removesuffix('.py')}-{number}")
                    results = {k: v for k, v in results.items() if k not in entries} | again
                    runs[row["name"]] = number
                    seconds = round(seconds + more, 1)
                    proven = dict(PROVEN)
        summary["groups"][group] = {"runner_exit": status, "seconds": seconds, "missing": missing}
        for row in group_rows:
            result, entries = row_result(row, results)
            if missing:
                result = "not-run"
            if row["status"] == "run":
                outcome = "ok" if result == "pass" else "REGRESSION"
                regressions += outcome == "REGRESSION"
            else:
                outcome = "xpass" if result == "pass" else "xfail"
            summary["tests"].append({
                "name": row["name"],
                "group": group,
                "inventory": "run" if row["status"] == "run" else row["reason"],
                "gate": row.get("gate"),
                "upstream": row["upstream"],
                "result": result,
                "outcome": outcome,
                "runs": 0 if missing else runs.get(row["name"], 1),
                "entries": {k: {"status": s, "seconds": t} for k, (s, t) in sorted(entries.items())},
            })

    if args.emit_logs:
        summary["failure_logs"] = {name: lines[-args.emit_logs:] for name, lines in sorted(failure_logs.items())}
    if args.emit_node_logs:
        summary["node_logs"] = {
            name: {node: lines[-args.emit_node_logs:] for node, lines in sorted(nodes.items())}
            for name, nodes in sorted(NODE_TAILS.items())
        }

    totals = {}
    for t in summary["tests"]:
        totals[t["result"]] = totals.get(t["result"], 0) + 1
    summary["totals"] = totals
    summary["regressions"] = regressions
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    print(f"== {args.label or 'run'}: " + ", ".join(f"{k} {v}" for k, v in sorted(totals.items()))
          + f"; regressions {regressions}")
    for t in summary["tests"]:
        if t["result"] != "pass":
            print(f"   {t['result']:8} {t['name']}  ({t['inventory']}, {t['outcome']})")
        if t["runs"] > 1:
            print(f"   {t['runs']} runs   {t['name']}: a gap of the node failed the others (spec/09 CF-022)")
    if args.emit:
        blob = base64.encodebytes(gzip.compress(json.dumps(summary, sort_keys=True).encode(), mtime=0)).decode()
        print(BEGIN)
        print(blob, end="")
        print(END, flush=True)
    shutil.rmtree(out / "build", ignore_errors=True)
    return 1 if regressions else 0


if __name__ == "__main__":
    sys.exit(main())
