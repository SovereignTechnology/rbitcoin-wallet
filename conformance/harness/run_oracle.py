#!/usr/bin/env python3
"""Run our own oracle scripts (conformance/oracles/) with Bitcoin Core's test framework, against our binaries and
the Bitcoin Core 32.1 release side by side. Runs ONLY inside a throwaway VM, never on a workstation.

    run_oracle.py --tree-dir CORE --bindir BIN --core-release REL --client-name NAME --out OUT wallet_files.py ...

The scripts are not Core's, so they have no inventory row (spec/09 §6). Each gets the build directory and
`test/config.ini` that run_functional.py makes for the default profile, Core's framework on its path, our launcher as
`bitcoind`, and the release as the previous release 32.1 (`<OUT>/oracle-releases/v32.1/bin`), which a script asks for
with `versions=[..., 320100]`. With `--previous-releases DIR` (fetch.py's layout, DIR/<tag>/bin), the older releases
are beside it, for old_core.py (CF-044). `BITCOINWALLET` is the release's `bitcoin-wallet`, for dumps.
Prints each script's `CHECK` and `NOTE` lines; for a failed script, the masked tail of its log and of its nodes' logs.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_functional as rf  # noqa: E402

ORACLES = HERE.parent / "oracles"


def tail(path, lines):
    try:
        text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [rf.mask(line) for line in text[-lines:]]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tree-dir", required=True, type=Path)
    ap.add_argument("--bindir", required=True, type=Path)
    ap.add_argument("--core-release", required=True, type=Path, help="the unpacked 32.1 release (its bin/)")
    ap.add_argument("--previous-releases", type=Path, help="the older releases, as fetch.py unpacks them")
    ap.add_argument("--client-name", required=True)
    ap.add_argument("--client-name-file", type=Path)
    ap.add_argument("--no-wallet-file", type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tmpdirprefix", default="/tmp/f")
    ap.add_argument("--timeout-factor", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=1800, help="seconds for one script")
    ap.add_argument("--pass-arg", action="append", default=[])
    ap.add_argument("--log-lines", type=int, default=150)
    ap.add_argument("scripts", nargs="+")
    args = ap.parse_args()

    out = args.out.resolve()
    tree_dir = args.tree_dir.resolve()
    profiles = rf.inv.load_toml(rf.inv.PROFILES)
    config = rf.render_config(profiles, "default", wallet=True, client_name=args.client_name,
                              tree_dir=tree_dir, build_dir=out / "build" / "oracles")
    build = rf.prepare_build_dir(out, "oracles", tree_dir, config)
    if args.client_name_file:
        args.client_name_file.write_text(args.client_name + "\n", encoding="utf-8")
    if args.no_wallet_file:
        args.no_wallet_file.unlink(missing_ok=True)

    release_bin = args.core_release.resolve() / "bin"
    releases = out / "oracle-releases"
    (releases / "v32.1").mkdir(parents=True, exist_ok=True)
    link = releases / "v32.1" / "bin"
    if not link.exists():
        link.symlink_to(release_bin)
    if args.previous_releases:
        for release in sorted(args.previous_releases.resolve().iterdir()):
            if release.name != "v32.1" and (release / "bin").is_dir() and not (releases / release.name).exists():
                (releases / release.name).symlink_to(release)

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(build / "test" / "functional")
    env["PREVIOUS_RELEASES_DIR"] = str(releases)
    if args.bindir.resolve() == release_bin.resolve():
        env["RBW_CORE_BOTH_SIDES"] = "1"
    else:
        env.pop("RBW_CORE_BOTH_SIDES", None)
    for name, var in rf.BINARIES.items():
        path = args.bindir.resolve() / name
        if path.is_file():
            env[var] = str(path)
    env["BITCOINWALLET"] = str(release_bin / "bitcoin-wallet")

    failed = []
    for script in args.scripts:
        path = ORACLES / script
        stem = path.stem
        tmpdir = Path(args.tmpdirprefix) / f"oracle-{stem}-{int(time.time())}"
        log = out / f"oracle-{stem}.log"
        cmd = [sys.executable, str(path), f"--configfile={build / 'test' / 'config.ini'}", f"--tmpdir={tmpdir}",
               f"--timeout-factor={args.timeout_factor}", *args.pass_arg]
        started = time.monotonic()
        with open(log, "w", encoding="utf-8") as f:
            try:
                rc = subprocess.run(cmd, env=env, stdout=f, stderr=subprocess.STDOUT, timeout=args.timeout).returncode
            except subprocess.TimeoutExpired:
                rc = "timeout"
        seconds = int(time.monotonic() - started)
        print(f"== ORACLE {script}: {'pass' if rc == 0 else f'FAIL ({rc})'} in {seconds} s", flush=True)
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            # A NOTE is what a script measured and does not judge (old_core.py: where the releases differ).
            for marker in ("CHECK", "NOTE"):
                if f" {marker} " in line or line.startswith(f"{marker} "):
                    print(rf.mask(line[line.index(marker):]))
                    break
        if rc != 0:
            failed.append(script)
            print(f"-- last {args.log_lines} lines of {script}'s log, masked")
            print("\n".join(tail(log, args.log_lines)))
            for debug in sorted(tmpdir.glob("node*/regtest/debug.log")):
                lines = [line for line in tail(debug, args.log_lines * 4) if "[http]" not in line]
                print(f"-- {debug.parent.parent.name} debug.log, last {args.log_lines} lines without HTTP, masked")
                print("\n".join(lines[-args.log_lines:]))
            for own in sorted(tmpdir.glob("node*/regtest/rbitcoin/node.log")):
                said = [line for line in tail(own, 100_000) if re.search(r"\b(WARN|ERROR)\b|^[Ee]rror", line)]
                print(f"-- {own.parents[2].name}, the node's own log, its last 40 warnings and errors, masked")
                print("\n".join(said[-40:]))
        # The framework leaves the directories of a script that failed, and the next one needs the room.
        print(f"   {shutil.disk_usage(args.tmpdirprefix).free // 2**20} MiB were free after {script}", flush=True)
        shutil.rmtree(tmpdir, ignore_errors=True)
    print(f"ORACLES: {len(args.scripts) - len(failed)} of {len(args.scripts)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
