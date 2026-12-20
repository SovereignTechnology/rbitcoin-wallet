#!/usr/bin/env bash
# The Rust harness lab (spec/09 section 10): a Rust crate that spawns `bitcoind` for its tests starts our launcher
# instead, unmodified. The crate is corepc's `bitcoind`, a utility to run a regtest bitcoind for integration tests,
# at the commit of [lab.corepc] (conformance/pins.toml). Two of its suites run, once with Bitcoin Core
# 32.1 as `BITCOIND_EXE` (the control run) and once with our launcher, installed as `bitcoind` in front of the stock
# rbitcoin node:
#
#   bitcoind     the crate's own tests (`cargo test -p bitcoind`): nodes started, connected over P2P, stopped, with
#                its own datadirs, ports, cookie and rpcauth
#   integration  its integration_test crate: about 260 tests, each starting a node and calling one RPC through
#                corepc's typed client, which checks the answer's shape against the version it was built for
#
# Both are built for the newest Core version the pinned crate knows (`31_0`): the control run shows what that costs
# against 32.1. The result is per test, and the lab compares the two runs test by test: a test that passes on Core
# and fails on ours is a difference, unless KNOWN below names it with its reason.
#
#   bash conformance/labs/rust-harnesses/run.sh [both|core|ours|lock] [work dir]
#
# Fetch step: Core's release by SHA256, corepc by commit (conformance/harness/fetch.py), for `ours` the stock node
# (build_node.sh) and our release binaries, and the crates both suites need, by the lock files: the workspace's own
# Cargo-recent.lock, and for integration_test (outside corepc's workspace, which upstream's CI resolves fresh each run)
# integration_test.Cargo.lock beside this script, made once by `run.sh lock` (it prints the file) and checked by cargo
# with --locked. Then the run, offline.
# Runs ONLY in a throwaway VM with network: kata-run --net ... Never on a workstation.
set -euo pipefail
targets="${1:-both}"
work="${2:-/tmp/rbw-lab}"
case "${targets}" in both) targets="core ours" ;; core | ours | lock) ;; *) echo "usage: run.sh [both|core|ours|lock] [work dir]" >&2; exit 2 ;; esac
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
harness="${root}/conformance/harness"
mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
corepc="${work}/lab-corepc"
logs="${work}/rust-logs"
results="${work}/rust-results"
rm -rf "${logs}" "${results}"
mkdir -p "${logs}" "${results}"
FEATURE=31_0
jobs="$(nproc)"
[[ "${jobs}" -gt 4 ]] && jobs=4
# LAB_SUITES picks the suites (bitcoind, integration) for a narrower run while a finding is looked at.
suites="${LAB_SUITES:-bitcoind integration}"
FAILURES_SHOWN=12
# Tests that pass on Core and may fail on ours, each with its reason (spec milestone or a written-up node gap).
# The names are `<test binary>::<test>`: `lib::` for the bitcoind crate's own tests, the file name for integration_test's.
KNOWN=(
    "zmq::|the ZMQ publisher is M3 (spec/10)"
    "lib::test::zmq_interface_enabled|the ZMQ publisher is M3 (spec/10)"
    "lib::test::test_getindexinfo|it asks for version 210000; the node reports its own 190000 until the operator raises it (spec/01 TR-090, decision D-a)"
)

# Logs are printed only through this: no address, key, descriptor or long hex string leaves the VM.
redact() {
    sed -E \
        -e 's/\b(bc|tb|bcrt)1[ac-hj-np-z02-9]{8,}/<addr>/g' \
        -e 's/\b[tuvxyzTUVXYZ](pub|prv)[1-9A-HJ-NP-Za-km-z]{20,}/<key>/g' \
        -e 's/\b[mn2][1-9A-HJ-NP-Za-km-z]{25,34}\b/<addr>/g' \
        -e 's/[0-9a-fA-F]{40,}/<hex>/g' \
        -e 's/\b(wpkh|wsh|sh|tr|pkh|addr|raw|combo|multi|sortedmulti|rawtr)\([^ ]*/\1(<desc>/g' |
        cut -c1-300
}
show() { echo "-- ${1##*/} (last ${2} lines)"; tail -n "$2" "$1" 2>/dev/null | redact || true; }

# ---- fetch ----------------------------------------------------------------------------------------------------------
echo "== fetch"
python3 "${harness}/fetch.py" --dest "${work}" --release --lab corepc
core_bin="${work}/core-release/bin"
export CARGO_TARGET_DIR="${work}/corepc-target"
cp "${corepc}/Cargo-recent.lock" "${corepc}/Cargo.lock"
lock="${here}/integration_test.Cargo.lock"
if [[ "${targets}" == lock ]]; then
    rm -f "${corepc}/integration_test/Cargo.lock"
    cargo generate-lockfile --manifest-path "${corepc}/integration_test/Cargo.toml"
    echo "== integration_test.Cargo.lock (sha256 $(sha256sum <"${corepc}/integration_test/Cargo.lock" | cut -c1-64))"
    echo "-----BEGIN LOCK-----"
    cat "${corepc}/integration_test/Cargo.lock"
    echo "-----END LOCK-----"
    exit 0
fi
[[ -f "${lock}" ]] || { echo "no ${lock##*/}: make it with run.sh lock" >&2; exit 3; }
cp "${lock}" "${corepc}/integration_test/Cargo.lock"
cargo fetch --locked --manifest-path "${corepc}/Cargo.toml" >"${logs}/fetch-workspace.log" 2>&1 || { show "${logs}/fetch-workspace.log" 30; exit 3; }
cargo fetch --locked --manifest-path "${corepc}/integration_test/Cargo.toml" >"${logs}/fetch-integration.log" 2>&1 \
    || { show "${logs}/fetch-integration.log" 30; exit 3; }

ours_bin="${work}/ours-bin"
if [[ " ${targets} " == *" ours "* ]]; then
    bash "${harness}/build_node.sh" "${work}" 2>&1 | redact
    echo "== building our release binaries"
    # How the bundled SQLite is built (spec/05 WF-028).
    # shellcheck disable=SC1091
    source "${root}/tools/sqlite-flags.sh"
    (cd "${root}" && CARGO_TARGET_DIR="${work}/target" cargo build --locked --release \
        -p rbw-launcher -p rbw-edge -p rbw-util -p rbw-chain -p rbw-walletd 2>&1 | tail -2)
    # The product, as a user installs it: the launcher as `bitcoind`, the rest and the node beside it.
    rm -rf "${ours_bin}" && mkdir -p "${ours_bin}"
    cp "${work}/target/release/rbw-launcher" "${ours_bin}/bitcoind"
    for b in rbw-edge rbw-util rbw-chain rbw-walletd; do cp "${work}/target/release/${b}" "${ours_bin}/${b}"; done
    cp "${work}/node/rbitcoin-node" "${ours_bin}/rbitcoin-node"
fi

# ---- the run: nothing below fetches ---------------------------------------------------------------------------------
export CARGO_NET_OFFLINE=true BITCOIND_SKIP_DOWNLOAD=1
echo "== building the suites (corepc $(git -C "${corepc}" rev-parse --short=12 HEAD), feature ${FEATURE}, $(cargo --version))"
if [[ " ${suites} " == *" bitcoind "* ]]; then
    cargo test --locked --offline --manifest-path "${corepc}/Cargo.toml" -p bitcoind --features "${FEATURE}" --no-run \
        >"${logs}/build-bitcoind.log" 2>&1 || { show "${logs}/build-bitcoind.log" 40; exit 4; }
fi
if [[ " ${suites} " == *" integration "* ]]; then
    cargo test --locked --offline --manifest-path "${corepc}/integration_test/Cargo.toml" --features "${FEATURE}" --no-run \
        >"${logs}/build-integration.log" 2>&1 || { show "${logs}/build-integration.log" 40; exit 4; }
fi
# The harness makes each node's datadir under the temporary directory: a local filesystem, as our wallets need (spec/05
# WF-174); the guest's shared disk is FUSE. Both targets get the same place.
if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" != tmpfs ]]; then
    echo "/dev/shm is not a tmpfs: no local filesystem for the nodes" >&2
    exit 4
fi

suite() { # target name manifest [cargo args]
    local target=$1 name=$2 manifest=$3 bin
    shift 3
    case "${target}" in core) bin="${core_bin}/bitcoind" ;; ours) bin="${ours_bin}/bitcoind" ;; esac
    local tmp="/dev/shm/rbw-rust/${target}-${name}"
    rm -rf "${tmp}" && mkdir -p "${tmp}"
    local started=${SECONDS} rc=0
    TMPDIR="${tmp}" BITCOIND_EXE="${bin}" timeout 1200 cargo test --locked --offline --manifest-path "${manifest}" "$@" \
        --features "${FEATURE}" --no-fail-fast -- --test-threads "${jobs}" >"${logs}/${target}-${name}.log" 2>&1 || rc=$?
    rm -rf "${tmp}"
    # libtest's own lines, `test <name> ... ok|FAILED|ignored`, named by the test binary cargo says it is running
    # (`Running tests/zmq.rs (...)`): each file of integration_test/tests is a binary of its own.
    python3 -I - "${logs}/${target}-${name}.log" "${target}" "${name}" >>"${results}/${target}.txt" <<'PY'
import re
import sys

log, target, suite = sys.argv[1:4]
binary = "?"
for line in open(log, encoding="utf-8", errors="replace"):
    running = re.match(r"^\s*Running (?:unittests )?(\S+)", line)
    if running:
        binary = re.sub(r"\.rs$", "", running.group(1).split("/")[-1])
        continue
    if re.match(r"^\s*Doc-tests ", line):
        binary = "doc"
        continue
    test = re.match(r"^test (.+?) \.\.\. (ok|FAILED|ignored)\b", line)
    if test:
        result = {"ok": "passed", "FAILED": "failed"}.get(test.group(2), test.group(2))
        print(f"TEST {target} {suite} {result} {binary}::{test.group(1)}")
PY
    local passed failed ignored
    passed=$(grep -c "^TEST ${target} ${name} passed " "${results}/${target}.txt" || true)
    failed=$(grep -c "^TEST ${target} ${name} failed " "${results}/${target}.txt" || true)
    ignored=$(grep -c "^TEST ${target} ${name} ignored " "${results}/${target}.txt" || true)
    echo "SUITE ${target} ${name} passed=${passed} failed=${failed} ignored=${ignored} exit=${rc} $((SECONDS - started)) s"
    [[ ${rc} == 124 ]] && echo "  the suite was stopped at 1200 s" && show "${logs}/${target}-${name}.log" 30
    if [[ ${failed} -gt 0 ]]; then
        # The first lines of the first failures, and every distinct error line a node wrote to the stderr the harness
        # passes through (stdout it drops).
        echo "-- ${target} ${name}: the first lines of the first ${FAILURES_SHOWN} failures"
        awk -v n="${FAILURES_SHOWN}" '/^---- .* stdout ----$/ {k++; c = 0} k > 0 && k <= n && c < 6 {print; c++}' \
            "${logs}/${target}-${name}.log" | redact
        echo "-- ${target} ${name}: distinct error lines"
        grep -E '^(Error|error|EXCEPTION|thread .* panicked)' "${logs}/${target}-${name}.log" | grep -v '^error: test failed' |
            sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -n 20 | redact
    fi
}

for target in ${targets}; do
    echo
    case "${target}" in
    core) echo "== ${target}: Bitcoin Core $("${core_bin}/bitcoind" -version | head -1 | sed 's/.* version //')" ;;
    ours) echo "== ${target}: our launcher as bitcoind, $("${ours_bin}/bitcoind" -version | head -1), node $("${ours_bin}/rbitcoin-node" --version)" ;;
    esac
    : >"${results}/${target}.txt"
    [[ " ${suites} " == *" bitcoind "* ]] && suite "${target}" bitcoind "${corepc}/Cargo.toml" -p bitcoind
    [[ " ${suites} " == *" integration "* ]] && suite "${target}" integration "${corepc}/integration_test/Cargo.toml"
done

echo
echo "== summary (corepc $(git -C "${corepc}" describe --tags --always 2>/dev/null || echo pinned), feature ${FEATURE})"
known_file="${results}/known.txt"
printf '%s\n' "${KNOWN[@]}" >"${known_file}"
rc=0
# shellcheck disable=SC2086
python3 -I - "${results}" "${known_file}" "${logs}" ${targets} >"${results}/summary.txt" <<'PY' || rc=$?
import re
import sys
from pathlib import Path

results, known_file, logs, targets = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4:]


def why_failed(target, suite, name):
    """The panic message of a failed test, from its `---- <test> stdout ----` block."""
    test = name.split("::", 1)[1]
    lines = (logs / f"{target}-{suite}.log").read_text(encoding="utf-8", errors="replace").splitlines()
    try:
        start = lines.index(f"---- {test} stdout ----")
    except ValueError:
        return "no output block"
    for i in range(start + 1, min(start + 12, len(lines))):
        if re.search(r" panicked at ", lines[i]) and i + 1 < len(lines):
            return lines[i + 1].strip()[:240]
    return "no panic line"

known = [line.split("|", 1) for line in known_file.read_text().splitlines() if line]
outcome = {}
for t in targets:
    for line in (results / f"{t}.txt").read_text().splitlines():
        _, target, suite, result, test = line.split(" ", 4)
        outcome[(target, suite, test)] = result
for t in targets:
    for suite in sorted({s for (target, s, _) in outcome if target == t}):
        counts = {}
        for (target, s, _), result in outcome.items():
            if target == t and s == suite:
                counts[result] = counts.get(result, 0) + 1
        print(f"{t:<5} {suite:<12} " + " ".join(f"{k}={counts.get(k, 0)}" for k in ("passed", "failed", "ignored")))
if len(targets) == 2:
    core, ours = targets
    tests = sorted({(s, n) for (_, s, n) in outcome})
    differ = [(s, n) for (s, n) in tests if outcome.get((core, s, n)) != outcome.get((ours, s, n))]
    unexplained = []
    print(f"tests with another outcome on {ours} than on {core}: {len(differ)}")
    for s, n in differ:
        why = next((reason for prefix, reason in known if n.startswith(prefix)), None)
        a, b = outcome.get((core, s, n), "-"), outcome.get((ours, s, n), "-")
        print(f"  {s} {n}: {a} -> {b}" + (f" (known: {why})" if why else ""))
        if not why and b != "passed":
            unexplained.append(n)
            if b == "failed":
                print(f"      {why_failed(ours, s, n)}")
    print(f"differences not in KNOWN: {len(unexplained)}")
    sys.exit(1 if unexplained else 0)
sys.exit(0)
PY
redact <"${results}/summary.txt"
exit "${rc}"
