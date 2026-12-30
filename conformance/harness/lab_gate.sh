#!/usr/bin/env bash
# Run Core's functional tests of one gate against OUR binaries and the stock rbitcoin node.
#
#   bash conformance/harness/lab_gate.sh <gate> [work dir] [test name...]
#
# <gate> is one of the inventory's gates (G-a, G-b, G-c, M1, ...): every in-scope row of that gate and of the
# earlier ones is run from the v32.1 tree, in expected-fail mode until rows are marked `run` (spec/09 CF-022,
# CF-028). With test names, only those are run, with wallets if the gate is M1 or later. `M1-faults` runs the
# first tranche's `run` rows through the fault proxy, repeated as many times as `RBW_FAULT_PASSES` says
# (3; `RBW_FAULT_LATENCY_MS` 5, `RBW_FAULT_503_EVERY` 20: spec/09 CF-061). Without test names both also run
# TRANCHE_ORACLES, the gates from M1 on once and `M1-faults` in every pass. The pieces:
#   - Bitcoin Core's release (for the stock bitcoin-cli) and its test tree, fetched by pin;
#   - the old Core releases of pins.toml, when the run selects a row with profile previous-releases (M4), into
#     <work dir>/releases, which the tests are given as PREVIOUS_RELEASES_DIR;
#   - the stock node, built from source at the pinned commit (build_node.sh);
#   - our conformance binaries, built here in release mode: the launcher is installed as `bitcoind`, with the
#     edge, `rbw-util`, `rbw-chain` and `rbw-walletd` (the product's: they have no conformance build) and the node beside it, which
#     is where the launcher looks for them.
# `--v2transport` and the timeout factor are upstream's (rbitcoin:scripts/core-functional/run.sh:140-146): the node speaks BIP324 v2
# only and closes a v1 connection.
# Runs ONLY in a throwaway VM with network (kata-run --net). Prints the summary between marker lines.
set -euo pipefail
gate="${1:?usage: lab_gate.sh <gate> [work dir] [test name...]}"
work="${2:-/tmp/rbw-lab}"
shift || true
shift || true
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../.." && pwd)"
jobs="$(nproc)"
[[ "${jobs}" -gt 8 ]] && jobs=8
# Room on /dev/shm for one job: its nodes' datadirs, copied from the cache, and their wallets.
SHM_PER_JOB_KIB=$((1536 * 1024))
# Our scripts that stand for a test of the first tranche which cannot pass on this node, `wallet_basic` (spec/10 M1,
# spec/11 U55). That test's row is a `skip`, so no selection of rows brings them in.
TRANCHE_ORACLES=(basic_cases.py)
# CF-061: the fault proxy's settings for `M1-faults`.
fault_passes="${RBW_FAULT_PASSES:-3}"
fault_latency="${RBW_FAULT_LATENCY_MS:-5}"
fault_every="${RBW_FAULT_503_EVERY:-20}"
if [[ "${gate}" == M1-faults ]]; then
    [[ "${fault_passes}" =~ ^[1-9][0-9]*$ ]] || { echo "RBW_FAULT_PASSES must be a positive integer, not '${fault_passes}'" >&2; exit 2; }
    [[ "${fault_latency}" =~ ^[0-9]+([.][0-9]+)?$ ]] || { echo "RBW_FAULT_LATENCY_MS must be a non-negative number, not '${fault_latency}'" >&2; exit 2; }
    [[ "${fault_every}" =~ ^[0-9]+$ ]] || { echo "RBW_FAULT_503_EVERY must be a non-negative integer, not '${fault_every}'" >&2; exit 2; }
fi

# Whether a selected row has profile previous-releases: a gate runs its rows and those of the earlier gates.
wants_releases() {
    python3 - "${root}" "${gate}" "$@" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / "conformance" / "tools"))
import inventory as inv
gate, names = sys.argv[2], set(sys.argv[3:])
rows = [r for r in inv.load_toml(inv.INVENTORY)["test"] if r.get("profile") == "previous-releases"]
if gate == "oracles":
    # The oracles that start an older release beside ours (spec/09 §6, CF-044).
    sys.exit(0 if "old_core.py" in names else 1)
if names:
    hit = any(r["name"] in names for r in rows)
else:
    upto = inv.GATES.index(gate) if gate in inv.GATES else -1
    hit = any(r.get("gate") in inv.GATES[: upto + 1] for r in rows)
sys.exit(0 if hit else 1)
PY
}
fetch_releases=()
releases=()
if wants_releases "$@"; then
    fetch_releases=(--previous-releases)
    releases=(--previous-releases "${work}/releases")
fi
python3 "${here}/fetch.py" --dest "${work}" --release --tree v32_1 "${fetch_releases[@]}"
bash "${here}/build_node.sh" "${work}"

echo "== building our conformance binaries"
# How the bundled SQLite is built, when a binary has one (spec/05 WF-028).
source "${root}/tools/sqlite-flags.sh"
( cd "${root}" && CARGO_TARGET_DIR="${work}/target" cargo build --locked --release \
    -p rbw-launcher-conformance -p rbw-edge-conformance -p rbw-util -p rbw-chain -p rbw-walletd 2>&1 | tail -2 )
bin="${work}/bin"
rm -rf "${bin}" && mkdir -p "${bin}"
cp "${work}/target/release/rbw-launcher-conformance" "${bin}/bitcoind"
cp "${work}/target/release/rbw-edge-conformance" "${bin}/rbw-edge-conformance"
cp "${work}/target/release/rbw-util" "${bin}/rbw-util"
cp "${work}/target/release/rbw-chain" "${bin}/rbw-chain"
cp "${work}/target/release/rbw-walletd" "${bin}/rbw-walletd"
cp "${work}/node/rbitcoin-node" "${bin}/rbitcoin-node"
if [[ "${gate}" == M1-faults ]]; then
    # CF-061: the launcher starts the proxy, which starts the real node as rbitcoin-node.real. Every path is
    # absolute: the launcher clears the node's environment to PATH alone (LA-062).
    mv "${bin}/rbitcoin-node" "${bin}/rbitcoin-node.real"
    python="$(python3 -c 'import sys; print(sys.executable)')"
    work_abs="$(cd "${work}" && pwd)"
    bin_abs="$(cd "${bin}" && pwd)"
    : > "${work_abs}/fault-proxy.log"
    cat > "${bin}/rbitcoin-node" <<EOF
#!/bin/sh
exec "${python}" "${here}/fault_proxy.py" --node "${bin_abs}/rbitcoin-node.real" \\
    --latency-ms "${fault_latency}" --503-every "${fault_every}" \\
    --log "${work_abs}/fault-proxy.log" -- "\$@"
EOF
    chmod +x "${bin}/rbitcoin-node"
fi
# Core's tests name backup and restore files outside the wallet folder: the launcher opens them for the confined wallet
# processes (spec/06 SE-053), so they run with the product's path rules. (CM-029, which left the processes unconfined
# here until then, is retired.)
for tool in bitcoin-cli bitcoin-tx bitcoin-util; do
    cp "${work}/core-release/bin/${tool}" "${bin}/${tool}"
done
# The name the launcher prints is the name the tests are told to expect (profiles with client = "ours"). For the
# profiles with client = "core" the runner writes the file beside the launcher that makes it print that name.
name="$("${bin}/bitcoind" -version | head -1 | sed 's/ daemon version .*//')"
echo "client name: ${name}"
# spec/05 WF-174: wallets are refused on network and FUSE filesystems.
echo "filesystem of ${work}: $(stat -f -c %T "${work}")"
# Core's tests make their datadirs, wallets included, under the runner's --tmpdirprefix. In the guest that is the
# shared FUSE disk, where walletd refuses a wallet as it would for a user (WF-174), so every wallet test failed at
# `createwallet` (lab of 2026-12-02). The tests get a local filesystem at a short path instead (unix socket paths under
# the runner come within a few bytes of their 108-byte limit), in this order: a tmpfs mounted there, capped (the job
# is root, but the agentrun guest's job may not mount: lab of 2026-12-06); /dev/shm behind a link of the same length,
# with fewer jobs, one per SHM_PER_JOB_KIB of its room (the guest's 4 GiB were full 7 s into a run of 8 jobs as the
# cached datadirs were copied, pipeline 8740: rbitcoin's store allocates its files ahead, and a copy fills them in;
# on the shared disk instead the nodes took a median 20 s and up to 172 s to start, and four scripts timed out in
# `generatetoaddress`, pipeline 8749);
# and only when neither is there, the shared disk with the conformance build told to open wallets
# on it (conformance/conformance-mode.toml CM-027), which this prints. The runner removes each group's test
# directories once it has their logs, so the cap holds one group's worth.
refused_fs() {
    case "$(stat -f -L -c %T "$1")" in
        fuse* | nfs* | smb* | cifs | v9fs | afs | ceph) return 0 ;;
        *) return 1 ;;
    esac
}
shared_fs_file="${bin}/rbw-conformance-shared-fs"
rm -f "${shared_fs_file}"
tests_dir=/tmp/f
mkdir -p "${tests_dir}"
if refused_fs "${tests_dir}" && [[ "$(id -u)" == 0 ]] && ! mountpoint -q "${tests_dir}"; then
    mount -t tmpfs -o size=4g,mode=1777 rbw-tests "${tests_dir}" 2>/dev/null \
        || echo "tmpfs at ${tests_dir}: this job may not mount"
fi
if refused_fs "${tests_dir}"; then
    shm_kib="$( (df -k --output=avail /dev/shm 2>/dev/null || true) | tail -1 | tr -dc 0-9)"
    echo "/dev/shm: $(stat -f -c %T /dev/shm 2>/dev/null || echo missing), ${shm_kib:-0} KiB free"
    shm_jobs=$((${shm_kib:-0} / SHM_PER_JOB_KIB))
    if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" == tmpfs ]] && ((shm_jobs >= 1)) \
        && [[ ! -e /tmp/s || -L /tmp/s ]]; then
        mkdir -p /dev/shm/rbw-f
        ln -sfn /dev/shm/rbw-f /tmp/s
        tests_dir=/tmp/s
        ((shm_jobs < jobs)) && jobs="${shm_jobs}"
        echo "/dev/shm for the tests: ${jobs} jobs"
    fi
fi
if refused_fs "${tests_dir}"; then
    : >"${shared_fs_file}"
    echo "NO LOCAL FILESYSTEM for the tests: wallets open on $(stat -f -L -c %T "${tests_dir}") (CM-027)"
fi
echo "filesystem of ${tests_dir}: $(stat -f -L -c %T "${tests_dir}")"
hash_files=(bitcoind rbw-edge-conformance rbw-util rbw-chain rbw-walletd rbitcoin-node bitcoin-cli)
[[ -f "${bin}/rbitcoin-node.real" ]] && hash_files+=(rbitcoin-node.real)
( cd "${bin}" && sha256sum "${hash_files[@]}" | cut -c1-80 )

# run_oracles <out dir> <script...>: scripts of conformance/oracles/ on our binaries and the node beside them.
run_oracles() {
    local out="$1"
    shift
    python3 "${here}/run_oracle.py" --tree-dir "${work}/tree-v32_1" --bindir "${bin}" \
        --core-release "${work}/core-release" --client-name "${name}" \
        --client-name-file "${bin}/rbw-conformance-client-name" --no-wallet-file "${bin}/rbw-conformance-no-wallet" \
        --out "${out}" --tmpdirprefix "${tests_dir}" --pass-arg=--v2transport --timeout-factor 4 \
        "${releases[@]}" "$@"
}

# `lab_gate.sh M1-faults`: the first tranche's `run` rows and TRANCHE_ORACLES, repeated through the fault proxy (spec/09
# CF-061). With test names, only those, with wallets: to look at one finding again. Each named test must then pass under the faults,
# a `skip` row too, which the runner alone would count as an expected failure (CF-028). The run is red as well when
# no node went through the proxy, or when the proxy was to refuse requests and refused none: then the faults were not
# tried, whatever the tests say.
if [[ "${gate}" == M1-faults ]]; then
    rm -rf "${work}/out-M1-faults-pass"*
    fault_select=(--first-tranche --scope run)
    if [[ $# -gt 0 ]]; then
        fault_select=()
        for test in "$@"; do fault_select+=(--name "${test}"); done
    fi
    rc=0
    for (( pass = 1; pass <= fault_passes; pass++ )); do
        echo "== M1-faults pass ${pass}/${fault_passes}: latency ${fault_latency} ms, 503 every ${fault_every} requests of each client"
        out="${work}/out-M1-faults-pass${pass}"
        python3 "${here}/run_functional.py" --tree v32_1 --tree-dir "${work}/tree-v32_1" --bindir "${bin}" \
            "${fault_select[@]}" --wallet --client-name "${name}" \
            --client-name-file "${bin}/rbw-conformance-client-name" --no-wallet-file "${bin}/rbw-conformance-no-wallet" \
            --prebuild-cache --out "${out}" "${releases[@]}" \
            --pass-arg=--v2transport --jobs "${jobs}" --timeout-factor 4 \
            --label "ours-M1-faults-on-v32_1-pass${pass}" --emit --emit-logs "${RBW_EMIT_LOGS:-60}" --emit-node-logs "${RBW_EMIT_NODE_LOGS:-120}" \
            --tmpdirprefix "${tests_dir}" || rc=$?
        if [[ $# -gt 0 ]]; then
            python3 - "${out}/summary.json" <<'PY' || rc=1
import json
import sys
tests = json.load(open(sys.argv[1], encoding="utf-8"))["tests"]
red = [t["name"] for t in tests if t["result"] != "pass"]
for name in red:
    print(f"   {name}: not green under faults")
sys.exit(1 if red or not tests else 0)
PY
        else
            run_oracles "${out}-oracles" "${TRANCHE_ORACLES[@]}" || rc=1
        fi
    done
    log="${work_abs}/fault-proxy.log"
    starts=0
    injected=0
    if [[ -f "${log}" ]]; then
        starts="$(grep -c ' start node=' "${log}" || true)"
        injected="$(grep -c '503 injected' "${log}" || true)"
        echo "== fault proxy: ${starts} node starts, ${injected} injected 503s, $(grep -c ' exit status=' "${log}" || true) exits"
    fi
    if [[ "${starts}" == 0 ]] || { [[ ! "${fault_every}" =~ ^0+$ ]] && [[ "${injected}" == 0 ]]; }; then
        echo "== fault proxy: no node went through the proxy, or it refused no request: the faults were not tried"
        rc=1
    fi
    exit "${rc}"
fi

# `lab_gate.sh oracles <work dir> <script...>`: our own oracle scripts (conformance/oracles/) instead of Core's tests,
# with the 32.1 release beside our binaries, and for old_core.py the older releases too (spec/09 §6).
if [[ "${gate}" == oracles ]]; then
    # The product's launcher and edge as well, for the oracles that must run the product (canaries.py, CF-090):
    # with the rest beside them, where the product launcher looks.
    ( cd "${root}" && CARGO_TARGET_DIR="${work}/target" cargo build --locked --release -p rbw-launcher -p rbw-edge 2>&1 | tail -2 )
    product="${bin}/product"
    rm -rf "${product}" && mkdir -p "${product}"
    for b in rbw-launcher rbw-edge rbw-util rbw-chain rbw-walletd; do cp "${work}/target/release/${b}" "${product}/${b}"; done
    cp "${work}/node/rbitcoin-node" "${product}/rbitcoin-node"
    export RBW_PRODUCT_BIN="${product}"
    run_oracles "${work}/out-oracles" "$@"
    exit $?
fi

select=(--gate "${gate}")
label="ours-${gate}-on-v32_1"
if [[ $# -gt 0 ]]; then
    select=()
    for test in "$@"; do select+=(--name "${test}"); done
    # The gates from M1 on are with wallets.
    case "${gate}" in M*) select+=(--wallet) ;; *) select+=(--no-wallet) ;; esac
    label="ours-named-on-v32_1"
fi
rc=0
python3 "${here}/run_functional.py" --tree v32_1 --tree-dir "${work}/tree-v32_1" --bindir "${bin}" \
    "${select[@]}" --client-name "${name}" \
    --client-name-file "${bin}/rbw-conformance-client-name" --no-wallet-file "${bin}/rbw-conformance-no-wallet" --prebuild-cache --out "${work}/out-${gate}" "${releases[@]}" \
    --pass-arg=--v2transport --jobs "${jobs}" --timeout-factor 4 --label "${label}" --emit --emit-logs "${RBW_EMIT_LOGS:-60}" --emit-node-logs "${RBW_EMIT_NODE_LOGS:-120}" \
    --tmpdirprefix "${tests_dir}" || rc=$?
if [[ $# -eq 0 && "${gate}" == M* ]]; then
    run_oracles "${work}/out-${gate}-oracles" "${TRANCHE_ORACLES[@]}" || rc=1
fi
# What one node's cached datadir takes, used and as its files say: the measure for SHM_PER_JOB_KIB.
cache="${work}/out-${gate}/cache/node0"
if [[ -d "${cache}" ]]; then
    echo "cached node0: $(du -sk "${cache}" | cut -f1) KiB used, $(du -sk --apparent-size "${cache}" | cut -f1) KiB apparent"
fi
exit "${rc}"
