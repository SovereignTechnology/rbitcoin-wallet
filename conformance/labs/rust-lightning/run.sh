#!/usr/bin/env bash
# The rust-lightning lab (spec/09 section 10): the test suite of rust-lightning that spawns bitcoind, unpatched, with
# our launcher as that bitcoind. rust-lightning is LDK, the Lightning implementation, at the release tag of
# [lab.rust-lightning] (conformance/pins.toml). Of its crates only lightning-transaction-sync starts a node for its
# tests: its integration tests give each test a regtest `bitcoind` (through corepc-node) and an `electrs` (through
# electrsd), fund themselves from the bitcoind's own wallet, and sync LDK's `Confirm` interface over Esplora or Electrum
# through a reorganisation. They run as rust-lightning's CI runs them (ci/ci-tx-sync-tests.sh), `cargo test` once per
# client feature (esplora-blocking, esplora-async, esplora-async-https, electrum), twice:
#
#   core   BITCOIND_EXE = Bitcoin Core 32.1 (the control run)
#   ours   BITCOIND_EXE = our launcher, installed as `bitcoind` in front of the stock rbitcoin node
#
# Both with ELECTRS_EXE = the electrs release rust-lightning's CI downloads ([[lab.rust-lightning.file]]), which imports
# blocks over the bitcoind's JSON-RPC (electrsd passes --jsonrpc-import) and so runs against either. There is no shim
# and no faucet.
#
# One argument is added to both, -deprecatedrpc=bip125 (LAB_BIP125=0 leaves it out): the suite's RPC client is
# corepc's, built for Core 28, whose `gettransaction` always has `bip125-replaceable`; Core 32 leaves it out unless
# asked (core:src/wallet/rpc/transactions.cpp:59-68), and so does our wallet.
#
# The result is per test, and the lab compares the two runs test by test: a test that passes on Core and fails on ours
# is a difference, unless KNOWN below names it with its reason.
#
#   bash conformance/labs/rust-lightning/run.sh [both|core|ours|lock] [work dir]
#
# Fetch step: Core's release and electrs by SHA256, rust-lightning by commit (conformance/harness/fetch.py), the crates
# by tx-sync.Cargo.lock beside this script (lightning-transaction-sync is outside rust-lightning's workspace and has no
# lock file; `run.sh lock` makes one in a VM and prints it, and cargo checks it with --locked), for `ours` the stock node
# (build_node.sh) and our release binaries, and the Debian packages the build needs where the guest lacks them. Then the
# build and the run, offline. Runs ONLY in a throwaway VM with network: kata-run --net ... Never on a workstation.
set -euo pipefail
targets="${1:-both}"
work="${2:-/tmp/rbw-lab}"
case "${targets}" in both) targets="core ours" ;; core | ours | lock) ;; *) echo "usage: run.sh [both|core|ours|lock] [work dir]" >&2; exit 2 ;; esac
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
harness="${root}/conformance/harness"
mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
rl="${work}/lab-rust-lightning"
txsync="${rl}/lightning-transaction-sync"
electrs="${work}/lab-rust-lightning-files/electrs"
logs="${work}/rl-logs"
results="${work}/rl-results"
rm -rf "${logs}" "${results}"
mkdir -p "${logs}" "${results}"
# The client features, each a `cargo test` of its own as upstream's CI runs them. LAB_FEATURES picks some and
# LAB_TEST_ARGS passes libtest a filter, for a narrower run while a finding is looked at:
# LAB_FEATURES=electrum LAB_TEST_ARGS=test_electrum_syncs.
read -r -a features <<<"${LAB_FEATURES:-esplora-blocking esplora-async esplora-async-https electrum}"
read -r -a test_args <<<"${LAB_TEST_ARGS:-}"
# The same number of test threads on both sides, at most four.
jobs="$(nproc)"
[[ "${jobs}" -gt 4 ]] && jobs=4
# Each test binary is stopped after this long, so a test that hangs costs its binary and not the run; its tests
# without a result count as missing. The whole of one feature's run is stopped after SUITE_TIMEOUT.
BINARY_TIMEOUT="${LAB_BINARY_TIMEOUT:-600}"
SUITE_TIMEOUT="${LAB_SUITE_TIMEOUT:-900}"
FAILURES_SHOWN=12
# How many lines of each of those failures' panics are shown.
FAILURE_LINES="${LAB_FAILURE_LINES:-6}"
# Tests that pass on Core and may fail on ours, each with its reason (a spec milestone, a decision, or a written-up node
# gap). The names are `<feature>/<test binary>::<test>` (txsync_results.py); a trailing `::` names every test of a
# binary, a leading `*/` every feature.
KNOWN=()

# Logs are printed only through this: no address, key, descriptor, PSBT, mnemonic or long hex string leaves the VM.
redact() {
    sed -E \
        -e 's/\b(bc|tb|bcrt)1[ac-hj-np-z02-9]{8,}/<addr>/g' \
        -e 's/\b[tuvxyzTUVXYZ](pub|prv)[1-9A-HJ-NP-Za-km-z]{20,}/<key>/g' \
        -e 's/\b[mn2][1-9A-HJ-NP-Za-km-z]{25,34}\b/<addr>/g' \
        -e 's/\b[cKL5][1-9A-HJ-NP-Za-km-z]{50,51}\b/<key>/g' \
        -e 's/[0-9a-fA-F]{40,}/<hex>/g' \
        -e 's/[A-Za-z0-9+\/]{40,}={0,2}/<b64>/g' \
        -e 's/\b(wpkh|wsh|sh|tr|pkh|addr|raw|combo|multi|sortedmulti|rawtr)\([^ ]*/\1(<desc>/g' \
        -e 's/\b([a-z]{3,8} ){11,}[a-z]{3,8}\b/<words>/g' |
        cut -c1-300
}
show() { echo "-- ${1##*/} (last ${2} lines)"; tail -n "$2" "$1" 2>/dev/null | redact || true; }

# ---- fetch ----------------------------------------------------------------------------------------------------------
echo "== fetch"
need=()
command -v cc >/dev/null || need+=(build-essential)
[[ -x /usr/bin/kill ]] || need+=(procps)
if [[ ${#need[@]} -gt 0 ]]; then
    echo "apt: ${need[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends "${need[@]}" >/dev/null
fi
python3 "${harness}/fetch.py" --dest "${work}" --release --lab rust-lightning
core_bin="${work}/core-release/bin"
export CARGO_TARGET_DIR="${work}/rl-target"
lock="${here}/tx-sync.Cargo.lock"
if [[ "${targets}" == lock ]]; then
    rm -f "${txsync}/Cargo.lock"
    cargo generate-lockfile --manifest-path "${txsync}/Cargo.toml"
    echo "== tx-sync.Cargo.lock (sha256 $(sha256sum <"${txsync}/Cargo.lock" | cut -c1-64), $(cargo --version))"
    echo "-----BEGIN LOCK-----"
    cat "${txsync}/Cargo.lock"
    echo "-----END LOCK-----"
    exit 0
fi
[[ -f "${lock}" ]] || { echo "no ${lock##*/}: make it with run.sh lock" >&2; exit 3; }
cp "${lock}" "${txsync}/Cargo.lock"
cargo fetch --locked --manifest-path "${txsync}/Cargo.toml" >"${logs}/fetch.log" 2>&1 || { show "${logs}/fetch.log" 30; exit 3; }

ours_bin="${work}/ours-bin"
if [[ " ${targets} " == *" ours "* ]]; then
    bash "${harness}/build_node.sh" "${work}" 2>&1 | redact
    echo "== building our release binaries"
    # How the bundled SQLite is built (spec/05 WF-028), in a subshell, so that the flags reach our build only.
    (
        cd "${root}"
        # shellcheck disable=SC1091
        source tools/sqlite-flags.sh
        CARGO_TARGET_DIR="${work}/target" cargo build --locked --release \
            -p rbw-launcher -p rbw-edge -p rbw-util -p rbw-chain -p rbw-walletd 2>&1 | tail -2
    )
    # The product, as a user installs it: the launcher as `bitcoind`, the rest and the node beside it.
    rm -rf "${ours_bin}" && mkdir -p "${ours_bin}"
    cp "${work}/target/release/rbw-launcher" "${ours_bin}/bitcoind"
    for b in rbw-edge rbw-util rbw-chain rbw-walletd; do cp "${work}/target/release/${b}" "${ours_bin}/${b}"; done
    cp "${work}/node/rbitcoin-node" "${ours_bin}/rbitcoin-node"
fi

# ---- the run: nothing below fetches ---------------------------------------------------------------------------------
# The download switches keep corepc-node's and electrsd's build scripts from fetching Core and electrs, should a
# feature ask for it (the pinned dev-dependencies ask for none): the lab names both executables. RUST_BACKTRACE=1 as
# upstream's CI runs the tests.
unset LIBSQLITE3_FLAGS
export CARGO_NET_OFFLINE=true BITCOIND_SKIP_DOWNLOAD=1 ELECTRSD_SKIP_DOWNLOAD=1 RUST_BACKTRACE=1
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="timeout --kill-after=10 ${BINARY_TIMEOUT}"
echo "== building the suites (rust-lightning $(git -C "${rl}" rev-parse --short=12 HEAD), $(cargo --version), features ${features[*]})"
: >"${results}/list.txt"
for f in "${features[@]}"; do
    started=${SECONDS}
    cargo test --locked --offline --manifest-path "${txsync}/Cargo.toml" --features "${f}" --no-run \
        >"${logs}/build-${f}.log" 2>&1 || { show "${logs}/build-${f}.log" 40; exit 4; }
    cargo test --locked --offline --manifest-path "${txsync}/Cargo.toml" --features "${f}" -- --list --format terse \
        "${test_args[@]}" >"${logs}/list-${f}.log" 2>&1 || { show "${logs}/list-${f}.log" 40; exit 4; }
    python3 -I "${here}/txsync_results.py" list "${logs}/list-${f}.log" "${f}" >>"${results}/list.txt"
    echo "${f}: built in $((SECONDS - started)) s, tests listed: $(grep -c "^${f}/" "${results}/list.txt" || true)"
done
# The harness makes every datadir and electrs database under the temporary directory: a local filesystem, as our
# wallets need (spec/05 WF-174); the guest's shared disk is FUSE. Both targets get the same place.
if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" != tmpfs ]]; then
    echo "/dev/shm is not a tmpfs: no local filesystem for the nodes" >&2
    exit 4
fi
# What BITCOIND_EXE names: a wrapper that writes a line to `starts` beside it for each node the tests start, and
# execs the target's `bitcoind` with the arguments corepc-node gives, then -deprecatedrpc=bip125 unless LAB_BIP125=0.
exec_for() { # target -> path
    local bin w extra=" -deprecatedrpc=bip125"
    case "$1" in core) bin="${core_bin}/bitcoind" ;; ours) bin="${ours_bin}/bitcoind" ;; esac
    [[ "${LAB_BIP125:-1}" == 0 ]] && extra=""
    w="${work}/rl-exec/$1"
    mkdir -p "${w}"
    printf '#!/bin/sh\necho start >>%s/starts\nexec %s "$@"%s\n' "${w}" "${bin}" "${extra}" >"${w}/bitcoind"
    chmod 0755 "${w}/bitcoind"
    echo "${w}/bitcoind"
}
# The pids of processes started from the target's executables or electrs: what the suite left running.
leftovers() { # dir...
    local p exe d
    for p in /proc/[0-9]*; do
        exe="$(readlink "${p}/exe" 2>/dev/null)" || continue
        for d in "$@"; do [[ "${exe}" == "${d}"/* ]] && echo "${p#/proc/}"; done
    done
}

suite() { # target feature
    local target=$1 f=$2 bitcoind_exec tmp rc=0 started=${SECONDS} dir log
    bitcoind_exec="$(exec_for "${target}")"
    case "${target}" in core) dir="${core_bin}" ;; ours) dir="${ours_bin}" ;; esac
    log="${logs}/${target}-${f}.log"
    tmp="/dev/shm/rbw-txsync/${target}-${f}"
    rm -rf "${tmp}" && mkdir -p "${tmp}"
    : >"${bitcoind_exec%/*}/starts"
    TMPDIR="${tmp}" BITCOIND_EXE="${bitcoind_exec}" ELECTRS_EXE="${electrs}" \
        timeout --kill-after=30 "${SUITE_TIMEOUT}" cargo test --locked --offline --manifest-path "${txsync}/Cargo.toml" \
        --features "${f}" --no-fail-fast -- --test-threads "${jobs}" "${test_args[@]}" >"${log}" 2>&1 || rc=$?
    python3 -I "${here}/txsync_results.py" parse "${log}" "${target}" "${f}" >>"${results}/${target}.txt"
    local passed failed ignored left nodes
    passed=$(grep -c "^TEST ${target} passed ${f}/" "${results}/${target}.txt" || true)
    failed=$(grep -c "^TEST ${target} failed ${f}/" "${results}/${target}.txt" || true)
    ignored=$(grep -c "^TEST ${target} ignored ${f}/" "${results}/${target}.txt" || true)
    nodes=$(wc -l <"${bitcoind_exec%/*}/starts")
    echo "SUITE ${target} ${f} passed=${passed} failed=${failed} ignored=${ignored} nodes=${nodes} exit=${rc} $((SECONDS - started)) s"
    [[ ${rc} == 124 || ${rc} == 137 ]] && echo "  the run was stopped at ${SUITE_TIMEOUT} s" && show "${log}" 30
    grep -E 'exit status: 1(24|37)\)' "${log}" | sed 's/^/  stopped by the binary timeout: /' | redact || true
    # Every process the run started should be gone with its test environment.
    sleep 2
    mapfile -t left < <(leftovers "${dir}" "${electrs%/*}")
    if [[ ${#left[@]} -gt 0 ]]; then
        echo "  processes left running after the run: ${#left[@]} (stopped now)"
        kill -TERM "${left[@]}" 2>/dev/null || true
        sleep 5
        kill -KILL "${left[@]}" 2>/dev/null || true
    fi
    rm -rf "${tmp}"
    if [[ ${failed} -gt 0 ]]; then
        # The panic of each of the first failures (its output starts with the sync client's own log lines), and every
        # distinct error line in the log.
        echo "-- ${target} ${f}: the panics of the first ${FAILURES_SHOWN} failures"
        awk -v n="${FAILURES_SHOWN}" -v m="${FAILURE_LINES}" '
            /^---- .* stdout ----$/ {k++; c = 0; if (k <= n) print; next}
            k > 0 && k <= n && / panicked at / {c = m}
            k > 0 && k <= n && c > 0 {print; c--}' "${log}" | redact
        echo "-- ${target} ${f}: distinct error lines"
        grep -E '^(Error|error|EXCEPTION|thread .* panicked)' "${log}" | grep -v '^error: test failed' |
            sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -n 20 | redact
    fi
}

for target in ${targets}; do
    echo
    case "${target}" in
    core) echo "== ${target}: Bitcoin Core $("${core_bin}/bitcoind" -version | head -1 | sed 's/.* version //'), electrs esplora_a33e97e1" ;;
    ours) echo "== ${target}: our launcher as bitcoind, $("${ours_bin}/bitcoind" -version | head -1), node $("${ours_bin}/rbitcoin-node" --version), electrs esplora_a33e97e1" ;;
    esac
    if [[ "${LAB_BIP125:-1}" == 0 ]]; then echo "   ${jobs} test threads"; else echo "   with -deprecatedrpc=bip125, ${jobs} test threads"; fi
    : >"${results}/${target}.txt"
    cp "${results}/list.txt" "${results}/${target}.list"
    for f in "${features[@]}"; do suite "${target}" "${f}"; done
done

echo
echo "== summary (rust-lightning $(git -C "${rl}" rev-parse --short=12 HEAD), lightning-transaction-sync, features ${features[*]})"
known_file="${results}/known.txt"
printf '%s\n' "${KNOWN[@]}" >"${known_file}"
rc=0
# shellcheck disable=SC2086
python3 -I "${here}/txsync_results.py" summary "${results}" "${known_file}" "${logs}" ${targets} >"${results}/summary.txt" || rc=$?
redact <"${results}/summary.txt"
exit "${rc}"
