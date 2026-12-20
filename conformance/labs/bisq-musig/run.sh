#!/usr/bin/env bash
# The bisq-musig lab (spec/09 section 10): bisq-musig's own test suite, unpatched, with our launcher as the `bitcoind`
# its test environment spawns. bisq-musig is Bisq 2's MuSig2 trade protocol (the protocol crate, a BDK wallet, the
# musigd gRPC daemon), at the commit of [lab.bisq-musig] (conformance/pins.toml). Its `testenv` crate starts a regtest
# `bitcoind` (through corepc-node) and an `electrs` (through electrsd) for each test that needs a chain, and funds the
# tests from the bitcoind's own wallet. The suite runs as upstream's CI runs it, `cargo test --workspace`, twice:
#
#   core   BITCOIND_EXEC = Bitcoin Core 32.1 (the control run)
#   ours   BITCOIND_EXEC = our launcher, installed as `bitcoind` in front of the stock rbitcoin node
#
# Both with ELECTRS_EXEC = the electrs release bisq-musig's electrsd downloads upstream ([[lab.bisq-musig.file]]), which
# imports blocks over the bitcoind's JSON-RPC (electrsd passes --jsonrpc-import) and so runs against either. There is
# no shim and no faucet: the tests' coins come from the wallet of the `bitcoind` they started.
#
# One argument is added to both, -deprecatedrpc=bip125 (LAB_BIP125=0 leaves it out): bisq-musig's RPC clients are built
# for Core 29, whose `gettransaction` always has `bip125-replaceable`; Core 32 leaves it out unless asked
# (core:src/wallet/rpc/transactions.cpp:59-68), and so does our wallet. Without it eleven tests fail on Core 32.1.
#
# The result is per test, and the lab compares the two runs test by test: a test that passes on Core and fails on ours
# is a difference, unless KNOWN below names it with its reason.
#
#   bash conformance/labs/bisq-musig/run.sh [both|core|ours] [work dir]
#
# Fetch step: Core's release and electrs by SHA256, bisq-musig by commit (conformance/harness/fetch.py), the crates by
# bisq-musig's own Cargo.lock, for `ours` the stock node (build_node.sh) and our release binaries, and the Debian
# packages upstream's CI installs (protobuf-compiler) or its build needs (libssl-dev, pkg-config; procps for `kill`).
# Then the build and the run, offline. Runs ONLY in a throwaway VM with network: kata-run --net ... Never on a
# workstation.
set -euo pipefail
targets="${1:-both}"
work="${2:-/tmp/rbw-lab}"
case "${targets}" in both) targets="core ours" ;; core | ours) ;; *) echo "usage: run.sh [both|core|ours] [work dir]" >&2; exit 2 ;; esac
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
harness="${root}/conformance/harness"
mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
musig="${work}/lab-bisq-musig"
electrs="${work}/lab-bisq-musig-files/electrs"
logs="${work}/musig-logs"
results="${work}/musig-results"
rm -rf "${logs}" "${results}"
mkdir -p "${logs}" "${results}"
# LAB_CARGO_ARGS picks the packages or targets (default: the workspace) and LAB_TEST_ARGS passes libtest a filter, for a
# narrower run while a finding is looked at: LAB_CARGO_ARGS="-p testenv" LAB_TEST_ARGS="test_mining".
read -r -a cargo_sel <<<"${LAB_CARGO_ARGS:---workspace}"
read -r -a test_args <<<"${LAB_TEST_ARGS:-}"
# Each test binary is stopped after this long, so a test that hangs costs its binary and not the run; its tests
# without a result count as missing. The whole of one target's run is stopped after SUITE_TIMEOUT.
BINARY_TIMEOUT="${LAB_BINARY_TIMEOUT:-900}"
SUITE_TIMEOUT="${LAB_SUITE_TIMEOUT:-1500}"
FAILURES_SHOWN=12
# How many lines of each of those failures' output are shown.
FAILURE_LINES="${LAB_FAILURE_LINES:-6}"
# Tests that pass on Core and may fail on ours, each with its reason (a spec milestone, a decision, or a written-up node
# gap). The names are `<test binary>::<test>` (musig_results.py); a trailing `::` names every test of a binary.
KNOWN=(
    "testenv::tests::test_enable_zmq|the ZMQ publisher is M3 (spec/10)"
    "zmq::test_stream_zmq_async_receives_broadcast_tx|the ZMQ publisher is M3 (spec/10)"
    "wallet_integration_test::test_cbf_imported|compact-filter sync speaks v1 P2P to the -bind address; the node takes v1 only on a listener of its own (spec/11 U25)"
    "wallet_integration_test::test_cbf_imported_and_main|compact-filter sync speaks v1 P2P to the -bind address; the node takes v1 only on a listener of its own (spec/11 U25)"
    "wallet_integration_test::test_cbf_main_wallet|compact-filter sync speaks v1 P2P to the -bind address; the node takes v1 only on a listener of its own (spec/11 U25)"
    "wallet_integration_test::test_cbf_persistence|compact-filter sync speaks v1 P2P to the -bind address; the node takes v1 only on a listener of its own (spec/11 U25)"
)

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
command -v protoc >/dev/null || need+=(protobuf-compiler)
command -v pkg-config >/dev/null || need+=(pkg-config)
pkg-config --exists libcrypto 2>/dev/null || need+=(libssl-dev)
[[ -x /usr/bin/kill ]] || need+=(procps)
command -v cc >/dev/null || need+=(build-essential)
if [[ ${#need[@]} -gt 0 ]]; then
    echo "apt: ${need[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends "${need[@]}" >/dev/null
fi
python3 "${harness}/fetch.py" --dest "${work}" --release --lab bisq-musig
core_bin="${work}/core-release/bin"
export CARGO_TARGET_DIR="${work}/musig-target"
cargo fetch --locked --manifest-path "${musig}/Cargo.toml" >"${logs}/fetch.log" 2>&1 || { show "${logs}/fetch.log" 30; exit 3; }

ours_bin="${work}/ours-bin"
if [[ " ${targets} " == *" ours "* ]]; then
    bash "${harness}/build_node.sh" "${work}" 2>&1 | redact
    echo "== building our release binaries"
    # How the bundled SQLite is built (spec/05 WF-028), in a subshell: the flags leave out SQLite's JSON functions,
    # which bisq-musig's own SQLite (its BDK wallet's store) needs, so they must not reach its build below.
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
# The two download switches keep corepc-node's and electrsd's build scripts from fetching Core and electrs: the lab
# names both executables. RUST_LOG=off as upstream's CI runs the tests.
PROTOC="$(command -v protoc)"
unset LIBSQLITE3_FLAGS
export CARGO_NET_OFFLINE=true BITCOIND_SKIP_DOWNLOAD=1 ELECTRSD_SKIP_DOWNLOAD=1 RUST_LOG=off PROTOC
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="timeout --kill-after=10 ${BINARY_TIMEOUT}"
echo "== building the suite (bisq-musig $(git -C "${musig}" rev-parse --short=12 HEAD), $(cargo --version), $(protoc --version))"
started=${SECONDS}
cargo test --locked --offline --manifest-path "${musig}/Cargo.toml" "${cargo_sel[@]}" --no-run \
    >"${logs}/build.log" 2>&1 || { show "${logs}/build.log" 40; exit 4; }
echo "built in $((SECONDS - started)) s"
cargo test --locked --offline --manifest-path "${musig}/Cargo.toml" "${cargo_sel[@]}" -- --list --format terse "${test_args[@]}" \
    >"${logs}/list.log" 2>&1 || { show "${logs}/list.log" 40; exit 4; }
python3 -I "${here}/musig_results.py" list "${logs}/list.log" >"${results}/list.txt"
echo "tests listed: $(wc -l <"${results}/list.txt")"
# The test environment makes every datadir, electrs database and wallet under the temporary directory: a local
# filesystem, as our wallets need (spec/05 WF-174); the guest's shared disk is FUSE. Both targets get the same place.
if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" != tmpfs ]]; then
    echo "/dev/shm is not a tmpfs: no local filesystem for the nodes" >&2
    exit 4
fi
# What BITCOIND_EXEC names: the executable itself, or a one-line wrapper that adds -deprecatedrpc=bip125 after the
# arguments the test environment gives.
exec_for() { # target -> path
    local bin w
    case "$1" in core) bin="${core_bin}/bitcoind" ;; ours) bin="${ours_bin}/bitcoind" ;; esac
    if [[ "${LAB_BIP125:-1}" == 0 ]]; then
        echo "${bin}"
        return
    fi
    w="${work}/musig-exec/$1"
    mkdir -p "${w}"
    printf '#!/bin/sh\nexec %s "$@" -deprecatedrpc=bip125\n' "${bin}" >"${w}/bitcoind"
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

suite() { # target
    local target=$1 bitcoind_exec tmp rc=0 started=${SECONDS} dir
    bitcoind_exec="$(exec_for "${target}")"
    case "${target}" in core) dir="${core_bin}" ;; ours) dir="${ours_bin}" ;; esac
    tmp="/dev/shm/rbw-musig/${target}"
    rm -rf "${tmp}" && mkdir -p "${tmp}"
    TMPDIR="${tmp}" BITCOIND_EXEC="${bitcoind_exec}" ELECTRS_EXEC="${electrs}" \
        timeout --kill-after=30 "${SUITE_TIMEOUT}" cargo test --locked --offline --manifest-path "${musig}/Cargo.toml" \
        "${cargo_sel[@]}" --no-fail-fast -- "${test_args[@]}" >"${logs}/${target}.log" 2>&1 || rc=$?
    python3 -I "${here}/musig_results.py" parse "${logs}/${target}.log" "${target}" >"${results}/${target}.txt"
    cp "${results}/list.txt" "${results}/${target}.list"
    local passed failed ignored left
    passed=$(grep -c "^TEST ${target} passed " "${results}/${target}.txt" || true)
    failed=$(grep -c "^TEST ${target} failed " "${results}/${target}.txt" || true)
    ignored=$(grep -c "^TEST ${target} ignored " "${results}/${target}.txt" || true)
    echo "SUITE ${target} passed=${passed} failed=${failed} ignored=${ignored} exit=${rc} $((SECONDS - started)) s"
    [[ ${rc} == 124 || ${rc} == 137 ]] && echo "  the suite was stopped at ${SUITE_TIMEOUT} s" && show "${logs}/${target}.log" 30
    grep -E 'exit status: 1(24|37)\)' "${logs}/${target}.log" | sed 's/^/  stopped by the binary timeout: /' | redact || true
    # Every process the run started should be gone with its test environment.
    sleep 2
    mapfile -t left < <(leftovers "${dir}" "${electrs%/*}")
    if [[ ${#left[@]} -gt 0 ]]; then
        echo "  processes left running after the suite: ${#left[@]} (stopped now)"
        kill -TERM "${left[@]}" 2>/dev/null || true
        sleep 5
        kill -KILL "${left[@]}" 2>/dev/null || true
    fi
    rm -rf "${tmp}"
    if [[ ${failed} -gt 0 ]]; then
        # The first lines of the first failures, and every distinct error line in the log.
        echo "-- ${target}: the first lines of the first ${FAILURES_SHOWN} failures"
        awk -v n="${FAILURES_SHOWN}" -v m="${FAILURE_LINES}" '/^---- .* stdout ----$/ {k++; c = 0} k > 0 && k <= n && c < m {print; c++}' \
            "${logs}/${target}.log" | redact
        echo "-- ${target}: distinct error lines"
        grep -E '^(Error|error|EXCEPTION|thread .* panicked)' "${logs}/${target}.log" | grep -v '^error: test failed' |
            sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -n 20 | redact
    fi
}

for target in ${targets}; do
    echo
    case "${target}" in
    core) echo "== ${target}: Bitcoin Core $("${core_bin}/bitcoind" -version | head -1 | sed 's/.* version //'), electrs esplora_a33e97e1" ;;
    ours) echo "== ${target}: our launcher as bitcoind, $("${ours_bin}/bitcoind" -version | head -1), node $("${ours_bin}/rbitcoin-node" --version), electrs esplora_a33e97e1" ;;
    esac
    [[ "${LAB_BIP125:-1}" == 0 ]] || echo "   with -deprecatedrpc=bip125"
    suite "${target}"
done

echo
echo "== summary (bisq-musig $(git -C "${musig}" rev-parse --short=12 HEAD))"
known_file="${results}/known.txt"
printf '%s\n' "${KNOWN[@]}" >"${known_file}"
rc=0
# shellcheck disable=SC2086
python3 -I "${here}/musig_results.py" summary "${results}" "${known_file}" "${logs}" ${targets} >"${results}/summary.txt" || rc=$?
redact <"${results}/summary.txt"
exit "${rc}"
