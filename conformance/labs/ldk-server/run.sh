#!/usr/bin/env bash
# The ldk-server lab (spec/09 section 10): ldk-server's own end-to-end tests, unpatched, with our launcher as the
# `bitcoind` they start. ldk-server is LDK Node's daemon (a Lightning node behind a gRPC API, with its CLI and an MCP
# server), at the commit of [lab.ldk-server] (conformance/pins.toml). Its e2e-tests crate starts a regtest `bitcoind`
# through corepc-node (BITCOIND_EXE) for each test, mines and funds from that bitcoind's own wallet, and runs one to
# three ldk-server processes against it, whose chain source is the bitcoind's JSON-RPC. The suite runs as upstream's
# CI runs it, `cargo test --manifest-path e2e-tests/Cargo.toml -- --test-threads=4`, then its two PostgreSQL tests in a
# second step (`--test postgres -- --ignored`) against a database of the lab's own, twice:
#
#   core   BITCOIND_EXE = Bitcoin Core 32.1 (the control run)
#   ours   BITCOIND_EXE = our launcher, installed as `bitcoind` in front of the stock rbitcoin node
#
# One argument is taken out on both sides, -incrementalrelayfee=0.00000100 (LAB_INCREMENTALRELAYFEE=keep leaves it
# in): every test starts bitcoind with it, the value is Core 32.1's default (100 sat/kvB, core:src/policy/policy.h:48)
# and the node's constant, and the launcher refuses an amount whenever it is set (spec/07 LA-041), so with it no
# test gets a node on ours.
#
# The result is per test, and the lab compares the two runs test by test: a test that passes on Core and fails on ours
# is a difference, unless KNOWN below names it with its reason.
#
#   bash conformance/labs/ldk-server/run.sh [both|core|ours|list] [work dir]
#
# Fetch step: Core's release by SHA256, ldk-server by commit (conformance/harness/fetch.py), the crates by
# ldk-server's own two lock files (its workspace's, and e2e-tests', which is outside the workspace), for `ours` the
# stock node (build_node.sh) and our release binaries, and the Debian packages its build needs where the guest lacks
# them (libssl-dev, pkg-config; procps for `kill`; postgresql for the second step). Then the build and the run,
# offline. `list` stops after the build and prints the tests.
# Runs ONLY in a throwaway VM with network: kata-run --net ... Never on a workstation.
set -euo pipefail
targets="${1:-both}"
work="${2:-/tmp/rbw-lab}"
case "${targets}" in both) targets="core ours" ;; core | ours | list) ;; *) echo "usage: run.sh [both|core|ours|list] [work dir]" >&2; exit 2 ;; esac
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
harness="${root}/conformance/harness"
# The parser of a `cargo test` log and the comparison of two runs, shared with the bisq-musig lab.
results_py="${root}/conformance/labs/bisq-musig/musig_results.py"
mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
ldk="${work}/lab-ldk-server"
e2e="${ldk}/e2e-tests/Cargo.toml"
logs="${work}/ldk-logs"
results="${work}/ldk-results"
rm -rf "${logs}" "${results}"
mkdir -p "${logs}" "${results}"
# The same number of test threads on both sides: upstream's four, fewer on a smaller guest.
jobs="$(nproc)"
[[ "${jobs}" -gt 4 ]] && jobs=4
# LAB_CARGO_ARGS picks the test targets (default: all of e2e-tests) and LAB_TEST_ARGS passes libtest a filter, for a
# narrower run while a finding is looked at: LAB_CARGO_ARGS="--test config" LAB_TEST_ARGS="test_config_no_alias".
read -r -a cargo_sel <<<"${LAB_CARGO_ARGS:-}"
read -r -a test_args <<<"${LAB_TEST_ARGS:-}"
# Each test binary is stopped after this long, so a test that hangs costs its binary and not the run; its tests
# without a result count as missing. The whole of one target's run is stopped after SUITE_TIMEOUT.
BINARY_TIMEOUT="${LAB_BINARY_TIMEOUT:-1200}"
SUITE_TIMEOUT="${LAB_SUITE_TIMEOUT:-1500}"
FAILURES_SHOWN=12
# How many lines of each of those failures' output are shown.
FAILURE_LINES="${LAB_FAILURE_LINES:-6}"
# Tests that pass on Core and may fail on ours, each with its reason (a spec milestone, a decision, or a written-up node
# gap). The names are `<test binary>::<test>` (musig_results.py); a trailing `::` names every test of a binary.
KNOWN=(
    "config::test_config_chain_source_bitcoind_rest|-rest is refused: the REST interface is not served yet (spec/07 section 3.7; spec/11 Q13)"
)

# Logs are printed only through this: no address, key, descriptor, PSBT, mnemonic, invoice, offer, node id, channel
# point, macaroon or long hex string leaves the VM.
redact() {
    sed -E \
        -e 's/\b(bc|tb|bcrt)1[ac-hj-np-z02-9]{8,}/<addr>/g' \
        -e 's/\b[lL][nN][a-zA-Z0-9]{0,8}1[ac-hj-np-zAC-HJ-NP-Z02-9]{20,}/<ln>/g' \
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
echo "== fetch (guest: $(nproc) cpus, $(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo) MiB, /dev/shm $(df -m --output=avail /dev/shm | tail -1 | tr -d ' ') MiB free; ${jobs} test threads)"
need=()
command -v pkg-config >/dev/null || need+=(pkg-config)
pkg-config --exists libssl 2>/dev/null || need+=(libssl-dev)
[[ -x /usr/bin/kill ]] || need+=(procps)
command -v cc >/dev/null || need+=(build-essential)
# PostgreSQL for the two tests upstream's CI runs in a second step, `--test postgres -- --ignored`, against a database
# of their own. A server of the lab's, started from the guest's package as user postgres; LAB_POSTGRES=0 leaves the
# two tests ignored.
postgres="${LAB_POSTGRES:-1}"
[[ "$(id -u)" == 0 ]] || postgres=0
if [[ "${postgres}" != 0 && "${targets}" != list ]] && ! compgen -G '/usr/lib/postgresql/*/bin/initdb' >/dev/null; then
    need+=(postgresql)
fi
if [[ ${#need[@]} -gt 0 ]]; then
    echo "apt: ${need[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends "${need[@]}" >/dev/null
fi
python3 "${harness}/fetch.py" --dest "${work}" --release --lab ldk-server
core_bin="${work}/core-release/bin"
export CARGO_TARGET_DIR="${work}/ldk-target"
# Both lock files: e2e-tests' own, and the workspace's, which the e2e-tests build script builds ldk-server,
# ldk-server-cli and ldk-server-mcp with.
cargo fetch --locked --manifest-path "${ldk}/Cargo.toml" >"${logs}/fetch-workspace.log" 2>&1 || { show "${logs}/fetch-workspace.log" 30; exit 3; }
cargo fetch --locked --manifest-path "${e2e}" >"${logs}/fetch-e2e.log" 2>&1 || { show "${logs}/fetch-e2e.log" 30; exit 3; }

ours_bin="${work}/ours-bin"
if [[ " ${targets} " == *" ours "* ]]; then
    bash "${harness}/build_node.sh" "${work}" 2>&1 | redact
    echo "== building our release binaries"
    # How the bundled SQLite is built (spec/05 WF-028), in a subshell: the flags must not reach ldk-server's build
    # below, whose LDK Node store has a bundled SQLite of its own.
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
# The download switch keeps corepc-node's build script from fetching Core: the lab names the executable. The e2e-tests
# build script runs a cargo build of its own in the workspace, which inherits CARGO_NET_OFFLINE.
unset LIBSQLITE3_FLAGS
export CARGO_NET_OFFLINE=true BITCOIND_SKIP_DOWNLOAD=1 RUST_BACKTRACE=1
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="timeout --kill-after=10 ${BINARY_TIMEOUT}"
echo "== building the suite (ldk-server $(git -C "${ldk}" rev-parse --short=12 HEAD), $(cargo --version))"
started=${SECONDS}
cargo test --locked --offline --manifest-path "${e2e}" "${cargo_sel[@]}" --no-run \
    >"${logs}/build.log" 2>&1 || { show "${logs}/build.log" 40; exit 4; }
echo "built in $((SECONDS - started)) s"
# The inner build is not given --locked: it must have left the workspace's lock file as it was, as everything else.
if [[ -n "$(git -C "${ldk}" status --porcelain)" ]]; then
    echo "the build changed the ldk-server checkout:" >&2
    git -C "${ldk}" status --porcelain | head -20 >&2
    exit 4
fi
cargo test --locked --offline --manifest-path "${e2e}" "${cargo_sel[@]}" -- --list --format terse "${test_args[@]}" \
    >"${logs}/list.log" 2>&1 || { show "${logs}/list.log" 40; exit 4; }
python3 -I "${results_py}" list "${logs}/list.log" >"${results}/list.txt"
echo "tests listed: $(wc -l <"${results}/list.txt")"
if [[ "${targets}" == list ]]; then
    sed 's/::.*//' "${results}/list.txt" | sort | uniq -c
    redact <"${results}/list.txt"
    exit 0
fi
# Every bitcoind datadir and every ldk-server storage directory is made under the temporary directory: a local
# filesystem, as our wallets need (spec/05 WF-174); the guest's shared disk is FUSE. Both targets get the same place.
if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" != tmpfs ]]; then
    echo "/dev/shm is not a tmpfs: no local filesystem for the nodes" >&2
    exit 4
fi
# What BITCOIND_EXE names: a wrapper that leaves out -incrementalrelayfee=0.00000100 (see the top), or the executable
# itself with LAB_INCREMENTALRELAYFEE=keep.
exec_for() { # target -> path
    local bin w
    case "$1" in core) bin="${core_bin}/bitcoind" ;; ours) bin="${ours_bin}/bitcoind" ;; esac
    if [[ "${LAB_INCREMENTALRELAYFEE:-drop}" == keep ]]; then
        echo "${bin}"
        return
    fi
    w="${work}/ldk-exec/$1"
    mkdir -p "${w}"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nfor a; do shift; [ "$a" = -incrementalrelayfee=0.00000100 ] || set -- "$@" "$a"; done\nexec %s "$@"\n' \
        "${bin}" >"${w}/bitcoind"
    chmod 0755 "${w}/bitcoind"
    echo "${w}/bitcoind"
}
# The pids of processes started from the target's executables or ldk-server's: what the suite left running.
# The lab's PostgreSQL: a cluster on /dev/shm, on loopback only, that trusts every local connection (a throwaway
# database in a throwaway VM, so no password anywhere), at a port outside both the tests' range and the ephemeral one.
pg_dir=/dev/shm/rbw-pg
pg_port=5439
pg_url=""
pg() { runuser -u postgres -- "${pg_bin}/$1" "${@:2}"; }
pg_start() {
    pg_bin="$(find /usr/lib/postgresql -maxdepth 2 -name bin -type d | sort -V | tail -1)"
    rm -rf "${pg_dir}" && mkdir -p "${pg_dir}/sock" && chown -R postgres:postgres "${pg_dir}"
    pg initdb -D "${pg_dir}/data" -A trust -U postgres >"${pg_dir}/init.log" 2>&1 || { show "${pg_dir}/init.log" 20; return 1; }
    pg pg_ctl -D "${pg_dir}/data" -l "${pg_dir}/server.log" -w \
        -o "-c listen_addresses=127.0.0.1 -p ${pg_port} -k ${pg_dir}/sock" start >/dev/null || { show "${pg_dir}/server.log" 20; return 1; }
    pg_url="postgresql://postgres@127.0.0.1:${pg_port}/ldk_server_e2e?sslmode=disable"
    echo "== PostgreSQL $(pg postgres --version | awk '{print $3}') on 127.0.0.1:${pg_port}"
}
pg_reset() { # a fresh database for each target
    pg dropdb -h "${pg_dir}/sock" -p "${pg_port}" --if-exists ldk_server_e2e &&
        pg createdb -h "${pg_dir}/sock" -p "${pg_port}" ldk_server_e2e
}
# shellcheck disable=SC2329 # called by the trap
pg_stop() { [[ -z "${pg_url}" ]] || pg pg_ctl -D "${pg_dir}/data" -m fast stop >/dev/null 2>&1 || true; }
trap pg_stop EXIT
if [[ "${postgres}" != 0 && (${#cargo_sel[@]} -eq 0 || " ${cargo_sel[*]} " == *" postgres "*) ]]; then
    pg_start || echo "PostgreSQL did not start: the two PostgreSQL tests stay ignored"
fi

leftovers() { # dir...
    local p exe d
    for p in /proc/[0-9]*; do
        exe="$(readlink "${p}/exe" 2>/dev/null)" || continue
        for d in "$@"; do [[ "${exe}" == "${d}"/* ]] && echo "${p#/proc/}"; done
    done
}

suite() { # target
    local target=$1 bitcoind_exe tmp rc=0 started=${SECONDS} dir
    bitcoind_exe="$(exec_for "${target}")"
    case "${target}" in core) dir="${core_bin}" ;; ours) dir="${ours_bin}" ;; esac
    tmp="/dev/shm/rbw-ldk/${target}"
    rm -rf "${tmp}" && mkdir -p "${tmp}"
    TMPDIR="${tmp}" BITCOIND_EXE="${bitcoind_exe}" \
        timeout --kill-after=30 "${SUITE_TIMEOUT}" cargo test --locked --offline --manifest-path "${e2e}" \
        "${cargo_sel[@]}" --no-fail-fast -- --test-threads "${jobs}" "${test_args[@]}" >"${logs}/${target}.log" 2>&1 || rc=$?
    # Upstream's second step: the PostgreSQL tests, which the first leaves ignored, with the same bitcoind and threads.
    # Their results come later in the log than the first step's `ignored`, and replace it.
    if [[ -n "${pg_url}" ]] && pg_reset; then
        local pg_rc=0
        POSTGRES_CONNECTION_STRING="${pg_url}" TMPDIR="${tmp}" BITCOIND_EXE="${bitcoind_exe}" \
            timeout --kill-after=30 600 cargo test --locked --offline --manifest-path "${e2e}" --test postgres \
            --no-fail-fast -- --ignored --test-threads "${jobs}" "${test_args[@]}" >>"${logs}/${target}.log" 2>&1 || pg_rc=$?
        [[ ${rc} != 0 ]] || rc=${pg_rc}
    fi
    python3 -I "${results_py}" parse "${logs}/${target}.log" "${target}" >"${results}/${target}.txt"
    cp "${results}/list.txt" "${results}/${target}.list"
    # Each test's last result counts (a PostgreSQL test's second one replaces its `ignored`).
    local passed failed ignored left
    read -r passed failed ignored < <(awk '{o[$4] = $3} END {for (n in o) c[o[n]]++; print c["passed"] + 0, c["failed"] + 0, c["ignored"] + 0}' \
        "${results}/${target}.txt")
    echo "SUITE ${target} passed=${passed} failed=${failed} ignored=${ignored} exit=${rc} $((SECONDS - started)) s"
    [[ ${rc} == 124 || ${rc} == 137 ]] && echo "  the suite was stopped at ${SUITE_TIMEOUT} s" && show "${logs}/${target}.log" 30
    grep -E 'exit status: 1(24|37)\)' "${logs}/${target}.log" | sed 's/^/  stopped by the binary timeout: /' | redact || true
    # Every process the run started should be gone with its test.
    sleep 2
    mapfile -t left < <(leftovers "${dir}" "${CARGO_TARGET_DIR}/e2e-deps")
    if [[ ${#left[@]} -gt 0 ]]; then
        echo "  processes left running after the suite: ${#left[@]} (stopped now)"
        kill -TERM "${left[@]}" 2>/dev/null || true
        sleep 5
        kill -KILL "${left[@]}" 2>/dev/null || true
    fi
    echo "  /dev/shm used by the run: $(du -sm "${tmp}" 2>/dev/null | cut -f1) MiB"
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
    core) echo "== ${target}: Bitcoin Core $("${core_bin}/bitcoind" -version | head -1 | sed 's/.* version //')" ;;
    ours) echo "== ${target}: our launcher as bitcoind, $("${ours_bin}/bitcoind" -version | head -1), node $("${ours_bin}/rbitcoin-node" --version)" ;;
    esac
    if [[ "${LAB_INCREMENTALRELAYFEE:-drop}" != keep ]]; then
        echo "   without -incrementalrelayfee=0.00000100"
        # Why: what the launcher says to it, once, on a datadir of its own (stopped after 20 s should it start).
        if [[ "${target}" == ours ]]; then
            probe=/dev/shm/rbw-ldk/probe
            rm -rf "${probe}" && mkdir -p "${probe}"
            said="$(timeout --kill-after=10 20 "${ours_bin}/bitcoind" -regtest -datadir="${probe}" -listen=0 \
                -incrementalrelayfee=0.00000100 2>&1 >/dev/null | head -1)" && probe_rc=0 || probe_rc=$?
            echo "   with it, our launcher exits ${probe_rc}: ${said}" | redact
            rm -rf "${probe}"
        fi
    fi
    suite "${target}"
done

echo
echo "== summary (ldk-server $(git -C "${ldk}" rev-parse --short=12 HEAD))"
known_file="${results}/known.txt"
printf '%s\n' "${KNOWN[@]}" >"${known_file}"
rc=0
# shellcheck disable=SC2086
python3 -I "${results_py}" summary "${results}" "${known_file}" "${logs}" ${targets} >"${results}/summary.txt" || rc=$?
redact <"${results}/summary.txt"
exit "${rc}"
