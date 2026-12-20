#!/usr/bin/env bash
# joinmarket-ng's own regtest end-to-end on its `descriptor_wallet` backend, unpatched (spec/09 section 10, goal G8):
# once against Bitcoin Core 32.1 (the control run) and once against our launcher installed as `bitcoind` in front of
# the stock rbitcoin node. Nothing sits between joinmarket-ng and the node it is given.
#
#   bash conformance/labs/joinmarket-ng/run.sh [both|core|ours] [work dir]
#
# Fetch step (everything from outside, pinned but for one exception below): Core's release and joinmarket-ng's source
# at the commit of [lab.joinmarket-ng] (conformance/pins.toml, through conformance/harness/fetch.py); for `ours` the
# stock node (conformance/harness/build_node.sh) and our release binaries; joinmarket-ng's Python packages from its own
# hash-pinned requirements files (but not the build tools of its own packages' editable installs: README.md, Pins).
# Then the run, which fetches nothing. For each target, on a node of its own:
#
#   scenario  a thin driver around joinmarket-ng's own programs (`jm-directory-server`, `jm-maker start`,
#             `jm-taker coinjoin`) and its own funding script, on the settings of its docker-compose e2e stack:
#               fund      scripts/fund-test-wallets.sh, unmodified
#               sync      the taker's and two makers' wallets synced (jmng_state.py, the taker's own sync path)
#               makers    the directory server and two makers up, offers announced
#               coinjoin  `jm-taker coinjoin` of 0.5 BTC from mixdepth 0 with both makers, as its e2e test
#                         test_complete_coinjoin_two_makers does, then confirmed
#               reorg     the CoinJoin's block invalidated, two empty blocks mined over it, then mined again
#               restart   makers and node stopped and started; every wallet the same before and after
#               sweep     `jm-taker coinjoin --amount 0` of mixdepth 1 with the restarted makers, then confirmed
#   tests     joinmarket-ng's own test suites that need only a node (and its directory server), as its CI runs them:
#               jmwallet  `pytest -m "docker and not neutrino" jmwallet/tests/` on a bare node (CI step "Run jmwallet
#                         docker-marked tests only")
#               e2e       `pytest -m "e2e and not tumbler_e2e"` over the files of tests/e2e that need no container
#                         (E2E_FILES below), after the funding script, with the directory server and its regtest
#                         miner running as its compose stack runs them
#
# Prints one STEP line per step and a summary table. Exit 0 when every step of every target run passed.
# Runs ONLY in a throwaway VM with network, as root (it installs packages): kata-run --net ... Never on a workstation.
set -euo pipefail
targets="${1:-both}"
work="${2:-/tmp/rbw-lab}"
case "${targets}" in both) targets="core ours" ;; core | ours) ;; *) echo "usage: run.sh [both|core|ours] [work dir]" >&2; exit 2 ;; esac
# JMNG_PARTS picks the halves (scenario, tests), JMNG_TEST_TIMEOUT the seconds per test (joinmarket-ng's CI: 300), and
# JMNG_E2E_FILES the files of tests/e2e, for a narrower run while a finding is looked at.
parts="${JMNG_PARTS:-scenario tests}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
harness="${root}/conformance/harness"
mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
jmng="${work}/lab-joinmarket-ng"
logs="${work}/jmng-logs"
results="${work}/jmng-results"
rm -rf "${logs}" "${results}"
mkdir -p "${logs}" "${results}"

RPC_PORT=18443
P2P_PORT=18444
DIRECTORY_PORT=5222
DIRECTORY_ID="test:jm-directory-${DIRECTORY_PORT}"
RPC_URL="http://127.0.0.1:${RPC_PORT}"
# joinmarket-ng's regtest test wallets (docker-compose.yml maker1, maker2, scripts/fund-test-wallets.sh); public test
# vectors that hold regtest coins only.
MAKER1_MNEMONIC="avoid whisper mesh corn already blur sudden fine planet chicken hover sniff"
MAKER2_MNEMONIC="minute faint grape plate stock mercy tent world space opera apple rocket"
TAKER_MNEMONIC="burden notable love elephant orbit couch message galaxy elevator exile drop toilet"
FUNDED_SATS=100000000000 # fund-test-wallets.sh: 10 sends of 100 BTC to each wallet's first address
CJ_SATS=50000000         # test_complete_coinjoin_two_makers: 0.5 BTC
# The files of tests/e2e whose tests use the node and need nothing else but its directory server (no maker container,
# no jmwalletd, no orderbook watcher); tests in them that need a container skip themselves when there is none. Not
# here: test_fidelity_bonds_e2e.py, which talks to the directory server only.
E2E_FILES=(
    test_complete_system.py
    test_address_reuse_freeze_e2e.py
    test_reserved_addresses_e2e.py
    test_internal_transfer_labeling.py
    test_jmwallet_info_scan_depth.py
    test_fidelity_bond_lifecycle_e2e.py
    test_frozen_utxos_e2e.py
    test_sync_bonds_e2e.py
    test_bip39_passphrase.py
    test_batch_get_address_info_perf.py
    test_descriptor_wallet_history_perf.py
    test_deposit_address_verification.py
    test_history_recording.py
)
[[ -n "${JMNG_E2E_FILES:-}" ]] && read -r -a E2E_FILES <<<"${JMNG_E2E_FILES}"
# Tests in those files that cannot pass in this VM whatever the node, each with its reason; they fail on the Core control
# run too. Deselected, and listed in the results as `deselected`.
E2E_DESELECT=(
    "test_frozen_utxos_e2e.py::TestVerifyWritable::test_verify_writable_fails_on_readonly_dir|expects a read-only directory to refuse a write, and the run is root"
    "test_frozen_utxos_e2e.py::TestVerifyWritable::test_save_propagates_oserror_on_readonly|expects a read-only directory to refuse a write, and the run is root"
    "test_deposit_address_verification.py::test_address_has_history_against_real_bitcoind|stops the compose stack's miner container with docker compose"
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
python3 "${harness}/fetch.py" --dest "${work}" --release --lab joinmarket-ng
core_bin="${work}/core-release/bin"
# Every script here and joinmarket-ng's own scripts use the stock bitcoin-cli, against either node.
cli_dir="${work}/cli"
rm -rf "${cli_dir}" && mkdir -p "${cli_dir}"
cp "${core_bin}/bitcoin-cli" "${cli_dir}/bitcoin-cli"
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
    (cd "${ours_bin}" && for f in *; do echo "  ${f} sha256 $(sha256sum "${f}" | cut -c1-16)..."; done)
fi

echo "== joinmarket-ng's Python packages"
export DEBIAN_FRONTEND=noninteractive
if ! python3 -m venv --help >/dev/null 2>&1 || ! ldconfig -p | grep -q 'libsecp256k1\.so '; then
    apt-get update -qq >/dev/null
    # libsecp256k1 for python-bitcointx, as joinmarket-ng's CI installs it (.github/actions/setup-python-deps).
    apt-get install -y -qq --no-install-recommends python3-venv libsecp256k1-dev >/dev/null
fi
venv="${work}/jmng-venv"
rm -rf "${venv}"
python3 -m venv "${venv}"
# shellcheck disable=SC1091
source "${venv}/bin/activate"
pip_q=(pip install -q --disable-pip-version-check)
components=(jmcore jmwallet directory_server maker taker orderbook_watcher jmwalletd tumbler)
for c in "${components[@]}"; do
    "${pip_q[@]}" --require-hashes -r "${jmng}/${c}/requirements.txt" >"${logs}/pip-${c}.log" 2>&1 \
        || { show "${logs}/pip-${c}.log" 30; exit 3; }
done
# The test tools (pytest and the plugins its CI runs with), from joinmarket-ng's own pinned development set: only their
# entries, hashes and all. The whole set does not install on the guest's Python, which is older than the one the set
# was compiled for (it pins a debugger whose dependency is pinned only for that newer Python).
python3 -I - "${jmng}/jmwallet/requirements-dev.txt" "${work}/jmng-test-tools.txt" <<'PY' || exit 3
import re
import sys

want = {"pytest", "pytest-asyncio", "pytest-timeout", "iniconfig", "pluggy", "packaging", "pygments"}
blocks, current = {}, None
for line in open(sys.argv[1]):
    m = re.match(r"^([A-Za-z0-9_.-]+)==", line)
    if m:
        current = m.group(1).lower()
        blocks[current] = [line]
    elif current and line.startswith("    --hash="):
        blocks[current].append(line)
    else:
        current = None
missing = want - blocks.keys()
if missing:
    sys.exit(f"not in the development set: {sorted(missing)}")
with open(sys.argv[2], "w") as out:
    for name in sorted(want):
        out.write("".join(blocks[name]).rstrip().rstrip("\\").rstrip() + "\n")
PY
"${pip_q[@]}" --require-hashes -r "${work}/jmng-test-tools.txt" >"${logs}/pip-dev.log" 2>&1 \
    || { show "${logs}/pip-dev.log" 30; exit 3; }
editable=()
for c in "${components[@]}"; do editable+=(-e "${jmng}/${c}"); done
"${pip_q[@]}" --no-deps "${editable[@]}" >"${logs}/pip-editable.log" 2>&1 || { show "${logs}/pip-editable.log" 30; exit 3; }
echo "joinmarket-ng $(git -C "${jmng}" rev-parse --short=12 HEAD), $(python3 --version), pytest $(python3 -m pytest --version 2>&1 | awk '{print $2}')"

# ---- the run: nothing below fetches -----------------------------------------------------------------------------------
# Wallets go on a local filesystem: the shared disk of the guest is FUSE, where our wallets refuse to open (spec/05
# WF-174) and where Core's would be slow. Both nodes get the same place.
node_root=/dev/shm/rbw-jmng
if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" != tmpfs ]]; then
    echo "/dev/shm is not a tmpfs: no local filesystem for the nodes" >&2
    exit 4
fi
rpcauth="$(python3 -I -c 'import hashlib, hmac, secrets
salt = secrets.token_hex(16)
print("test:" + salt + "$" + hmac.new(salt.encode(), b"test", hashlib.sha256).hexdigest())')"
cli() { "${cli_dir}/bitcoin-cli" -regtest -rpcport="${RPC_PORT}" -rpcuser=test -rpcpassword=test "$@"; }

target=
node_pid=
datadir=
pids=()
cleanup() {
    for p in "${pids[@]:-}"; do [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true; done
    if [[ -n "${node_pid}" ]] && kill -0 "${node_pid}" 2>/dev/null; then
        cli stop >/dev/null 2>&1 || true
        for _ in $(seq 1 60); do kill -0 "${node_pid}" 2>/dev/null || break; sleep 1; done
        kill "${node_pid}" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
}
trap cleanup EXIT

record() { # step verdict detail
    printf 'STEP %s %s %s %s\n' "${target}" "$1" "$2" "${3:-}" | tee -a "${results}/${target}.txt"
}

# The node, with the settings of joinmarket-ng's compose service `bitcoin` that a descriptor-wallet setup uses: rpcauth
# test/test (which keeps the cookie file too), -txindex, -fallbackfee. Left out: ZMQ and the compact block filters
# (its neutrino backend's), -debug, and the binds for its container network (the default, loopback, is kept).
MSG=
start_node() { # log name; sets node_pid, MSG
    local bin
    case "${target}" in core) bin="${core_bin}/bitcoind" ;; ours) bin="${ours_bin}/bitcoind" ;; esac
    "${bin}" -regtest -datadir="${datadir}" -server=1 -rpcauth="${rpcauth}" -rpcport="${RPC_PORT}" \
        -port="${P2P_PORT}" -txindex=1 -fallbackfee=0.0002 -printtoconsole=0 >"${logs}/${target}-$1.out" 2>&1 &
    node_pid=$!
    local start=${SECONDS}
    for _ in $(seq 1 300); do
        kill -0 "${node_pid}" 2>/dev/null || { MSG="the node exited at start"; show "${logs}/${target}-$1.out" 40; return 1; }
        cli getblockchaininfo >/dev/null 2>&1 && { MSG="node up in $((SECONDS - start)) s"; return 0; }
        sleep 1
    done
    MSG="no RPC answer in 300 s"
    return 1
}
stop_node() {
    local start=${SECONDS}
    cli stop >/dev/null 2>&1 || true
    for _ in $(seq 1 300); do
        kill -0 "${node_pid}" 2>/dev/null || { wait "${node_pid}" 2>/dev/null || true; MSG="node stopped in $((SECONDS - start)) s"; node_pid=; return 0; }
        sleep 1
    done
    MSG="the node did not stop in 300 s"
    return 1
}
new_datadir() {
    rm -rf "${node_root}"
    datadir="${node_root}/${target}"
    mkdir -p "${datadir}"
}

# joinmarket-ng's own funding script, as its compose stack's wallet-funder runs it.
fund() {
    RPC_HOST=127.0.0.1 RPC_PORT="${RPC_PORT}" RPC_USER=test RPC_PASSWORD=test PATH="${cli_dir}:${PATH}" \
        sh "${jmng}/scripts/fund-test-wallets.sh" >"${logs}/${target}-$1.log" 2>&1
}

state_n=0
state() { # label mnemonic: prints the STATE line and keeps it in LAST_STATE, which `field` reads
    state_n=$((state_n + 1))
    local line
    line="$(JMNG_MNEMONIC="$2" python3 "${here}/jmng_state.py" "$1" "${RPC_URL}" "${work}/jm/state-${target}-${state_n}" \
        2>>"${logs}/${target}-state.log" | grep '^STATE ' | tail -1)" || true
    echo "${line:-STATE $1 error=no answer (see the log)}" | tee -a "${logs}/${target}-states.txt"
    LAST_STATE="${line}"
}
field() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<"${LAST_STATE}"; }

jm_env() { # role data dir
    echo "HOME=$2" "JOINMARKET_DATA_DIR=$2/.joinmarket-ng" NETWORK_CONFIG__NETWORK=testnet \
        NETWORK_CONFIG__BITCOIN_NETWORK=regtest NETWORK_CONFIG__ALLOW_CLEARNET_CONNECTIONS=true \
        BITCOIN__BACKEND_TYPE=descriptor_wallet "BITCOIN__RPC_URL=${RPC_URL}" \
        "DIRECTORY_SERVERS=127.0.0.1:${DIRECTORY_PORT}" TOR__CONTROL_ENABLED=false LOGGING__LEVEL=DEBUG
}
directory_pid=
start_directory() {
    mkdir -p "${work}/jm/directory-${target}"
    HOME="${work}/jm/directory-${target}" NETWORK_CONFIG__NETWORK=testnet DIRECTORY_SERVER__HOST=127.0.0.1 \
        DIRECTORY_SERVER__PORT="${DIRECTORY_PORT}" DIRECTORY_SERVER__NICK_AUTH_DIRECTORY_ID="${DIRECTORY_ID}" \
        LOGGING__LEVEL=DEBUG jm-directory-server >"${logs}/${target}-directory.log" 2>&1 &
    directory_pid=$!
    pids+=("${directory_pid}")
    for _ in $(seq 1 60); do (exec 3<>"/dev/tcp/127.0.0.1/${DIRECTORY_PORT}") 2>/dev/null && return 0; sleep 1; done
    MSG="the directory server did not listen in 60 s"
    show "${logs}/${target}-directory.log" 30
    return 1
}
# The makers as the compose stack's maker1 (cookie authentication) and maker2 (user and password).
maker_pids=()
maker_round=0
start_makers() {
    maker_round=$((maker_round + 1))
    maker_pids=()
    local i home auth fee
    for i in 1 2; do
        home="${work}/jm/maker${i}-${target}"
        mkdir -p "${home}"
        if [[ ${i} == 1 ]]; then
            auth=("BITCOIN__RPC_COOKIE_FILE=${datadir}/regtest/.cookie") fee=0.001
            mnemonic="${MAKER1_MNEMONIC}"
        else
            auth=(BITCOIN__RPC_USER=test BITCOIN__RPC_PASSWORD=test) fee=0.0005
            mnemonic="${MAKER2_MNEMONIC}"
        fi
        # shellcheck disable=SC2046
        env $(jm_env "maker${i}" "${home}") "${auth[@]}" "MNEMONIC=${mnemonic}" \
            "NETWORK_CONFIG__NICK_AUTH_DIRECTORY_IDS={\"127.0.0.1:${DIRECTORY_PORT}\":\"${DIRECTORY_ID}\"}" \
            MAKER__MIN_SIZE=10000 MAKER__TX_FEE_CONTRIBUTION=500 "MAKER__CJ_FEE_RELATIVE=${fee}" \
            jm-maker start >"${logs}/${target}-maker${i}-${maker_round}.log" 2>&1 &
        maker_pids+=($!)
        pids+=($!)
    done
    local ready
    for _ in $(seq 1 600); do
        ready=0
        for i in 1 2; do
            grep -q 'Maker bot started' "${logs}/${target}-maker${i}-${maker_round}.log" 2>/dev/null && ready=$((ready + 1))
            kill -0 "${maker_pids[$((i - 1))]}" 2>/dev/null || { MSG="maker${i} exited"; show "${logs}/${target}-maker${i}-${maker_round}.log" 40; return 1; }
        done
        [[ ${ready} == 2 ]] && return 0
        sleep 1
    done
    MSG="the makers did not announce in 600 s"
    for i in 1 2; do show "${logs}/${target}-maker${i}-${maker_round}.log" 30; done
    return 1
}
stop_makers() {
    local p
    for p in "${maker_pids[@]:-}"; do [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true; done
    for p in "${maker_pids[@]:-}"; do
        [[ -n "${p}" ]] || continue
        for _ in $(seq 1 60); do kill -0 "${p}" 2>/dev/null || break; sleep 1; done
        kill -9 "${p}" 2>/dev/null || true
        wait "${p}" 2>/dev/null || true
    done
    maker_pids=()
}
taker_home=
coinjoin() { # log name, then jm-taker coinjoin arguments; sets CJ_TXID
    CJ_TXID=
    # shellcheck disable=SC2046
    timeout 900 env $(jm_env taker "${taker_home}") BITCOIN__RPC_USER=test BITCOIN__RPC_PASSWORD=test \
        "MNEMONIC=${TAKER_MNEMONIC}" TAKER__MINIMUM_MAKERS=2 \
        jm-taker coinjoin "${@:2}" --counterparties 2 --destination INTERNAL --max-abs-fee 100000 \
        --max-rel-fee 0.01 --no-bondless-zero-fee --allow-non-quantized-offers --yes \
        >"${logs}/${target}-$1.log" 2>&1 || { MSG="jm-taker coinjoin exited with $?"; return 1; }
    CJ_TXID="$(sed -n 's/^CoinJoin successful: \([0-9a-f]\{64\}\)$/\1/p' "${logs}/${target}-$1.log" | tail -1)"
    [[ -n "${CJ_TXID}" ]] || { MSG="no txid from jm-taker"; return 1; }
    # The taker asks a maker to broadcast (its default policy): wait for the node to have it.
    for _ in $(seq 1 120); do cli getmempoolentry "${CJ_TXID}" >/dev/null 2>&1 && return 0; sleep 1; done
    MSG="the CoinJoin is not in the node's mempool after 120 s"
    return 1
}
mine() { cli generatetoaddress "$1" "$(cli -rpcwallet=test-funder getnewaddress)" >/dev/null; }

# ---- scenario -------------------------------------------------------------------------------------------------------
scenario() {
    local s m m1 m2 h hash pre_total pre_utxos ok out i
    new_datadir
    if start_node scenario-node; then record scenario/node-start PASS "${MSG}"; else record scenario/node-start FAIL "${MSG}"; return; fi
    s=${SECONDS}
    if fund scenario-fund && grep -q 'Wallet funding complete' "${logs}/${target}-scenario-fund.log"; then
        record scenario/fund PASS "height $(cli getblockcount), $((SECONDS - s)) s"
    else
        record scenario/fund FAIL "the funding script failed"; show "${logs}/${target}-scenario-fund.log" 20; return
    fi

    s=${SECONDS}
    ok=1
    state taker "${TAKER_MNEMONIC}"
    [[ "$(field utxos)" == 10 && "$(field confirmed)" == 10 && "$(field total)" == "${FUNDED_SATS}" ]] || ok=0
    state maker1 "${MAKER1_MNEMONIC}"; m1="$(field total)"
    [[ "$(field utxos)" == 10 && "$(field total)" == "${FUNDED_SATS}" ]] || ok=0
    state maker2 "${MAKER2_MNEMONIC}"; m2="$(field total)"
    [[ "$(field utxos)" == 10 && "$(field total)" == "${FUNDED_SATS}" ]] || ok=0
    if [[ ${ok} == 1 ]]; then
        record scenario/sync PASS "3 wallets of 10 UTXOs, 1000 BTC each, $((SECONDS - s)) s"
    else
        record scenario/sync FAIL "a wallet is not 10 UTXOs of 100 BTC (expected for each of the 3; see the STATE lines)"
        tail -3 "${logs}/${target}-states.txt"; show "${logs}/${target}-state.log" 30; return
    fi

    s=${SECONDS}
    if start_directory && start_makers; then
        record scenario/makers PASS "directory and 2 makers up, $((SECONDS - s)) s"
    else
        record scenario/makers FAIL "${MSG}"; return
    fi

    taker_home="${work}/jm/taker-${target}"
    mkdir -p "${taker_home}/.joinmarket-ng"
    echo y | JOINMARKET_DATA_DIR="${taker_home}/.joinmarket-ng" HOME="${taker_home}" \
        jm-taker init-commitment-history --data-dir "${taker_home}/.joinmarket-ng" >"${logs}/${target}-taker-init.log" 2>&1 || true
    s=${SECONDS}
    if coinjoin taker-coinjoin --amount "${CJ_SATS}" --mixdepth 0; then
        mine 1
        state taker "${TAKER_MNEMONIC}"
        if [[ "$(field md1)" == "1/1/${CJ_SATS}" && "$(field confirmed)" == "$(field utxos)" ]]; then
            record scenario/coinjoin PASS "0.5 BTC with 2 makers, confirmed, mixdepth 1 = 1 UTXO, $((SECONDS - s)) s"
        else
            record scenario/coinjoin FAIL "confirmed, but the taker's wallet is not 1 confirmed UTXO of 0.5 BTC in mixdepth 1 and all confirmed"
            return
        fi
    else
        record scenario/coinjoin FAIL "${MSG}"
        grep -v -E 'utxo_metadata|history_reconstruction' "${logs}/${target}-taker-coinjoin.log" | tail -n 40 | redact
        for i in 1 2; do show "${logs}/${target}-maker${i}-${maker_round}.log" 25; done
        return
    fi

    # Reorg: the CoinJoin's block goes, two empty blocks take its place, then it is mined again.
    s=${SECONDS}
    ok=1
    out=
    pre_total="$(field total)" pre_utxos="$(field utxos)"
    h="$(cli getblockcount)"
    hash="$(cli getblockhash "${h}")"
    cli invalidateblock "${hash}" >/dev/null
    cli getmempoolentry "${CJ_TXID}" >/dev/null 2>&1 || { ok=0; out+="the CoinJoin is not back in the mempool; "; }
    state taker "${TAKER_MNEMONIC}"
    [[ "$(field height)" == $((h - 1)) && "$(field md1)" == "1/0/${CJ_SATS}" && "$(field total)" == "${pre_total}" && "$(field utxos)" == "${pre_utxos}" ]] \
        || { ok=0; out+="after invalidateblock: not height h-1 with the CoinJoin's outputs unconfirmed and the same total; "; }
    local addr
    addr="$(cli -rpcwallet=test-funder getnewaddress)"
    if ! cli generateblock "${addr}" '[]' >/dev/null || ! cli generateblock "${addr}" '[]' >/dev/null; then
        ok=0; out+="generateblock failed; "
    fi
    state taker "${TAKER_MNEMONIC}"
    [[ "$(field height)" == $((h + 1)) && "$(field md1)" == "1/0/${CJ_SATS}" && "$(field total)" == "${pre_total}" ]] \
        || { ok=0; out+="on the longer fork: not height h+1 with the CoinJoin unconfirmed; "; }
    mine 1
    state taker "${TAKER_MNEMONIC}"
    [[ "$(field height)" == $((h + 2)) && "$(field md1)" == "1/1/${CJ_SATS}" && "$(field total)" == "${pre_total}" && "$(field confirmed)" == "$(field utxos)" ]] \
        || { ok=0; out+="mined again: not height h+2 with everything confirmed; "; }
    # The taker's own commitment needs a UTXO of 5 confirmations (taker_utxo_age) for the sweep.
    mine 5
    if [[ ${ok} == 1 ]]; then record scenario/reorg PASS "unconfirmed after invalidateblock and on the fork, confirmed again, $((SECONDS - s)) s"
    else record scenario/reorg FAIL "${out}"; fi

    # Restart: makers and node stopped and started; every wallet the same before and after.
    s=${SECONDS}
    ok=1
    out=
    stop_makers
    local before=() after=() who
    for who in taker maker1 maker2; do
        case "${who}" in taker) m="${TAKER_MNEMONIC}" ;; maker1) m="${MAKER1_MNEMONIC}" ;; maker2) m="${MAKER2_MNEMONIC}" ;; esac
        state "${who}" "${m}"; before+=("$(field height) $(field utxos) $(field total) $(field digest)")
    done
    if ! stop_node; then record scenario/restart FAIL "${MSG}"; return; fi
    if ! start_node scenario-node-2; then record scenario/restart FAIL "start again: ${MSG}"; return; fi
    # fund-test-wallets.sh created test-funder with load_on_startup: the node loads it again at its start.
    if ! cli listwallets | grep -q '"test-funder"'; then
        ok=0; out+="test-funder (load_on_startup) is not loaded after the restart; "
        cli loadwallet test-funder >/dev/null 2>&1 || true
    fi
    for who in taker maker1 maker2; do
        case "${who}" in taker) m="${TAKER_MNEMONIC}" ;; maker1) m="${MAKER1_MNEMONIC}" ;; maker2) m="${MAKER2_MNEMONIC}" ;; esac
        state "${who}" "${m}"; after+=("$(field height) $(field utxos) $(field total) $(field digest)")
    done
    for i in 0 1 2; do
        [[ -n "${before[$i]}" && "${before[$i]}" == "${after[$i]}" ]] || { ok=0; out+="wallet $((i + 1)) of 3 differs after the restart; "; }
    done
    if ! start_makers; then ok=0; out+="makers: ${MSG}; "; fi
    if [[ ${ok} == 1 ]]; then record scenario/restart PASS "3 wallets the same after the node's restart, makers up again, $((SECONDS - s)) s"
    else record scenario/restart FAIL "${out}"; return; fi

    # Sweep: all of mixdepth 1 into mixdepth 2, with the restarted makers.
    s=${SECONDS}
    if coinjoin taker-sweep --amount 0 --mixdepth 1; then
        mine 1
        state taker "${TAKER_MNEMONIC}"
        ok=1
        [[ "$(field md1)" == "0/0/0" && "$(field md2)" == 1/1/* && "$(field confirmed)" == "$(field utxos)" ]] || ok=0
        stop_makers
        state maker1 "${MAKER1_MNEMONIC}"
        [[ "$(field total)" -gt "${m1}" ]] || ok=0
        state maker2 "${MAKER2_MNEMONIC}"
        [[ "$(field total)" -gt "${m2}" ]] || ok=0
        if [[ ${ok} == 1 ]]; then
            record scenario/sweep PASS "mixdepth 1 swept into 1 UTXO of mixdepth 2, confirmed; both makers earned, $((SECONDS - s)) s"
        else
            record scenario/sweep FAIL "confirmed, but mixdepth 1 is not empty, mixdepth 2 not 1 UTXO, or a maker earned nothing"
        fi
    else
        record scenario/sweep FAIL "${MSG}"
        grep -v -E 'utxo_metadata|history_reconstruction' "${logs}/${target}-taker-sweep.log" | tail -n 40 | redact
        for i in 1 2; do show "${logs}/${target}-maker${i}-${maker_round}.log" 25; done
    fi
}

# ---- joinmarket-ng's own test suites --------------------------------------------------------------------------------
pytest_run() { # name, then pytest arguments
    local name=$1 xml="${logs}/${target}-$1.xml"
    shift
    mkdir -p "${work}/jm/pytest-${target}"
    (cd "${jmng}" && BITCOIN_RPC_URL="${RPC_URL}" BITCOIN_RPC_USER=test BITCOIN_RPC_PASSWORD=test \
        DIRECTORY_PORT="${DIRECTORY_PORT}" HOME="${work}/jm/pytest-${target}" \
        python3 -m pytest -c pytest.ini -o addopts= -p no:cacheprovider -v -rfEs --timeout="${JMNG_TEST_TIMEOUT:-300}" \
        --junitxml="${xml}" "$@") >"${logs}/${target}-${name}.log" 2>&1 || true
    python3 -I - "${xml}" "${target}" "${name}" <<'PY' | redact | tee -a "${results}/${target}-tests.txt"
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

xml, target, name = sys.argv[1:4]
if not Path(xml).exists():
    print(f"TESTS {target} {name} error=no junit report")
    sys.exit(0)
counts = {"passed": 0, "failed": 0, "error": 0, "skipped": 0}
for case in ET.parse(xml).getroot().iter("testcase"):
    test = case.get("classname", "").split(".")[-1] + "::" + case.get("name", "")
    outcome, why = "passed", ""
    for kind in ("failure", "error", "skipped"):
        node = case.find(kind)
        if node is not None:
            outcome = {"failure": "failed"}.get(kind, kind)
            why = " ".join((node.get("message") or node.text or "").split())[:200]
            break
    counts[outcome] += 1
    print(f"TEST {target} {name} {outcome} {test} {why}".rstrip())
print(f"TESTS {target} {name} " + " ".join(f"{k}={v}" for k, v in counts.items()))
PY
}
tests() {
    local s
    # As joinmarket-ng's CI runs it: a node of its own, alone, no funding.
    new_datadir
    if ! start_node tests-jmwallet-node; then record tests/jmwallet FAIL "${MSG}"; return; fi
    s=${SECONDS}
    pytest_run jmwallet -m "docker and not neutrino" jmwallet/tests/
    verdict_from_tests jmwallet "$((SECONDS - s)) s"
    stop_node || { record tests/e2e FAIL "${MSG}"; return; }
    # The e2e stack: a new node, funded by the funding script, with the directory server and the miner.
    new_datadir
    if ! start_node tests-e2e-node; then record tests/e2e FAIL "${MSG}"; return; fi
    if ! fund tests-fund || ! grep -q 'Wallet funding complete' "${logs}/${target}-tests-fund.log"; then
        record tests/e2e FAIL "the funding script failed"; show "${logs}/${target}-tests-fund.log" 20; return
    fi
    if ! start_directory; then record tests/e2e FAIL "${MSG}"; return; fi
    # The compose stack's miner: a block whenever the mempool has a transaction.
    RPC_HOST=127.0.0.1 RPC_PORT="${RPC_PORT}" RPC_USER=test RPC_PASSWORD=test MINE_INTERVAL=10 PATH="${cli_dir}:${PATH}" \
        sh "${jmng}/scripts/regtest-miner.sh" >"${logs}/${target}-miner.log" 2>&1 &
    pids+=($!)
    s=${SECONDS}
    local files=() d
    for f in "${E2E_FILES[@]}"; do files+=("tests/e2e/${f}"); done
    for d in "${E2E_DESELECT[@]}"; do
        [[ " ${E2E_FILES[*]} " == *" ${d%%::*} "* ]] || continue
        files+=(--deselect "tests/e2e/${d%%|*}")
        echo "TEST ${target} e2e deselected ${d%%|*} ${d#*|}" | tee -a "${results}/${target}-tests.txt"
    done
    pytest_run e2e -m "e2e and not tumbler_e2e" "${files[@]}"
    verdict_from_tests e2e "$((SECONDS - s)) s"
}
verdict_from_tests() { # name, detail
    local line
    line="$(grep "^TESTS ${target} $1 " "${results}/${target}-tests.txt" | tail -1)"
    if [[ "${line}" == *"failed=0 error=0"* && "${line}" != *" passed=0 "* ]]; then
        record "tests/$1" PASS "${line#TESTS "${target}" "$1" }, $2"
    else
        record "tests/$1" FAIL "${line#TESTS "${target}" "$1" }, $2"
        show "${logs}/${target}-$1.log" 40
    fi
}

for target in ${targets}; do
    echo
    case "${target}" in
    core) echo "== ${target}: Bitcoin Core $("${core_bin}/bitcoind" -version | head -1 | sed 's/.* version //')" ;;
    ours) echo "== ${target}: our launcher as bitcoind, $("${ours_bin}/bitcoind" -version | head -1), node $("${ours_bin}/rbitcoin-node" --version)" ;;
    esac
    : >"${results}/${target}.txt"
    : >"${results}/${target}-tests.txt"
    for part in ${parts}; do
        maker_pids=() pids=() directory_pid=
        "${part}" || record "${part}" FAIL "the step itself failed (exit $?)"
        stop_makers
        for p in "${pids[@]:-}"; do [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true; done
        wait "${directory_pid:-0}" 2>/dev/null || true
        if [[ -n "${node_pid}" ]]; then stop_node || kill "${node_pid}" 2>/dev/null || true; node_pid=; fi
        sleep 2
    done
    rm -rf "${node_root}"
done

echo
echo "== summary (joinmarket-ng $(git -C "${jmng}" describe --tags --always 2>/dev/null || echo pinned))"
rc=0
# shellcheck disable=SC2086
python3 -I - "${results}" ${targets} <<'PY' || rc=1
import sys
from pathlib import Path

results, targets = Path(sys.argv[1]), sys.argv[2:]
steps, verdict = [], {}
for t in targets:
    for line in (results / f"{t}.txt").read_text().splitlines():
        _, _, step, v, *_ = line.split(" ", 4) + [""]
        if step not in steps:
            steps.append(step)
        verdict[(t, step)] = v
print(f"{'step':<22}" + "".join(f"{t:<8}" for t in targets))
for step in steps:
    print(f"{step:<22}" + "".join(f"{verdict.get((t, step), '-'):<8}" for t in targets))
# The tests whose outcome differs between the targets.
if len(targets) == 2:
    outcome = {}
    for t in targets:
        path = results / f"{t}-tests.txt"
        for line in path.read_text().splitlines() if path.exists() else []:
            if line.startswith("TEST "):
                _, _, suite, o, test, *_ = line.split(" ", 5) + [""]
                outcome[(t, suite, test)] = o
    keys = sorted({(s, n) for (_, s, n) in outcome})
    diff = [(s, n) for (s, n) in keys if outcome.get((targets[0], s, n)) != outcome.get((targets[1], s, n))]
    print(f"tests with another outcome on {targets[1]} than on {targets[0]}: {len(diff)}")
    for s, n in diff:
        print(f"  {s} {n}: {outcome.get((targets[0], s, n), '-')} -> {outcome.get((targets[1], s, n), '-')}")
sys.exit(0 if all(v == "PASS" for v in verdict.values()) else 1)
PY
exit "${rc}"
