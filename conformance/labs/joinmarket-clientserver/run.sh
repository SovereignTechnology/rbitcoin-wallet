#!/usr/bin/env bash
# JoinMarket 0.9.12 (joinmarket-clientserver) through its Bitcoin Core interface on descriptor wallets, unpatched
# (spec/09 section 10, goal G8): once against Bitcoin Core 32.1 (the control run) and once against our launcher installed
# as `bitcoind` in front of the stock rbitcoin node. Nothing sits between JoinMarket and the node it is given.
#
#   bash conformance/labs/joinmarket-clientserver/run.sh [both|core|ours] [work dir]
#
# Fetch step (everything from outside, pinned but for the exceptions README.md lists under Pins): Core's release and
# JoinMarket's source at the commit of [lab.joinmarket-clientserver] (conformance/pins.toml, through
# conformance/harness/fetch.py), its test IRC server and libsecp256k1 by the commits pinned there; for `ours` the stock
# node (conformance/harness/build_node.sh) and our release binaries; JoinMarket's Python packages from requirements.txt
# beside this file, by hash. Then the run, which fetches nothing. For each target, on a node of its own:
#
#   scenario  JoinMarket's own programs (genwallet.py, wallet-tool.py, yg-privacyenhanced.py, sendpayment.py) with
#             `blockchain_source = bitcoin-rpc`, each with a watch-only descriptor wallet in the node made as its
#             docs/USAGE.md says, meeting on a local IRC server (the miniircd of its test suite):
#               wallets   two makers' and a taker's wallets made (genwallet.py), each with its node wallet
#               sync      a first sync of each (its addresses imported), then funded, then synced again
#               makers    two yield generators (yg-privacyenhanced.py) up, offers announced
#               coinjoin  sendpayment.py of 0.5 BTC from mixdepth 0 to the next with both makers, then confirmed
#               reorg     the CoinJoin's block invalidated, two empty blocks mined over it, then mined again
#               restart   makers and node stopped and started; every wallet the same before and after, and the same
#                         through JoinMarket's other sync (--recoversync)
#               sweep     a sendpayment.py sweep of mixdepth 1 with the restarted makers, then confirmed
#   tests     the files of JoinMarket's own test suite that use the node, as its test/run_tests.sh runs them (its
#             conftest.py starts the node and the IRC servers), with the node wallet the suite pays from made a
#             descriptor wallet by the lab first; the tests that need a legacy wallet are deselected (TEST_DESELECT)
#
# Prints one STEP line per step and a summary table. Exit 0 when every step of every target run passed.
# Runs ONLY in a throwaway VM with network, as root (it installs packages): kata-run --net ... Never on a workstation.
set -euo pipefail
targets="${1:-both}"
work="${2:-/tmp/rbw-lab}"
case "${targets}" in both) targets="core ours" ;; core | ours) ;; *) echo "usage: run.sh [both|core|ours] [work dir]" >&2; exit 2 ;; esac
# JMCS_PARTS picks the halves (scenario, tests), JMCS_TEST_FILES the test files and JMCS_TEST_TIMEOUT the seconds the
# test half may take, for a narrower run while a finding is looked at.
parts="${JMCS_PARTS:-scenario tests}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
harness="${root}/conformance/harness"
mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
jm="${work}/lab-joinmarket-clientserver"
logs="${work}/jmcs-logs"
results="${work}/jmcs-results"
rm -rf "${logs}" "${results}"
mkdir -p "${logs}" "${results}"

RPC_PORT=18443
P2P_PORT=18444
IRC_PORT=16667
# JoinMarket's test credentials (test/bitcoin.conf, test/regtest_joinmarket.cfg).
RPC_USER=bitcoinrpc
RPC_PASSWORD=123456abcdef  # gitleaks:allow (JoinMarket test credential)
# The passphrase of the lab's regtest JoinMarket wallets.
WALLET_PASSWORD=jmcs-lab-regtest
FUND_COUNT=3
FUND_SATS=100000000 # 3 UTXOs of 1 BTC in mixdepth 0 of each wallet
CJ_SATS=50000000    # the CoinJoin: 0.5 BTC
# The files of JoinMarket's test suite that use the node (they name the fixture setup_regtest_bitcoind), but for
# test/unified/ygrunner.py, which is a helper that runs yield generators until it is stopped, not a test.
TEST_FILES=(
    test/jmclient/test_blockchaininterface.py
    test/jmclient/test_bond_calc.py
    test/jmclient/test_client_protocol.py
    test/jmclient/test_coinjoin.py
    test/jmclient/test_commitment_utils.py
    test/jmclient/test_configure.py
    test/jmclient/test_core_nohistory_sync.py
    test/jmclient/test_payjoin.py
    test/jmclient/test_podle.py
    test/jmclient/test_privkeys.py
    test/jmclient/test_psbt_wallet.py
    test/jmclient/test_schedule.py
    test/jmclient/test_snicker.py
    test/jmclient/test_taker.py
    test/jmclient/test_tx_creation.py
    test/jmclient/test_valid_addresses.py
    test/jmclient/test_wallet.py
    test/jmclient/test_wallet_rpc.py
    test/jmclient/test_wallets.py
    test/jmclient/test_walletservice.py
    test/jmclient/test_walletutils.py
    test/jmclient/test_yieldgenerator.py
    test/jmdaemon/test_daemon_protocol.py
    test/jmdaemon/test_irc_messaging.py
    test/jmdaemon/test_orderbookwatch.py
    test/unified/test_e2e_coinjoin.py
)
[[ -n "${JMCS_TEST_FILES:-}" ]] && read -r -a TEST_FILES <<<"${JMCS_TEST_FILES}"
# Tests that cannot pass on Core 32.1 whatever the node, each with its reason; they fail on the Core control run.
# Deselected, and listed in the results as `deselected`.
LEGACY="needs the suite's node wallet jm-test-wallet to hold keys (the suite mines to and pays from it) and to take JoinMarket's watch-only address imports; only a legacy wallet does both, and Core 30 and later make none"
FEE_FLOOR="expects the node's fee estimate to stay above 1000 sat/kvB, the minimum relay fee older Core releases default to; Core 32.1's is 100 sat/kvB, and once the earlier tests' transactions have fed its estimator, estimatesmartfee answers about that (the control run logs a feerate of 112 sat/kvB), so the check under test never fires. Alone, on a chain with no estimate, it passes"
TEST_DESELECT=(
    "test/jmclient/test_blockchaininterface.py|${LEGACY}"
    "test/jmclient/test_coinjoin.py|${LEGACY}"
    "test/jmclient/test_payjoin.py|${LEGACY}"
    "test/jmclient/test_snicker.py|${LEGACY}"
    "test/jmclient/test_tx_creation.py|${LEGACY}"
    "test/jmclient/test_wallet_rpc.py|${LEGACY}"
    "test/jmclient/test_walletservice.py|${LEGACY}"
    "test/unified/test_e2e_coinjoin.py|${LEGACY}"
    "test/jmclient/test_psbt_wallet.py::test_create_and_sign_psbt_with_legacy|${LEGACY}"
    "test/jmclient/test_psbt_wallet.py::test_create_psbt_and_sign|${LEGACY}"
    "test/jmclient/test_psbt_wallet.py::test_payjoin_workflow|${LEGACY}"
    "test/jmclient/test_wallet.py::test_cache_cleared|${LEGACY}"
    "test/jmclient/test_wallet.py::test_wallet_mixdepth_decrease|${LEGACY}"
    "test/jmclient/test_wallets.py::test_query_utxo_set|${LEGACY}"
    "test/jmclient/test_yieldgenerator.py::OidToOrderTests::test_chooses_single_utxo|${LEGACY}"
    "test/jmclient/test_yieldgenerator.py::OidToOrderTests::test_extra_with_dust_threshold|${LEGACY}"
    "test/jmclient/test_wallets.py::test_absurd_fee|${FEE_FLOOR}"
)

# Logs are printed only through this: no address, key, seed, descriptor or long hex string leaves the VM.
redact() {
    sed -E \
        -e 's/\b(bc|tb|bcrt)1[ac-hj-np-z02-9]{8,}/<addr>/g' \
        -e 's/\b[tuvxyzTUVXYZ](pub|prv)[1-9A-HJ-NP-Za-km-z]{20,}/<key>/g' \
        -e 's/\b[mn2][1-9A-HJ-NP-Za-km-z]{25,34}\b/<addr>/g' \
        -e 's/[0-9a-fA-F]{40,}/<hex>/g' \
        -e 's/(recovery_seed|seed|mnemonic)([:=]).*/\1\2<redacted>/gI' \
        -e 's/\b(wpkh|wsh|sh|tr|pkh|addr|raw|combo|multi|sortedmulti|rawtr)\([^ ]*/\1(<desc>/g' \
        -e 's/cHNidP[A-Za-z0-9+\/=]*/<psbt>/g' \
        -e 's/\b([a-z]{3,8} ){11,23}[a-z]{3,8}\b/<words>/g' |
        cut -c1-300
}
show() { echo "-- ${1##*/} (last ${2} lines)"; tail -n "$2" "$1" 2>/dev/null | redact || true; }

# ---- fetch ----------------------------------------------------------------------------------------------------------
echo "== fetch"
python3 "${harness}/fetch.py" --dest "${work}" --release --lab joinmarket-clientserver
python3 - "${harness}" "${work}" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import fetch  # noqa: E402

pin = fetch.inv.load_toml(fetch.inv.PINS)["lab"]["joinmarket-clientserver"]
dest = Path(sys.argv[2])
fetch.fetch_commit("miniircd", pin["miniircd_repo"], pin["miniircd_commit"], dest / "jmcs-miniircd")
fetch.fetch_commit(f"libsecp256k1 {pin['secp256k1_tag']}", pin["secp256k1_repo"], pin["secp256k1_commit"], dest / "jmcs-secp256k1")
PY
core_bin="${work}/core-release/bin"
# Every script here and JoinMarket's own test harness use the stock bitcoin-cli, against either node.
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
    # The product, as a user installs it: the launcher as `bitcoind`, the rest and the node beside it. The stock
    # bitcoin-cli goes beside them too: JoinMarket's test harness takes both from one directory (--btcroot).
    rm -rf "${ours_bin}" && mkdir -p "${ours_bin}"
    cp "${work}/target/release/rbw-launcher" "${ours_bin}/bitcoind"
    for b in rbw-edge rbw-util rbw-chain rbw-walletd; do cp "${work}/target/release/${b}" "${ours_bin}/${b}"; done
    cp "${work}/node/rbitcoin-node" "${ours_bin}/rbitcoin-node"
    (cd "${ours_bin}" && for f in *; do echo "  ${f} sha256 $(sha256sum "${f}" | cut -c1-16)..."; done)
    cp "${core_bin}/bitcoin-cli" "${ours_bin}/bitcoin-cli"
fi

echo "== JoinMarket's Python packages and libraries"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
# What its install.sh asks of Debian (deps_install), less what is already there, plus libsodium, which install.sh builds
# from a release tarball and libnacl only needs to find.
apt-get install -y -qq --no-install-recommends python3-venv python3-dev libsodium23 autoconf automake libtool make gcc \
    pkg-config >/dev/null
venv="${work}/jmcs-venv"
rm -rf "${venv}"
python3 -m venv "${venv}"
# shellcheck disable=SC1091
source "${venv}/bin/activate"
pip_q=(pip install -q --disable-pip-version-check)
# The whole set, each file by hash; it is closed (every dependency is in it), so pip resolves nothing itself.
"${pip_q[@]}" --require-hashes --no-deps -r "${here}/requirements.txt" >"${logs}/pip.log" 2>&1 \
    || { show "${logs}/pip.log" 30; exit 3; }
# libsecp256k1 as install.sh builds it (libsecp256k1_build), into the virtual environment, where jmbitcoin looks first.
(cd "${work}/jmcs-secp256k1" && git clean -qfdx && ./autogen.sh && ./configure --enable-module-recovery --prefix "${venv}" \
    --enable-experimental --enable-module-ecdh --enable-benchmark=no && make -j"$(nproc)" && make install) \
    >"${logs}/secp256k1.log" 2>&1 || { show "${logs}/secp256k1.log" 30; exit 3; }
# JoinMarket itself, editable as install.sh installs it, with the pinned build tools and no build isolation.
"${pip_q[@]}" --no-deps --no-build-isolation --no-index -e "${jm}" >"${logs}/pip-jm.log" 2>&1 \
    || { show "${logs}/pip-jm.log" 30; exit 3; }
pip check >"${logs}/pip-check.log" 2>&1 || { show "${logs}/pip-check.log" 20; exit 3; }
python3 -c 'import jmbitcoin, jmclient, jmdaemon' 2>"${logs}/import.log" || { show "${logs}/import.log" 20; exit 3; }
echo "joinmarket-clientserver $(git -C "${jm}" rev-parse --short=12 HEAD), $(python3 --version), pytest $(python3 -m pytest --version 2>&1 | awk '{print $2}')"

# ---- the run: nothing below fetches -----------------------------------------------------------------------------------
# Wallets go on a local filesystem: the shared disk of the guest is FUSE, where our wallets refuse to open (spec/05
# WF-174) and where Core's would be slow. Both nodes get the same place; run_tests.sh puts its node there too.
node_root=/dev/shm/rbw-jmcs
if [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" != tmpfs ]]; then
    echo "/dev/shm is not a tmpfs: no local filesystem for the nodes" >&2
    exit 4
fi
rpcauth="$(python3 -I -c 'import hashlib, hmac, secrets, sys
salt = secrets.token_hex(16)
print(sys.argv[1] + ":" + salt + "$" + hmac.new(salt.encode(), sys.argv[2].encode(), hashlib.sha256).hexdigest())' \
    "${RPC_USER}" "${RPC_PASSWORD}")"
cli() { "${cli_dir}/bitcoin-cli" -regtest -rpcport="${RPC_PORT}" -rpcuser="${RPC_USER}" -rpcpassword="${RPC_PASSWORD}" "$@"; }

target=
node_pid=
datadir=
pids=()
cleanup() {
    for p in "${pids[@]:-}"; do [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true; done
    if cli getblockcount >/dev/null 2>&1; then
        cli stop >/dev/null 2>&1 || true
        for _ in $(seq 1 60); do cli getblockcount >/dev/null 2>&1 || break; sleep 1; done
    fi
    [[ -n "${node_pid}" ]] && kill "${node_pid}" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

record() { # step verdict detail
    printf 'STEP %s %s %s %s\n' "${target}" "$1" "$2" "${3:-}" | tee -a "${results}/${target}.txt"
}

MSG=
node_bin() { case "${target}" in core) echo "${core_bin}" ;; ours) echo "${ours_bin}" ;; esac; }
# The scenario's node: JoinMarket's test settings (test/bitcoin.conf: its user and password, -fallbackfee), the user
# given by -rpcauth so that the cookie file is written too (maker1 authenticates with it).
start_node() { # log name; sets node_pid, MSG
    "$(node_bin)/bitcoind" -regtest -datadir="${datadir}" -server=1 -rpcauth="${rpcauth}" -rpcport="${RPC_PORT}" \
        -port="${P2P_PORT}" -fallbackfee=0.0002 -printtoconsole=0 >"${logs}/${target}-$1.out" 2>&1 &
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
mine() { cli generatetoaddress "$1" "$(cli -rpcwallet=funder getnewaddress)" >/dev/null; }
mempool_size() { cli getmempoolinfo | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["size"])'; }

# ---- JoinMarket's programs ------------------------------------------------------------------------------------------
jm_home() { echo "${work}/jm/${target}-$1"; }
# A participant's joinmarket.cfg: what it changes from JoinMarket's defaults. `network = testnet` is what JoinMarket says
# to set for regtest (its configuration's [BLOCKCHAIN] notes); with `bitcoin-rpc` that gives testnet addresses, and
# those of p2sh-segwit wallets (`native = false`) are regtest's too, where native segwit ones (tb1) are not: README.md.
write_cfg() { # who daemon_port
    local home auth
    home="$(jm_home "$1")"
    mkdir -p "${home}"
    if [[ "$1" == maker1 ]]; then
        auth="rpc_cookie_file = ${datadir}/regtest/.cookie"
    else
        auth="rpc_user = ${RPC_USER}
rpc_password = ${RPC_PASSWORD}"
    fi
    cat >"${home}/joinmarket.cfg" <<EOF
[DAEMON]
no_daemon = 1
daemon_port = $2
daemon_host = localhost
use_ssl = false

[BLOCKCHAIN]
blockchain_source = bitcoin-rpc
network = testnet
rpc_host = 127.0.0.1
rpc_port = ${RPC_PORT}
${auth}
rpc_wallet_file = jm-$1

[MESSAGING:server1]
type = irc
host = 127.0.0.1
hostid = localhost1
channel = joinmarket-pit
port = ${IRC_PORT}
usessl = false
socks5 = false
socks5_host = localhost
socks5_port = 9150

[LOGGING]
console_log_level = DEBUG
color = false

[POLICY]
native = false
minimum_makers = 2
max_cj_fee_abs = 200000
max_cj_fee_rel = 0.01
EOF
}
jm_script() { # log name, then a script of scripts/ and its arguments: runs it with the wallet's password on stdin
    local log=$1
    shift
    printf '%s\n' "${WALLET_PASSWORD}" | (cd "${jm}/scripts" && exec python3 "$@") >"${logs}/${target}-${log}.log" 2>&1
}
state() { # label [fast|recover]: prints the STATE line and keeps it in LAST_STATE, which `field` reads
    local line
    line="$(printf '%s\n' "${WALLET_PASSWORD}" | python3 "${here}/jmcs_state.py" state "$1" "$(jm_home "$1")" "${2:-fast}" \
        2>>"${logs}/${target}-state.log" | grep '^STATE ' | tail -1)" || true
    echo "${line:-STATE $1 error=no answer (see the log)}" | tee -a "${logs}/${target}-states.txt"
    LAST_STATE="${line}"
}
field() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<"${LAST_STATE}"; }
# wallet-tool.py summary, JoinMarket's own sync and display: prints its total in BTC, or what went wrong.
summary_total() { # who tag
    local log="${logs}/${target}-$1-summary-$2.log"
    printf '%s\n' "${WALLET_PASSWORD}" | (cd "${jm}/scripts" && exec python3 wallet-tool.py --datadir="$(jm_home "$1")" \
        --wallet-password-stdin wallet.jmdat summary) >"${log}" 2>&1 || { echo "exit $?"; return; }
    if grep -q 'restart this joinmarket application' "${log}"; then echo restart; return; fi
    sed -n 's/^Total balance:[[:space:]]*\([0-9.]*\).*/\1/p' "${log}" | tail -1
}

irc_pid=
# The run is root in its VM, and miniircd refuses root unless told so (--setuid root).
start_irc() {
    python3 "${work}/jmcs-miniircd/miniircd" --setuid root --listen=127.0.0.1 --ports="${IRC_PORT}" \
        >"${logs}/${target}-irc.log" 2>&1 &
    irc_pid=$!
    pids+=("${irc_pid}")
    for _ in $(seq 1 30); do (exec 3<>"/dev/tcp/127.0.0.1/${IRC_PORT}") 2>/dev/null && return 0; sleep 1; done
    MSG="the IRC server did not listen in 30 s"
    show "${logs}/${target}-irc.log" 20
    return 1
}
maker_pids=()
maker_round=0
start_makers() {
    maker_round=$((maker_round + 1))
    maker_pids=()
    local i
    for i in 1 2; do
        printf '%s\n' "${WALLET_PASSWORD}" | (cd "${jm}/scripts" && exec python3 yg-privacyenhanced.py \
            --datadir="$(jm_home "maker${i}")" --wallet-password-stdin wallet.jmdat) \
            >"${logs}/${target}-maker${i}-${maker_round}.log" 2>&1 &
        maker_pids+=($!)
        pids+=($!)
    done
    local ready
    for _ in $(seq 1 300); do
        ready=0
        for i in 1 2; do
            grep -q 'JM daemon setup complete' "${logs}/${target}-maker${i}-${maker_round}.log" 2>/dev/null && ready=$((ready + 1))
            kill -0 "${maker_pids[$((i - 1))]}" 2>/dev/null || { MSG="maker${i} exited"; show "${logs}/${target}-maker${i}-${maker_round}.log" 40; return 1; }
        done
        [[ ${ready} == 2 ]] && return 0
        sleep 1
    done
    MSG="the makers did not announce in 300 s"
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
# sendpayment.py with a one-line schedule (its -S format): the destination INTERNAL is the next mixdepth of the taker's
# own wallet, chosen by JoinMarket. It stops once the CoinJoin is in the node's mempool; then it must be the only one.
coinjoin() { # log name, schedule line
    local sch="${work}/jm/${target}-$1.sch" n
    echo "$2" >"${sch}"
    printf '%s\n' "${WALLET_PASSWORD}" | (cd "${jm}/scripts" && exec timeout 900 python3 sendpayment.py \
        --datadir="$(jm_home taker)" --wallet-password-stdin --yes -S "${sch}" wallet.jmdat) \
        >"${logs}/${target}-$1.log" 2>&1 || { MSG="sendpayment.py exited with $?"; return 1; }
    n="$(mempool_size)"
    [[ "${n}" == 1 ]] || { MSG="the node's mempool holds ${n} transactions after sendpayment.py, not the CoinJoin alone"; return 1; }
}
show_coinjoin() { # log name
    show "${logs}/${target}-$1.log" 40
    local i
    for i in 1 2; do show "${logs}/${target}-maker${i}-${maker_round}.log" 25; done
}

# ---- scenario -------------------------------------------------------------------------------------------------------
scenario() {
    local s ok out h hash who i m1 m2 port t
    new_datadir
    if start_node scenario-node; then record scenario/node-start PASS "${MSG}"; else record scenario/node-start FAIL "${MSG}"; return; fi
    # The lab's own funding wallet, with keys, loaded at every start.
    cli -named createwallet wallet_name=funder load_on_startup=true >/dev/null
    mine 110

    s=${SECONDS}
    ok=1
    out=
    port=27183
    for who in maker1 maker2 taker; do
        # docs/USAGE.md, "Setting a Core wallet": one per JoinMarket wallet, watch-only.
        cli -named createwallet "wallet_name=jm-${who}" disable_private_keys=true >/dev/null || { ok=0; out+="createwallet jm-${who} failed; "; }
        write_cfg "${who}" "${port}"
        port=$((port + 100))
        jm_script "${who}-genwallet" genwallet.py --datadir="$(jm_home "${who}")" --wallet-password-stdin wallet.jmdat \
            || { ok=0; out+="genwallet.py ${who} exited with $?; "; }
    done
    if [[ ${ok} == 1 ]]; then
        record scenario/wallets PASS "3 JoinMarket wallets (genwallet.py, p2sh-segwit), 3 watch-only node wallets, $((SECONDS - s)) s"
    else
        record scenario/wallets FAIL "${out}"
        for who in maker1 maker2 taker; do grep -v -i 'seed' "${logs}/${target}-${who}-genwallet.log" | tail -n 15 | redact; done
        return
    fi

    # Sync, as a user meets it: wallet-tool.py on a new wallet imports its addresses into the node's wallet and asks to
    # be run again; run again, it shows the empty wallet. Funded (3 new addresses of mixdepth 0 each, paid from funder),
    # mined, then synced by wallet-tool.py and by the state helper.
    s=${SECONDS}
    ok=1
    out=
    for who in maker1 maker2 taker; do
        t="$(summary_total "${who}" 1)"
        [[ "${t}" == restart ]] || { ok=0; out+="${who}: the first wallet-tool.py summary says '${t}', not that it imported and must restart; "; }
        t="$(summary_total "${who}" 2)"
        [[ "${t}" == 0.00000000 ]] || { ok=0; out+="${who}: the second wallet-tool.py summary says '${t}', not 0; "; }
        printf '%s\n' "${WALLET_PASSWORD}" | python3 "${here}/jmcs_state.py" fund "${who}" "$(jm_home "${who}")" 0 \
            "${FUND_COUNT}" "${FUND_SATS}" funder >>"${logs}/${target}-fund.log" 2>&1 || { ok=0; out+="funding ${who} failed; "; }
    done
    mine 6
    for who in maker1 maker2 taker; do
        t="$(summary_total "${who}" 3)"
        [[ "${t}" == 3.00000000 ]] || { ok=0; out+="${who}: wallet-tool.py summary says '${t}', not 3 BTC; "; }
        state "${who}"
        [[ "$(field utxos)" == "${FUND_COUNT}" && "$(field confirmed)" == "${FUND_COUNT}" && "$(field total)" == $((FUND_COUNT * FUND_SATS)) \
            && "$(field md0)" == "${FUND_COUNT}/${FUND_COUNT}/$((FUND_COUNT * FUND_SATS))" ]] \
            || { ok=0; out+="${who}: not ${FUND_COUNT} confirmed UTXOs of 1 BTC in mixdepth 0; "; }
        case "${who}" in maker1) m1="$(field total)" ;; maker2) m2="$(field total)" ;; esac
    done
    if [[ ${ok} == 1 ]]; then
        record scenario/sync PASS "first sync imported, second empty; funded and synced: 3 wallets of ${FUND_COUNT} UTXOs of 1 BTC, $((SECONDS - s)) s"
    else
        record scenario/sync FAIL "${out}"
        tail -6 "${logs}/${target}-states.txt"; show "${logs}/${target}-state.log" 30; show "${logs}/${target}-fund.log" 20
        for who in maker1 maker2 taker; do show "$(ls -t "${logs}/${target}-${who}"-summary-*.log | head -1)" 15; done
        return
    fi

    s=${SECONDS}
    if start_irc && start_makers; then
        record scenario/makers PASS "IRC server and 2 yield generators up, offers announced, $((SECONDS - s)) s"
    else
        record scenario/makers FAIL "${MSG}"; return
    fi

    s=${SECONDS}
    if coinjoin taker-coinjoin "0, ${CJ_SATS}, 2, INTERNAL, 0, 16, 0"; then
        mine 1
        state taker
        if [[ "$(field md1)" == "1/1/${CJ_SATS}" && "$(field confirmed)" == "$(field utxos)" && "$(mempool_size)" == 0 ]]; then
            record scenario/coinjoin PASS "0.5 BTC with 2 makers, confirmed, mixdepth 1 = 1 UTXO, $((SECONDS - s)) s"
        else
            record scenario/coinjoin FAIL "confirmed, but the taker's wallet is not 1 confirmed UTXO of 0.5 BTC in mixdepth 1 and all confirmed"
            return
        fi
    else
        record scenario/coinjoin FAIL "${MSG}"
        show_coinjoin taker-coinjoin
        return
    fi

    # Reorg: the CoinJoin's block goes, two empty blocks take its place, then it is mined again.
    s=${SECONDS}
    ok=1
    out=
    local pre_total pre_utxos addr
    pre_total="$(field total)" pre_utxos="$(field utxos)"
    h="$(cli getblockcount)"
    hash="$(cli getblockhash "${h}")"
    cli invalidateblock "${hash}" >/dev/null
    [[ "$(mempool_size)" == 1 ]] || { ok=0; out+="the CoinJoin is not back in the mempool; "; }
    state taker
    [[ "$(field height)" == $((h - 1)) && "$(field md1)" == "1/0/${CJ_SATS}" && "$(field total)" == "${pre_total}" && "$(field utxos)" == "${pre_utxos}" ]] \
        || { ok=0; out+="after invalidateblock: not height h-1 with the CoinJoin's outputs unconfirmed and the same total; "; }
    addr="$(cli -rpcwallet=funder getnewaddress)"
    if ! cli generateblock "${addr}" '[]' >/dev/null || ! cli generateblock "${addr}" '[]' >/dev/null; then
        ok=0; out+="generateblock failed; "
    fi
    state taker
    [[ "$(field height)" == $((h + 1)) && "$(field md1)" == "1/0/${CJ_SATS}" && "$(field total)" == "${pre_total}" ]] \
        || { ok=0; out+="on the longer fork: not height h+1 with the CoinJoin unconfirmed; "; }
    mine 1
    state taker
    [[ "$(field height)" == $((h + 2)) && "$(field md1)" == "1/1/${CJ_SATS}" && "$(field total)" == "${pre_total}" && "$(field confirmed)" == "$(field utxos)" ]] \
        || { ok=0; out+="mined again: not height h+2 with everything confirmed; "; }
    # The taker's commitment for the sweep needs a UTXO of 5 confirmations (taker_utxo_age).
    mine 5
    if [[ ${ok} == 1 ]]; then record scenario/reorg PASS "unconfirmed after invalidateblock and on the fork, confirmed again, $((SECONDS - s)) s"
    else record scenario/reorg FAIL "${out}"; fi

    # Restart: makers and node stopped and started; every wallet the same before and after.
    s=${SECONDS}
    ok=1
    out=
    stop_makers
    local before=() after=()
    for who in taker maker1 maker2; do
        state "${who}"; before+=("$(field height) $(field utxos) $(field total) $(field txs) $(field digest)")
    done
    if ! stop_node; then record scenario/restart FAIL "${MSG}"; return; fi
    if ! start_node scenario-node-2; then record scenario/restart FAIL "start again: ${MSG}"; return; fi
    # funder was made with load_on_startup; JoinMarket's own wallets were not, and JoinMarket loads them itself.
    if ! cli listwallets | grep -q '"funder"'; then
        ok=0; out+="funder (load_on_startup) is not loaded after the restart; "
        cli loadwallet funder >/dev/null 2>&1 || true
    fi
    for who in taker maker1 maker2; do
        state "${who}"; after+=("$(field height) $(field utxos) $(field total) $(field txs) $(field digest)")
    done
    for i in 0 1 2; do
        [[ -n "${before[$i]}" && "${before[$i]}" == "${after[$i]}" ]] || { ok=0; out+="wallet $((i + 1)) of 3 differs after the restart; "; }
    done
    # JoinMarket's other sync (--recoversync: listtransactions and the labels, not listaddressgroupings) sees the same.
    state taker recover
    [[ "$(field utxos) $(field total) $(field digest)" == "$(cut -d' ' -f2,3,5 <<<"${after[0]}")" ]] \
        || { ok=0; out+="the taker's --recoversync differs from its default sync; "; }
    cli listwallets | grep -q '"jm-taker"' || { ok=0; out+="JoinMarket did not load its node wallet again; "; }
    if ! start_makers; then ok=0; out+="makers: ${MSG}; "; fi
    if [[ ${ok} == 1 ]]; then record scenario/restart PASS "3 wallets the same after the node's restart (default and recover sync), makers up again, $((SECONDS - s)) s"
    else record scenario/restart FAIL "${out}"; return; fi

    # Sweep: all of mixdepth 1 into mixdepth 2, with the restarted makers.
    s=${SECONDS}
    if coinjoin taker-sweep "1, 0, 2, INTERNAL, 0, 16, 0"; then
        mine 1
        state taker
        ok=1
        [[ "$(field md1)" == "0/0/0" && "$(field md2)" == 1/1/* && "$(field confirmed)" == "$(field utxos)" ]] || ok=0
        stop_makers
        state maker1
        [[ "$(field total)" -gt "${m1}" ]] || ok=0
        state maker2
        [[ "$(field total)" -gt "${m2}" ]] || ok=0
        if [[ ${ok} == 1 ]]; then
            record scenario/sweep PASS "mixdepth 1 swept into 1 UTXO of mixdepth 2, confirmed; both makers earned, $((SECONDS - s)) s"
        else
            record scenario/sweep FAIL "confirmed, but mixdepth 1 is not empty, mixdepth 2 not 1 UTXO, or a maker earned nothing"
        fi
    else
        record scenario/sweep FAIL "${MSG}"
        show_coinjoin taker-sweep
    fi
}

# ---- JoinMarket's own test suite ------------------------------------------------------------------------------------
tests() {
    local s v conf tdir
    # As test/run_tests.sh sets it up: a datadir with test/bitcoin.conf, `deprecatedrpc=create_bdb` when the node says
    # it is version 26 or later, and the datadir line; the cfg test/regtest_joinmarket.cfg linked as ./joinmarket.cfg;
    # miniircd beside conftest.py.
    rm -rf "${node_root}"
    tdir="${node_root}/jm_test_home/.bitcoin"
    mkdir -p "${tdir}"
    conf="${tdir}/bitcoin.conf"
    cp "${jm}/test/bitcoin.conf" "${conf}"
    v="$("$(node_bin)/bitcoind" -version -datadir="${tdir}" | grep -Eo 'v[0-9]+' | head -1 | tr -d v)"
    if (( v >= 26 )); then echo "deprecatedrpc=create_bdb" >>"${conf}"; fi
    echo "datadir=${tdir}" >>"${conf}"
    # The node wallet the suite mines to and pays from, made before conftest.py starts the node: a descriptor wallet with
    # keys. conftest.py's own createwallet asks for a legacy one on version 22 or later, which Core 30 and later refuse;
    # its loadwallet then loads this one.
    datadir="${tdir}"
    local extra=()
    if (( v >= 26 )); then extra=(-allowignoredconf=1); fi # as conftest.py starts it
    "$(node_bin)/bitcoind" -regtest -conf="${conf}" "${extra[@]}" -printtoconsole=0 >"${logs}/${target}-tests-pre.out" 2>&1 &
    node_pid=$!
    # As the scenario's start_node: the node answers first, then the wallet is made.
    local up=
    for _ in $(seq 1 300); do
        kill -0 "${node_pid}" 2>/dev/null || break
        "${cli_dir}/bitcoin-cli" -regtest -conf="${conf}" getblockchaininfo >/dev/null 2>&1 && { up=1; break; }
        sleep 1
    done
    if [[ -z "${up}" ]]; then
        record tests/suite FAIL "the node for the suite did not answer"; show "${logs}/${target}-tests-pre.out" 20; return
    fi
    if ! "${cli_dir}/bitcoin-cli" -regtest -conf="${conf}" createwallet jm-test-wallet >/dev/null 2>"${logs}/${target}-tests-pre.err"; then
        record tests/suite FAIL "the node for the suite did not make jm-test-wallet"; show "${logs}/${target}-tests-pre.err" 10; show "${logs}/${target}-tests-pre.out" 20; return
    fi
    stop_node || { record tests/suite FAIL "${MSG}"; return; }
    # conftest.py starts ./miniircd/miniircd with the motd beside it. The run is root in its VM, so the miniircd it finds
    # there adds --setuid root, without which miniircd refuses root; everything else is miniircd's own.
    local irc="${work}/jmcs-miniircd-root"
    rm -rf "${irc}" && mkdir -p "${irc}"
    printf '#!/bin/sh\nexec python3 %q --setuid root "$@"\n' "${work}/jmcs-miniircd/miniircd" >"${irc}/miniircd"
    chmod 755 "${irc}/miniircd"
    ln -s "${work}/jmcs-miniircd/testmotd" "${irc}/testmotd"
    (cd "${jm}" && ln -sfn ./test/regtest_joinmarket.cfg joinmarket.cfg && ln -sfn "${irc}" miniircd)
    local args=() d
    for d in "${TEST_DESELECT[@]}"; do
        args+=(--deselect "${d%%|*}")
        echo "TEST ${target} suite deselected ${d%%|*} ${d#*|}" | tee -a "${results}/${target}-tests.txt"
    done
    s=${SECONDS}
    local xml="${logs}/${target}-suite.xml"
    # Its own runner's arguments (run_tests.sh, run_jm_tests). timeout signals the whole process group: pytest and the
    # IRC servers conftest.py starts (it stops them itself when the session ends).
    (cd "${jm}" && exec timeout -s INT --kill-after=60 "${JMCS_TEST_TIMEOUT:-1500}" python3 -m pytest -v -rfE \
        --btcconf="${conf}" --btcpwd="${RPC_PASSWORD}" --btcroot="$(node_bin)" --btcuser="${RPC_USER}" --nirc=2 -p no:warnings \
        -p no:cacheprovider -o junit_logging=all --junitxml="${xml}" "${TEST_FILES[@]}" "${args[@]}") \
        >"${logs}/${target}-suite.log" 2>&1 || true
    # conftest.py stops the node at the end of the session; make sure it is down before the next part.
    for _ in $(seq 1 120); do "${cli_dir}/bitcoin-cli" -regtest -conf="${conf}" getblockcount >/dev/null 2>&1 || break; sleep 1; done
    "${cli_dir}/bitcoin-cli" -regtest -conf="${conf}" stop >/dev/null 2>&1 || true
    python3 -I - "${xml}" "${target}" "${jm}" <<'PY' | redact | tee -a "${results}/${target}-tests.txt"
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import hashlib

xml, target, jm = sys.argv[1:4]
if not Path(xml).exists():
    print(f"TESTS {target} suite error=no junit report")
    sys.exit(0)


def node_id(classname: str, name: str) -> str:
    """pytest's id of a test from the report's dotted class name: the file, then any class in it. Long parameters
    (some are upstream's test vectors: a mnemonic, PSBTs) print as a digest."""
    if "[" in name and name.endswith("]"):
        base, param = name[:-1].split("[", 1)
        if len(param) > 60 or " " in param:
            name = f"{base}[#{hashlib.sha256(param.encode()).hexdigest()[:12]}]"
    parts = classname.split(".")
    for n in range(len(parts), 0, -1):
        path = "/".join(parts[:n]) + ".py"
        if (Path(jm) / path).is_file():
            return "::".join([path, *parts[n:], name])
    return classname + "::" + name


# One outcome per test: a test that fails and then errors in its teardown is in the report twice; the first of failed,
# error, skipped, passed wins.
rank = {"failed": 0, "error": 1, "skipped": 2, "passed": 3}
tests = {}
for case in ET.parse(xml).getroot().iter("testcase"):
    test = node_id(case.get("classname", ""), case.get("name", ""))
    outcome, why = "passed", ""
    for kind in ("failure", "error", "skipped"):
        node = case.find(kind)
        if node is not None:
            outcome = {"failure": "failed"}.get(kind, kind)
            why = " ".join((node.get("message") or node.text or "").split())[:200]
            break
    if test not in tests or rank[outcome] < rank[tests[test][0]]:
        tests[test] = (outcome, why)
counts = {"passed": 0, "failed": 0, "error": 0, "skipped": 0}
for test, (outcome, why) in tests.items():
    counts[outcome] += 1
    print(f"TEST {target} suite {outcome} {test} {why}".rstrip())
print(f"TESTS {target} suite " + " ".join(f"{k}={v}" for k, v in counts.items()))
PY
    local line
    line="$(grep "^TESTS ${target} suite " "${results}/${target}-tests.txt" | tail -1)"
    if [[ "${line}" == *"failed=0 error=0"* && "${line}" != *" passed=0 "* ]]; then
        record tests/suite PASS "${line#TESTS "${target}" suite }, $((SECONDS - s)) s"
    else
        record tests/suite FAIL "${line#TESTS "${target}" suite }, $((SECONDS - s)) s"
        grep -E '^(FAILED|ERROR) ' "${logs}/${target}-suite.log" | head -40 | redact
        show "${logs}/${target}-suite.log" 30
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
        maker_pids=() pids=() irc_pid=
        "${part}" || record "${part}" FAIL "the step itself failed (exit $?)"
        stop_makers
        for p in "${pids[@]:-}"; do [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true; done
        wait "${irc_pid:-0}" 2>/dev/null || true
        if [[ -n "${node_pid}" ]]; then stop_node || kill "${node_pid}" 2>/dev/null || true; node_pid=; fi
        sleep 2
    done
    rm -rf "${node_root}"
done

echo
echo "== summary (joinmarket-clientserver $(git -C "${jm}" describe --tags --always 2>/dev/null || echo pinned))"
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
