#!/usr/bin/env bash
# Run Core's functional tests of one gate against OUR binaries and the stock rbitcoin node.
#
#   bash conformance/harness/lab_gate.sh <gate> [work dir] [test name...]
#
# <gate> is one of the inventory's gates (G-a, G-b, G-c, M1, ...): every in-scope row of that gate and of the
# earlier ones is run from the v32.1 tree, in expected-fail mode until rows are marked `run` (spec/09 CF-022,
# CF-028). With test names, only those are run, with wallets if the gate is M1 or later. The pieces:
#   - Bitcoin Core's release (for the stock bitcoin-cli) and its test tree, fetched by pin;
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

python3 "${here}/fetch.py" --dest "${work}" --release --tree v32_1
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
for tool in bitcoin-cli bitcoin-tx bitcoin-util; do
    cp "${work}/core-release/bin/${tool}" "${bin}/${tool}"
done
# The name the launcher prints is the name the tests are told to expect (profiles with client = "ours"). For the
# profiles with client = "core" the runner writes the file beside the launcher that makes it print that name.
name="$("${bin}/bitcoind" -version | head -1 | sed 's/ daemon version .*//')"
echo "client name: ${name}"
# spec/05 WF-174: wallets are refused on network and FUSE filesystems.
echo "filesystem of ${work}: $(stat -f -c %T "${work}")"
( cd "${bin}" && sha256sum bitcoind rbw-edge-conformance rbw-util rbw-chain rbw-walletd rbitcoin-node bitcoin-cli | cut -c1-80 )

select=(--gate "${gate}")
label="ours-${gate}-on-v32_1"
if [[ $# -gt 0 ]]; then
    select=()
    for test in "$@"; do select+=(--name "${test}"); done
    # The gates from M1 on are with wallets.
    case "${gate}" in M*) select+=(--wallet) ;; *) select+=(--no-wallet) ;; esac
    label="ours-named-on-v32_1"
fi
python3 "${here}/run_functional.py" --tree v32_1 --tree-dir "${work}/tree-v32_1" --bindir "${bin}" \
    "${select[@]}" --client-name "${name}" \
    --client-name-file "${bin}/rbw-conformance-client-name" --prebuild-cache --out "${work}/out-${gate}" \
    --pass-arg=--v2transport --jobs "${jobs}" --timeout-factor 4 --label "${label}" --emit --emit-logs 60
