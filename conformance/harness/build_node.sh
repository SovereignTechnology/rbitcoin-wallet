#!/usr/bin/env bash
# Build the stock rbitcoin node the lab runs against, from source, at the commit pinned in conformance/pins.toml.
#
#   bash conformance/harness/build_node.sh [work dir]
#
# The node is never patched: the source is fetched by commit, built with its own lockfile and its own pinned
# toolchain (its rust-toolchain.toml; rustup installs that toolchain in the guest), and the binary must report
# the pinned version. Leaves <work>/node/rbitcoin-node and prints its sha256 and the build time.
# Runs ONLY in a throwaway VM with network. The build runs code from the fetched tree (build scripts), which is
# why it has a guest of its own kind and not a workstation.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="${1:-/tmp/rbw-lab}"

python3 "${here}/fetch.py" --dest "${work}" --node
want="$(python3 - "${here}/../pins.toml" <<'PY'
import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["rbitcoin"]["node_version"])
PY
)"
start="$(date +%s)"
(
    cd "${work}/rbitcoin"
    # A target directory of its own, so that nothing of ours and nothing of the node's mix.
    CARGO_TARGET_DIR="${work}/node-target" cargo build --locked --release -p rbitcoin-node 2>&1 | tail -3
)
mkdir -p "${work}/node"
cp "${work}/node-target/release/rbitcoin-node" "${work}/node/rbitcoin-node"
got="$("${work}/node/rbitcoin-node" --version)"
echo "node: ${got}; sha256 $(sha256sum "${work}/node/rbitcoin-node" | cut -c1-64); built in $(( $(date +%s) - start )) s"
[[ "${got}" == "rbitcoin-node ${want}" ]] || { echo "node: expected 'rbitcoin-node ${want}'" >&2; exit 1; }
