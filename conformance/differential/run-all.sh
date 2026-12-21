#!/usr/bin/env bash
# Everything here that needs Bitcoin Core's source: the vendored test vectors are Core's files unchanged, and
# each ported crate agrees with Core's own compiled code over a generated corpus. With a second argument, also
# what needs the node's source: the launcher's key table is what rbitcoin's `apply_kv` has at the pinned commit.
# Last, the cross-check against rust-bitcoin, a second implementation, which needs neither checkout.
#
#   bash conformance/differential/run-all.sh <path to a Bitcoin Core checkout at the pinned tag> [<path to an rbitcoin checkout that holds the pinned commit>]
#
# Needs g++, python3, git and cargo: run it in a Kata VM, never on a workstation. Nothing is checked out,
# built or run in the rbitcoin checkout: its files are read with `git show`.
set -euo pipefail
core="${1:?usage: run-all.sh <path to a Bitcoin Core v32.1 checkout> [<path to an rbitcoin checkout>]}"
node="${2:-}"
here="$(cd "$(dirname "$0")" && pwd)"
# The commit of the v32.1 tag, the pin of the wallet dialect (spec/00-overview.md).
pin=f0de87f040621468b956f01f526a43a010310501
got="$(git -C "${core}" rev-parse HEAD)"
[[ "${got}" == "${pin}" ]] || { echo "the Core checkout is at ${got}, the pin is ${pin}" >&2; exit 2; }

echo "== differential: vendored vectors"
python3 "${here}/../tools/check_vendored.py" --core "${core}"
echo "== differential: rpc model"
python3 "${here}/../tools/gen_rpc_model.py" "${core}" --check
echo "== differential: option list"
python3 "${here}/../tools/gen_core_options.py" --core "${core}" --check
if [[ -n "${node}" ]]; then
    echo "== differential: node conf keys"
    python3 "${here}/../tools/gen_node_keys.py" --node "${node}" --check
else
    echo "== differential: node conf keys SKIPPED (no rbitcoin checkout given)"
fi
for crate in coreutil univalue; do
    echo "== differential: ${crate}"
    bash "${here}/${crate}/run.sh" "${core}"
done
echo "== differential: rust-bitcoin"
bash "${here}/rust-bitcoin/run.sh"
echo "== differential: all agree"
