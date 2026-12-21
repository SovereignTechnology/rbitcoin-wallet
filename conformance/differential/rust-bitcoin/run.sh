#!/usr/bin/env bash
# Differential check of rbw-keys and rbw-psbt against rust-bitcoin 0.32, a second implementation of the same rules,
# over seeded pseudo-random inputs and edge cases (src/main.rs says what is compared, src/known.rs where it is not).
# rust-bitcoin is built here and nowhere else: no binary of the wallet links it.
#
#   bash conformance/differential/rust-bitcoin/run.sh [--seed N] [--scale F] [--area NAME] [--case N]
#
# Needs no Core checkout. Needs cargo, and the network the first time it fetches the crates: run it in a Kata VM,
# never on a workstation. Exit 0 only on "DIFFERENTIAL-AGREES" and a passing negative control.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
# shellcheck source=../../../tools/sqlite-flags.sh
source "${root}/tools/sqlite-flags.sh"
# Beside the workspace's build, so that a second run is built from cache.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${root}/target}/rust-bitcoin-crosscheck"
started="${SECONDS}"

cargo build --locked --quiet --release --manifest-path "${here}/Cargo.toml"
echo "build: $((SECONDS - started)) s"
driver="${CARGO_TARGET_DIR}/release/rust-bitcoin-crosscheck"
"${driver}" "$@"

# Negative control: one changed byte on our side has to be noticed, or the "agrees" above proves nothing.
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
if "${driver}" --negative-control --area tx --case 0 > "${work}/control.out"; then
    echo "NEGATIVE-CONTROL-FAILED: a changed byte was not noticed" >&2
    exit 1
fi
grep -q '^DIFFERENTIAL-DIFFERS: 1 of ' "${work}/control.out" || {
    echo "NEGATIVE-CONTROL-FAILED: unexpected report" >&2
    cat "${work}/control.out" >&2
    exit 1
}
echo "negative control: one changed byte was noticed"
echo "rust-bitcoin cross-check: $((SECONDS - started)) s in all"
