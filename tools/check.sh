#!/usr/bin/env bash
# The gate. Tests never run on a workstation: run this in a Kata VM.
#
#   kata-run --net --cwd <checkout> -- bash tools/check.sh ci                  the full gate, once before a push
#   kata-run --net --cwd <checkout> -- bash tools/check.sh quick <crate>...    fmt, then clippy and tests of the named crates
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-ci}"
shift || true
step() { printf '\n== check: %s\n' "$*"; }

case "${mode}" in
ci)
    step "fmt"
    cargo fmt --all -- --check
    step "clippy"
    cargo clippy --locked --workspace --all-targets -- -D warnings
    step "test"
    cargo test --locked --workspace
    step "deny"
    deny="$(bash tools/fetch-cargo-deny.sh)"
    "${deny}" --locked check
    step "dependency budgets"
    bash tools/check-deps.sh
    step "spec tools"
    python3 conformance/tools/check_probes.py
    python3 conformance/tools/check_inventory.py
    python3 conformance/tools/check_core_options.py
    python3 conformance/tools/gen_options.py --check
    python3 conformance/tools/gen_node_keys.py --check
    ;;
quick)
    [[ $# -gt 0 ]] || { echo "usage: tools/check.sh quick <crate>..." >&2; exit 2; }
    step "fmt"
    cargo fmt --all -- --check
    for crate in "$@"; do
        step "clippy ${crate}"
        cargo clippy --locked -p "${crate}" --all-targets -- -D warnings
        step "test ${crate}"
        cargo test --locked -p "${crate}"
    done
    ;;
*)
    echo "usage: tools/check.sh ci | quick <crate>..." >&2
    exit 2
    ;;
esac
printf '\n== check: %s passed\n' "${mode}"
