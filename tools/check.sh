#!/usr/bin/env bash
# The gate. Tests never run on a workstation: run this in a Kata VM.
#
#   kata-run --net --cwd <checkout> -- bash tools/check.sh ci                  the full gate, once before a push
#   kata-run --net --cwd <checkout> -- bash tools/check.sh quick <crate>...    fmt, then clippy and tests of the named crates
#   kata-run --net --cwd <checkout> -- bash tools/check.sh gui                 the gate of the GUI's workspace
#
# Every step runs, also after one that failed, and the last lines name those that did: a round on the shared runner can
# wait for hours.
set -euo pipefail
cd "$(dirname "$0")/.."
# How the bundled SQLite is built (spec/05 WF-028).
source tools/sqlite-flags.sh

mode="${1:-ci}"
shift || true
failed=()
now=""
step() {
    now="$*"
    printf '\n== check: %s\n' "${now}"
}
# A test that hangs ends with its binary, not with the job: the longest binaries take a minute or two.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="timeout --kill-after=10 600"
# The wallet process's confinement is tried for real (rbw-sandbox tests/wallet_policy.rs): a VM without seccomp or
# Landlock fails the gate instead of passing with nothing tried (docs/m0-plan.md E8).
export RBW_SANDBOX_REQUIRE=1

set +e
trap 'failed+=("${now}")' ERR
case "${mode}" in
ci)
    step "fmt"
    cargo fmt --all -- --check
    step "clippy"
    cargo clippy --locked --workspace --all-targets -- -D warnings
    # The launcher test suites start their examples (the fake node, the conformance binaries) and cargo never
    # verifies an example binary exists, only its fingerprint: on a shared, space-pruned build cache the
    # binaries can be gone while cargo calls them fresh, and every spawn test then fails with "not built".
    # Rebuild every package that ships examples so the binaries are there before the tests look for them.
    step "examples"
    cargo clean -p rbw-edge -p rbw-launcher -p rbw-launcher-conformance -p rbw-testkit
    cargo build --locked --workspace --examples
    step "test"
    cargo test --locked --workspace --no-fail-fast
    step "deny"
    deny="$(bash tools/fetch-cargo-deny.sh)"
    "${deny}" --locked check
    step "dependency budgets"
    bash tools/check-deps.sh
    # spec/07 LA-140: the release binaries hold no conformance marker, the conformance binaries hold theirs, and
    # the product's sources read no environment variable outside the allow-list. The binaries are the debug
    # build the tests used, so the build is mostly cached.
    step "conformance separation"
    started="${SECONDS}"
    cargo build --locked --bins -p rbw-launcher -p rbw-edge -p rbw-util -p rbw-chain -p rbw-walletd -p rbw-launcher-conformance -p rbw-edge-conformance
    python3 tools/check-conformance-separation.py "${CARGO_TARGET_DIR:-target}/debug"
    printf 'conformance separation took %s s\n' "$((SECONDS - started))"
    # Our transactions, signature hashes, taproot trees, addresses, BIP32, message signing and PSBT v0 against
    # rust-bitcoin's, outside the workspace: no binary of the wallet links that crate (spec/03a section 2).
    step "rust-bitcoin cross-check"
    bash conformance/differential/rust-bitcoin/run.sh
    step "spec tools"
    python3 conformance/tools/check_probes.py
    python3 conformance/tools/check_inventory.py
    python3 conformance/tools/check_core_options.py
    python3 conformance/tools/gen_rpc_matrix.py --check
    python3 conformance/tools/gen_options.py --check
    python3 conformance/tools/gen_node_keys.py --check
    python3 conformance/tools/gen_debuglog_map.py --check
    # The M1-faults lab's proxy against a stand-in node (spec/09 CF-061): a few seconds, no Core tree.
    step "fault proxy"
    python3 conformance/harness/fault_proxy_test.py
    # What the oracles compare with, and the exit status of a probe run: neither starts a node.
    step "oracle tools"
    python3 conformance/harness/oracle_tools_test.py
    ;;
quick)
    [[ $# -gt 0 ]] || { echo "usage: tools/check.sh quick <crate>..." >&2; exit 2; }
    step "fmt"
    cargo fmt --all -- --check
    for crate in "$@"; do
        step "clippy ${crate}"
        cargo clippy --locked -p "${crate}" --all-targets -- -D warnings
        step "test ${crate}"
        cargo test --locked --no-fail-fast -p "${crate}"
    done
    ;;
# The GUI's workspace has a lockfile, a dependency budget and a job of its own (spec/06 SE-060 to SE-062).
gui)
    step "fmt"
    cargo fmt --all --manifest-path gui/Cargo.toml -- --check
    step "clippy"
    cargo clippy --locked --manifest-path gui/Cargo.toml --workspace --all-targets -- -D warnings
    step "test"
    cargo test --locked --manifest-path gui/Cargo.toml --workspace --no-fail-fast
    step "deny"
    deny="$(bash tools/fetch-cargo-deny.sh)"
    "${deny}" --locked --manifest-path gui/Cargo.toml check
    step "dependency budgets"
    bash tools/check-deps.sh gui
    ;;
*)
    echo "usage: tools/check.sh ci | quick <crate>... | gui" >&2
    exit 2
    ;;
esac
trap - ERR
if ((${#failed[@]} > 0)); then
    printf '\n== check: %s FAILED in:\n' "${mode}"
    printf '  %s\n' "${failed[@]}" | uniq
    exit 1
fi
printf '\n== check: %s passed\n' "${mode}"
