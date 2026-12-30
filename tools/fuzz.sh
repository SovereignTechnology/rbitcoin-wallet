#!/usr/bin/env bash
# The fuzz targets of fuzz/ (spec/09 section 11). Never on a workstation: run this in a Kata VM.
#
#   bash tools/fuzz.sh check                       fmt, clippy and the seeds through every target, without a fuzzer
#   bash tools/fuzz.sh deny                        cargo-deny over the lockfile of fuzz/
#   bash tools/fuzz.sh run <seconds> [target...]   every target, or these, for so long each
#
# `run` starts each target from its seeds, as many at a time as there are processors, and first a negative control: a target
# that has to fail. It ends with one line per target, and with 1 when an input was found that a target does not take: that
# input is kept in $FUZZ_OUT (default: fuzz/found) and printed in base64. To run it again:
# `base64 -d > input`, then `fuzz/target/x86_64-unknown-linux-gnu/release/<target> input`.
#
# It needs the toolchain of the root, g++, and no cargo-fuzz: what that would pass to rustc is below. There is no address
# sanitizer, which needs a nightly compiler: our crates have no `unsafe` code but `rbw-sandbox`, which is not fuzzed.
set -euo pipefail
cd "$(dirname "$0")/.."
# How the bundled SQLite is built (spec/05 WF-028).
source tools/sqlite-flags.sh

manifest=fuzz/Cargo.toml
triple=x86_64-unknown-linux-gnu
mode="${1:-}"
shift || true

case "${mode}" in
check)
    cargo fmt --manifest-path "${manifest}" -- --check
    cargo clippy --locked --manifest-path "${manifest}" --all-targets -- -D warnings
    cargo test --locked --release --manifest-path "${manifest}"
    exit
    ;;
deny)
    deny="$(bash tools/fetch-cargo-deny.sh)"
    "${deny}" --locked --manifest-path "${manifest}" check
    exit
    ;;
run)
    seconds="${1:?how many seconds}"
    shift
    ;;
*)
    echo "usage: tools/fuzz.sh check | deny | run <seconds> [target...]" >&2
    exit 2
    ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
# The folder of the target `dump` is in there, too.
export TMPDIR="${work}"
found="${FUZZ_OUT:-fuzz/found}"
mkdir -p "${found}"
found="$(cd "${found}" && pwd)"

# The coverage that libFuzzer reads (what `cargo fuzz build --sanitizer none` sets). `--target` keeps it out of build
# scripts.
coverage="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4"
coverage+=" -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table"
coverage+=" -Cllvm-args=-sanitizer-coverage-trace-compares"
RUSTFLAGS="${coverage}" cargo build --locked --release --manifest-path "${manifest}" --target "${triple}" --bins
bin="$(cd "${CARGO_TARGET_DIR:-fuzz/target}/${triple}/release" && pwd)"
# An example and no target: there is no fuzzer in it, so it cannot be built with the coverage.
cargo run --locked --release --manifest-path "${manifest}" --example seeds -- "${work}/seeds"

# One target: its log goes to a file, its exit status is libFuzzer's (77 for an input that fails).
one() {
    local name="$1" for_seconds="$2" status=0
    local -a options=(-max_total_time="${for_seconds}" -timeout=20 -rss_limit_mb=2048 -print_final_stats=1)
    options+=(-artifact_prefix="${found}/${name}-")
    [[ ! -f "fuzz/dict/${name}.dict" ]] || options+=(-dict="fuzz/dict/${name}.dict")
    # What it finds on the way goes into the first folder.
    local -a folders=("${work}/corpus/${name}")
    mkdir -p "${folders[0]}"
    [[ ! -d "${work}/seeds/${name}" ]] || folders+=("${work}/seeds/${name}")
    "${bin}/${name}" "${options[@]}" "${folders[@]}" > "${work}/${name}.log" 2>&1 || status=$?
    echo "${status}" > "${work}/${name}.status"
}

one control 60
if [[ "$(cat "${work}/control.status")" == 0 ]] || ! grep -q "the negative control was found" "${work}/control.log"; then
    tail -n 20 "${work}/control.log" >&2
    echo "NEGATIVE-CONTROL-FAILED: the fuzzer did not find what it has to find" >&2
    exit 1
fi
rm -f "${found}"/control-*
echo "negative control: found"

if [[ $# == 0 ]]; then
    names=("${work}"/seeds/*)
    names=("${names[@]##*/}")
else
    names=("$@")
fi
for name in "${names[@]}"; do
    [[ -x "${bin}/${name}" && -d "${work}/seeds/${name}" ]] || { echo "no such target: ${name}" >&2; exit 2; }
done
for name in "${names[@]}"; do
    while (($(jobs -rp | wc -l) >= $(nproc))); do wait -n; done
    one "${name}" "${seconds}" &
done
wait

failed=0
for name in "${names[@]}"; do
    status="$(cat "${work}/${name}.status")"
    log="${work}/${name}.log"
    runs="$(sed -n 's/^stat::number_of_executed_units: *//p' "${log}")"
    # A target that fails at once has none: that is no reason to end here, before it is reported.
    edges="$(grep -oE 'cov: [0-9]+' "${log}" | tail -n 1 || true)"
    if [[ "${status}" == 0 ]]; then
        echo "FUZZ ${name}: ok, ${runs:-?} runs, ${edges:-cov: ?}"
    else
        failed=1
        echo "FUZZ ${name}: FAILED (${status}), ${runs:-?} runs, ${edges:-cov: ?}"
        tail -n 40 "${log}"
        for input in "${found}/${name}"-*; do
            [[ -f "${input}" ]] || continue
            echo "input ${input##*/}:"
            head -c 60000 "${input}" | base64 -w 120
        done
    fi
done
exit "${failed}"
