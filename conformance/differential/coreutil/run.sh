#!/usr/bin/env bash
# Differential check of rbw-coreutil against Bitcoin Core's own helper sources, compiled here from a Core
# checkout.
#
#   bash conformance/differential/coreutil/run.sh <path to a Bitcoin Core v32.1 checkout>
#
# gen.py writes a deterministic corpus (one call per line). driver.cpp runs it through Core's code; rust/ runs
# it through ours and compares line for line. Needs g++, python3 and cargo: run it in a Kata VM, never on a
# workstation. Exit 0 only on "DIFFERENTIAL-AGREES" and a passing negative control.
set -euo pipefail
core="${1:?usage: run.sh <path to a Bitcoin Core v32.1 checkout>}"
src="${core}/src"
[[ -f "${src}/util/strencodings.cpp" ]] || { echo "no Bitcoin Core sources under ${src}" >&2; exit 2; }
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

g++ --version | head -1
python3 gen.py > "${work}/corpus.tsv"
echo "corpus: $(wc -l < "${work}/corpus.tsv") cases, sha256 $(sha256sum "${work}/corpus.tsv" | cut -c1-16)"
g++ -std=c++20 -O1 -pthread -I"${src}" -o "${work}/driver" driver.cpp \
    "${src}/util/strencodings.cpp" "${src}/util/string.cpp" "${src}/util/time.cpp" \
    "${src}/common/url.cpp" "${src}/crypto/hex_base.cpp"
"${work}/driver" < "${work}/corpus.tsv" > "${work}/core.out"
CARGO_TARGET_DIR="${work}/target" cargo build --quiet --release --manifest-path rust/Cargo.toml
compare="${work}/target/release/coreutil-differential"
"${compare}" "${work}/corpus.tsv" "${work}/core.out"

# Negative control: the comparison has to notice one changed line, or its "agrees" above proves nothing.
sed '1s/$/x/' "${work}/core.out" > "${work}/core.bad"
if "${compare}" "${work}/corpus.tsv" "${work}/core.bad" > "${work}/control.out"; then
    echo "NEGATIVE-CONTROL-FAILED: a changed line was not noticed" >&2
    exit 1
fi
grep -q '^DIFFERENTIAL-DIFFERS: 1 of ' "${work}/control.out" || { echo "NEGATIVE-CONTROL-FAILED: unexpected report" >&2; exit 1; }
echo "negative control: one changed line was noticed"
