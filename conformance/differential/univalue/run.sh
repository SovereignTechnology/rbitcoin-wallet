#!/usr/bin/env bash
# Differential check of rbw-json against Bitcoin Core's own UniValue, compiled here from a Core checkout.
#
#   bash conformance/differential/univalue/run.sh <path to a Bitcoin Core v32.1 checkout>
#
# gen.py writes a deterministic corpus (documents, number texts, doubles, strings). driver.cpp runs it through
# Core's code, rust/ through ours; the two outputs must be identical line for line. Needs g++, python3 and
# cargo: run it in a Kata VM, never on a workstation. Exit 0 only on "DIFFERENTIAL-AGREES" and a passing negative
# control.
set -euo pipefail
core="${1:?usage: run.sh <path to a Bitcoin Core v32.1 checkout>}"
uv="${core}/src/univalue"
[[ -f "${uv}/lib/univalue_read.cpp" ]] || { echo "no UniValue sources under ${uv}" >&2; exit 2; }
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

g++ --version | head -1
python3 gen.py > "${work}/corpus.txt"
echo "corpus: $(wc -l < "${work}/corpus.txt") records, sha256 $(sha256sum "${work}/corpus.txt" | cut -c1-16)"
g++ -std=c++20 -O1 -I"${uv}/include" "${uv}/lib/univalue.cpp" "${uv}/lib/univalue_get.cpp" \
    "${uv}/lib/univalue_read.cpp" "${uv}/lib/univalue_write.cpp" driver.cpp -o "${work}/driver"
"${work}/driver" "${work}/corpus.txt" > "${work}/cpp.out"
CARGO_TARGET_DIR="${work}/target" cargo run --quiet --release --manifest-path rust/Cargo.toml -- "${work}/corpus.txt" > "${work}/rust.out"
cat > "${work}/compare.py" <<'PY'
import sys
a = open(sys.argv[1], encoding="latin-1").read().split("\n")
b = open(sys.argv[2], encoding="latin-1").read().split("\n")
n = 0
for i, (x, y) in enumerate(zip(a, b)):
    if x != y:
        n += 1
        if n <= 40:
            print("DIFF record", i)
            print("   c++ ", x[:600])
            print("   rust", y[:600])
if n == 0 and len(a) == len(b):
    print("DIFFERENTIAL-AGREES:", len(a) - 1, "records identical")
    sys.exit(0)
print("DIFFERENTIAL-DIFFERS:", n, "records differ; lines", len(a) - 1, len(b) - 1)
sys.exit(1)
PY
python3 "${work}/compare.py" "${work}/cpp.out" "${work}/rust.out"

# Negative control: the comparison has to notice one changed line, or its "agrees" above proves nothing.
sed '1s/$/x/' "${work}/rust.out" > "${work}/rust.bad"
if python3 "${work}/compare.py" "${work}/cpp.out" "${work}/rust.bad" > "${work}/control.out"; then
    echo "NEGATIVE-CONTROL-FAILED: a changed line was not noticed" >&2
    exit 1
fi
grep -q '^DIFFERENTIAL-DIFFERS: 1 records differ' "${work}/control.out" || { echo "NEGATIVE-CONTROL-FAILED: unexpected report" >&2; exit 1; }
echo "negative control: one changed line was noticed"
