#!/usr/bin/env bash
# The oracle run: Bitcoin Core's own release binaries under our runner, for every test the inventory has in
# scope. It answers two questions before any of our binaries exist:
#   - does the runner work, and do these tests pass on Core itself in this guest (a later failure of ours is
#     then ours, not the harness's);
#   - which scripts of the node-pin tree (a later Core master) fail on the 32.1 release, i.e. assert behaviour
#     that 32.1 does not have (spec/09 CF-026).
#
#   bash conformance/harness/baseline.sh [work dir]
#
# It also records what the release binaries print for -help, -help-debug and -version, and the help of their RPC. When
# one of these was not recorded the tests still run, and the script ends with 1.
#
# Runs ONLY in a throwaway VM with network (kata-run --net). Prints each summary and the texts between marker
# lines; conformance/tools/extract_summary.py takes them out of the job log.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="${1:-/tmp/rbw-lab}"
jobs="$(nproc)"
[[ "${jobs}" -gt 8 ]] && jobs=8

python3 --version
python3 "${here}/fetch.py" --dest "${work}" --release --tree v32_1 --tree nodepin
python3 "${here}/../tools/check_inventory.py" --tree "v32_1=${work}/tree-v32_1" --tree "nodepin=${work}/tree-nodepin"
rc=0
python3 "${here}/record_core_texts.py" --bindir "${work}/core-release/bin" --emit || { echo "texts: NOT recorded"; rc=1; }
python3 "${here}/record_core_rpc.py" --bindir "${work}/core-release/bin" --emit || { echo "rpc help: NOT recorded, or not all of it"; rc=1; }

common=(--bindir "${work}/core-release/bin" --wallet --force-profile core-release --scope required
        --jobs "${jobs}" --timeout-factor 3 --emit --emit-logs 45)
# One quick test first: if the runner cannot run it on Core itself, the long runs would only repeat that.
python3 "${here}/run_functional.py" --tree v32_1 --tree-dir "${work}/tree-v32_1" --out "${work}/out-smoke" \
    --bindir "${work}/core-release/bin" --wallet --force-profile core-release --name rpc_uptime \
    --name wallet_disable --jobs 2 --timeout-factor 3 --label smoke | tee "${work}/smoke.txt"
grep -q '^== smoke: pass 2; regressions 0$' "${work}/smoke.txt" || { echo "baseline: the smoke run did not pass; stopping"; exit 1; }

python3 "${here}/run_functional.py" --tree v32_1 --tree-dir "${work}/tree-v32_1" --out "${work}/out-v32_1" \
    --label core-32.1-on-v32_1 "${common[@]}" || rc=$?
python3 "${here}/run_functional.py" --tree nodepin --tree-dir "${work}/tree-nodepin" --out "${work}/out-nodepin" \
    --skip-same --label core-32.1-on-nodepin "${common[@]}" || rc=$?
echo "baseline: exit ${rc} (the inventory has no run rows yet, so 0 is expected)"
exit "${rc}"
