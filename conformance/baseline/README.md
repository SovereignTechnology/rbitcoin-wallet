# The oracle runs

Bitcoin Core's own 32.1 release binaries under our runner, for every script the inventory has in scope
(`conformance/harness/baseline.sh`; spec/09 CF-029). Recorded so that a later failure of ours can be told from a
failure of the harness, the guest, or the script itself.

| File | Tree | Result on 2026-11-30 |
|---|---|---|
| `core-32.1-on-v32_1.json` | Core's tests at the v32.1 tag (161 scripts in scope) | 157 pass, 4 skip themselves, 0 fail |
| `core-32.1-on-nodepin.json` | the scripts of rbitcoin's Core test pin that differ from v32.1 (66) | 38 pass, 2 skip themselves, 26 fail |

The four skips need things the guest does not have: three need old Core releases as extra nodes
(`wallet_migration`, `wallet_ancient_migration`, `wallet_backwards_compatibility`) and `interface_zmq` needs the
Python ZMQ module.

The 26 failures of the second file are scripts written for a Core newer than 32.1: they fail on 32.1 itself. Each
has the reason in its inventory row (`nodepin_needs`), and `conformance/tools/check_inventory.py` fails when the
rows and this file disagree. Seventeen of them are among the 75 scripts of goal G9.

To record again (after a pin moves, CF-004): run the job, then
`python3 conformance/tools/extract_summary.py <job log> --out conformance/baseline/`, and delete the
`failure_logs` member the job adds for reading (masked log excerpts of the failed tests).
