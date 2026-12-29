# joinmarket-ng consumer lab (goal G8, M1 regtest)

What it proves: joinmarket-ng, unpatched, does its regtest end-to-end on its `descriptor_wallet` backend against our
launcher installed as `bitcoind` in front of the stock rbitcoin node, with the same outcome as against Bitcoin Core 32.1.
This is the M1 exit-gate item "joinmarket-ng's own e2e on its `descriptor_wallet` backend" (`spec/10-milestones.md`,
M1) and its row of the consumer labs (`spec/09-conformance.md` section 10).

Nothing sits between joinmarket-ng and the node: its programs and tests talk JSON-RPC to the `bitcoind` they are
given, as they would to Core. joinmarket-ng runs from its source at the pinned commit; its scripts run unmodified; the
lab only sets the environment variables its own docker-compose e2e stack sets.

## Run

In a throwaway VM with network, as root, never on a workstation:

    kata-run --net --no-setup --max-wait 10800 --timeout 3300 --cwd <checkout> -- bash conformance/labs/joinmarket-ng/run.sh

`run.sh` (`both`) runs the control run and ours one after the other and prints a table with a column for each and the
tests whose outcome differs; `run.sh core` or `run.sh ours` runs one. Each run prints a
`STEP <target> <step> PASS|FAIL <detail>` line per step; the exit status is 0 when every step passed and, with `both`,
every test that passed on Core passed on ours. A suite that did not come to its end by itself has not passed
(`conformance/harness/suite_report.py`). The control run takes about 10 minutes, ours about 15 more when the node builds
in a few minutes (the node's build has taken 17).
`JMNG_PARTS=scenario` or `JMNG_PARTS=tests` runs one half; `JMNG_E2E_FILES` and `JMNG_TEST_TIMEOUT` narrow the test
half while a finding is looked at.

## Pins

- joinmarket-ng: `[lab.joinmarket-ng]` in `conformance/pins.toml`, the release tag 0.44.1 checked by its commit, fetched
  by `conformance/harness/fetch.py --lab joinmarket-ng`. Its Python dependencies come from its own hash-pinned
  `requirements.txt` files and, for pytest and its plugins, `jmwallet/requirements-dev.txt` (`pip --require-hashes`).
  Not pinned: the build tools pip fetches to install joinmarket-ng's own packages in editable mode (setuptools,
  wheel, setuptools-scm, as each package's `[build-system]` asks, in pip's isolated build). Pinning them by hash
  and installing with `--no-build-isolation` is still to do.
- Bitcoin Core: `[core_release]` (32.1, by SHA256), for the control run's `bitcoind` and for the stock `bitcoin-cli`
  every script here uses against either node.
- The node: `[rbitcoin] node_commit`, built from source by `conformance/harness/build_node.sh`.
- This project: the checkout the lab runs from; our release binaries (not the conformance build: a consumer runs the
  product), the launcher installed as `bitcoind` with `rbw-edge`, `rbw-util`, `rbw-chain`, `rbw-walletd` and the node
  beside it.

The fetch step does all the downloading (the Core tarball, both sources, the node's and our crates, joinmarket-ng's
wheels) before the run starts; the run fetches nothing. Both nodes keep their datadirs on `/dev/shm`: the guest's
shared disk is FUSE, where our wallets refuse to open (`spec/05` WF-174).

## What runs, per target, each half on a node of its own

The node gets the settings of joinmarket-ng's compose service `bitcoin` that its descriptor-wallet setup uses:
`-rpcauth` for test/test (the cookie file is still written, and the makers use both), `-txindex=1`,
`-fallbackfee=0.0002`. Left out: ZMQ and the compact block filters (its neutrino backend's), `-debug`, and the binds
for its container network.

**scenario**, a thin driver (`run.sh`, `jmng_state.py`) around joinmarket-ng's own programs:

| Step | What | Passes when |
|---|---|---|
| `fund` | its `scripts/fund-test-wallets.sh`, unmodified | the script completes |
| `sync` | the taker's and both makers' wallets synced by `jmng_state.py`, which uses joinmarket-ng's own sync path (the taker's: import descriptors with a rescan, then `sync_with_descriptor_wallet`) | each wallet is the 10 UTXOs of 100 BTC the script sent |
| `makers` | `jm-directory-server` and two `jm-maker start`, as the compose stack's `maker1` (cookie authentication) and `maker2` (user and password) | both announce their offers |
| `coinjoin` | `jm-taker coinjoin` of 0.5 BTC from mixdepth 0 to the next, with both makers (the amount and shape of its e2e test `test_complete_coinjoin_two_makers`); a maker broadcasts it; one block | the taker's mixdepth 1 is one confirmed UTXO of 0.5 BTC |
| `reorg` | `invalidateblock` of the CoinJoin's block, two empty blocks (`generateblock`) over it, then a block that takes it again | the taker's wallet follows each: the CoinJoin's outputs unconfirmed at heights h-1 and h+1 with the same total, confirmed again at h+2 |
| `restart` | makers stopped, node stopped and started, makers started | the three wallets (height, UTXOs, total, a digest of every outpoint) are the same before and after; the funding script's wallet (created with `load_on_startup`) is loaded again; the makers announce again |
| `sweep` | `jm-taker coinjoin --amount 0` of mixdepth 1 with the restarted makers; one block | mixdepth 1 is empty, mixdepth 2 is one confirmed UTXO, both makers' totals grew |

**tests**, joinmarket-ng's own suites, as its CI runs them (`.github/workflows/ci.yaml` at the tag):

| Step | What |
|---|---|
| `jmwallet` | `pytest -m "docker and not neutrino" jmwallet/tests/` on a bare node: the CI step "Run jmwallet docker-marked tests only", the descriptor-wallet backend's integration tests |
| `e2e` | `pytest -m "e2e and not tumbler_e2e"` over the files of `tests/e2e` that need a node and its directory server only (`E2E_FILES` in `run.sh`), on a node of its own after the funding script, with the directory server and its `scripts/regtest-miner.sh` running as the compose stack runs them |

A step passes when no test fails or errors. Tests that need one of the compose stack's containers (makers 1 to 5,
jmwalletd, the orderbook watcher) skip themselves; the lab does not count a skip as a pass or a failure. Three tests
cannot pass in the VM whatever the node, and fail on the Core control run too, so they are deselected and listed as
`deselected` in the results (`E2E_DESELECT` in `run.sh`): two of `test_frozen_utxos_e2e.py`'s `TestVerifyWritable`
expect a read-only directory to refuse a write, and the run is root; `test_deposit_address_verification.py` stops the
compose stack's miner container through `docker compose` for its mempool-only case.

## Not covered

- joinmarket-ng's e2e tests that need its containers: the makers it restarts and inspects through `docker`, jmwalletd
  and its tumbler, the orderbook watcher, the neutrino backend, and the reference (JAM, joinmarket-clientserver)
  profiles. The coinjoin, reorg, restart and sweep of the scenario stand in for the container-driven CoinJoins.
- Fidelity bonds in the CoinJoin (the makers announce none; the taker allows bondless makers that charge a fee, as
  joinmarket-ng's own e2e taker does). Bonds against the node are in the e2e files `test_fidelity_bond_lifecycle_e2e.py`
  and `test_sync_bonds_e2e.py`.
- An address that has only an unconfirmed payment, as joinmarket-ng's deposit-address check sees it (the deselected
  `test_deposit_address_verification.py`); the reorg step does see the CoinJoin's outputs unconfirmed.
- Tor: the makers and the taker meet on the directory server on loopback.
- Signet and a mainnet watch-only sync (M2).
