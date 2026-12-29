# JoinMarket 0.9.12 consumer lab (goal G8, M1 regtest)

What it proves: JoinMarket 0.9.12 (`joinmarket-clientserver`), unpatched, syncs its wallets, does a CoinJoin with
yield generators and a taker, follows a reorg over it, survives a restart of the node and sweeps, all through its
Bitcoin Core interface (`blockchain_source = bitcoin-rpc`) on watch-only descriptor wallets in the node, against our
launcher installed as `bitcoind` in front of the stock rbitcoin node, with the same outcome as against Bitcoin Core 32.1.
The node-using part of its own test suite that can pass on a descriptor wallet is run on both and compared. This is the
M1 exit-gate item "`joinmarket-clientserver` 0.9.12 through its Bitcoin Core interface with a descriptor wallet"
(`spec/10-milestones.md`, M1) and its row of the consumer labs (`spec/09-conformance.md` section 10).

Nothing sits between JoinMarket and the node: its programs and tests talk JSON-RPC to the `bitcoind` they are given, as
they would to Core. JoinMarket runs from its source at the pinned commit; its programs and tests run unmodified. The lab
writes each participant's `joinmarket.cfg`, makes the node wallets and pays the funding; for the test suite it makes the
suite's node wallet first and puts a wrapper in front of miniircd (both under "What runs").

## Run

In a throwaway VM with network, as root, never on a workstation:

    kata-run --net --no-setup --max-wait 10800 --timeout 3300 --cwd <checkout> -- bash conformance/labs/joinmarket-clientserver/run.sh

`run.sh` (`both`) runs the control run and ours one after the other and prints a table with a column for each and the
tests whose outcome differs; `run.sh core` or `run.sh ours` runs one. Each run prints a
`STEP <target> <step> PASS|FAIL <detail>` line per step; the exit status is 0 when every step passed and, with `both`,
every test that passed on Core passed on ours. A suite that its time limit cut off has not passed
(`conformance/harness/suite_report.py`).
`JMCS_PARTS=scenario` or `JMCS_PARTS=tests` runs one half; `JMCS_TEST_FILES` and `JMCS_TEST_TIMEOUT` narrow the test
half while a finding is looked at.

## Pins

- JoinMarket: `[lab.joinmarket-clientserver]` in `conformance/pins.toml`, the release tag v0.9.12 checked by its commit
  (the commit upstream's tag points to), fetched by `conformance/harness/fetch.py --lab joinmarket-clientserver`.
- Its Python packages: `requirements.txt` here, made by the lab. Upstream pins only its direct dependencies, by version
  and without hashes (`pyproject.toml`), and nothing below them. The file holds those exact pins (the dependencies of
  `pyproject.toml` and of its extras `jmbitcoin`, `jmclient` and `jmdaemon`, which make the `services` set its
  `install.sh` installs), `pytest==6.2.5` of its `test` extra, freezegun (which `test/jmclient/test_wallet.py` imports;
  upstream names it without a version), and setuptools and wheel (its build system), resolved with every dependency for
  CPython 3.11 by `pip-compile --generate-hashes`. `run.sh` installs it with `pip --require-hashes --no-deps` and checks
  it with `pip check`, then installs JoinMarket itself editable (as `install.sh` does) with `--no-build-isolation`, so
  the build tools are the pinned ones too.
- libsecp256k1 v0.5.0, built as `install.sh` builds it (`libsecp256k1_build`) into the virtual environment, where
  jmbitcoin looks first; and miniircd, the IRC server of its test suite. Both fetched by commit (pins.toml); each commit
  is the one whose archive upstream's own scripts pin by SHA256 (`install.sh`, `test/run_tests.sh`), checked on
  2026-12-20.
- Bitcoin Core: `[core_release]` (32.1, by SHA256), for the control run's `bitcoind` and for the stock `bitcoin-cli`
  every script here and JoinMarket's test harness use against either node.
- The node: `[rbitcoin] node_commit`, built from source by `conformance/harness/build_node.sh`.
- This project: the checkout the lab runs from; our release binaries (not the conformance build: a consumer runs the
  product), the launcher installed as `bitcoind` with `rbw-edge`, `rbw-util`, `rbw-chain`, `rbw-walletd` and the node
  beside it.

Not pinned: the guest's Debian packages (`python3-venv`, `python3-dev`, `libsodium23`, `autoconf`, `automake`,
`libtool`, `make`, `gcc`, `pkg-config`) and the pip that `python3-venv` brings (23.0.1 in the guest). libsodium is Debian's (1.0.18 in the
guest), where `install.sh` builds 1.0.20 from a release tarball; libnacl only loads it. The rest of the `test` extra
(coverage, flake8, mock, pexpect, pytest-cov, python-coveralls) is not installed: no test run here imports it.

The fetch step does all the downloading before the run starts; the run fetches nothing. Both nodes keep their datadirs
on `/dev/shm`: the guest's shared disk is FUSE, where our wallets refuse to open (`spec/05` WF-174).

## What runs, per target, each half on a node of its own

**scenario**, JoinMarket's own programs (`genwallet.py`, `wallet-tool.py`, `yg-privacyenhanced.py`, `sendpayment.py`)
and a state helper (`jmcs_state.py`) that syncs a wallet through JoinMarket's own `WalletService` and prints counts,
amounts and a digest only.

The node gets JoinMarket's test settings (`test/bitcoin.conf`: its RPC user and password, given as `-rpcauth` so that
the cookie file is written too, and `-fallbackfee=0.0002`). The lab makes a funding wallet with keys and, for each of two
makers and a taker, a watch-only node wallet as JoinMarket's `docs/USAGE.md` says (`createwallet` with
`disable_private_keys=true`). Each participant gets a `joinmarket.cfg` with `blockchain_source = bitcoin-rpc` and
`rpc_wallet_file` set to its node wallet; maker1 authenticates with the cookie file, the others with the user and
password. They meet on one miniircd on loopback (`[MESSAGING:server1]` of its `test/regtest_joinmarket.cfg`). Its
`[POLICY]` adds `minimum_makers = 2` and fee limits for the taker (`max_cj_fee_abs`, `max_cj_fee_rel`, which
`sendpayment.py` would otherwise ask for).

The wallets are p2sh-segwit (`native = false`). JoinMarket's configuration says "for regtest, use network = testnet";
with `bitcoin-rpc` that selects testnet's address format, and a native segwit wallet's `tb1` addresses are refused by a
regtest node (its regtest-only interface, `blockchain_source = regtest`, switches to `bcrt1`, but it needs a node wallet
with keys). The p2sh-segwit addresses are the same on testnet and regtest. Native segwit through `bitcoin-rpc` is for the
signet run (M2).

| Step | What | Passes when |
|---|---|---|
| `node-start` | the node, the funding wallet, 110 blocks | the node answers |
| `wallets` | the three node wallets; `genwallet.py` for each participant | all made |
| `sync` | `wallet-tool.py summary` on each new wallet (JoinMarket imports its addresses with `importdescriptors` and asks to be run again), again (the empty wallet), then 3 new addresses of mixdepth 0 each paid 1 BTC, 6 blocks, `wallet-tool.py summary` and `jmcs_state.py` | the first run asks for the restart, the second shows 0, the third 3 BTC; each wallet is 3 confirmed UTXOs of 1 BTC in mixdepth 0 |
| `makers` | miniircd and two `yg-privacyenhanced.py` | both say `JM daemon setup complete` (offers announced) |
| `coinjoin` | `sendpayment.py -S` with the one-line schedule `0, 50000000, 2, INTERNAL, 0, 16, 0`: 0.5 BTC from mixdepth 0 to the taker's next mixdepth with 2 makers; one block | the CoinJoin is the one transaction in the mempool when the taker stops; then the taker's mixdepth 1 is one confirmed UTXO of 0.5 BTC and the mempool is empty |
| `reorg` | `invalidateblock` of the CoinJoin's block, two empty blocks (`generateblock`) over it, then a block that takes it again | the taker's wallet follows each: the CoinJoin's outputs unconfirmed at heights h-1 and h+1 with the same total, confirmed again at h+2 |
| `restart` | makers stopped, node stopped and started, makers started | the three wallets (height, UTXOs, total, transactions, a digest of every outpoint) are the same before and after; the taker's wallet is the same through `--recoversync` (`listtransactions` and the labels) as through the default sync (`listaddressgroupings`); the funding wallet (`load_on_startup`) is loaded again and JoinMarket loads its own; the makers announce again |
| `sweep` | `sendpayment.py -S` with `1, 0, 2, INTERNAL, 0, 16, 0`: all of mixdepth 1 to mixdepth 2 with the restarted makers; one block | mixdepth 1 is empty, mixdepth 2 one confirmed UTXO, both makers' totals grew |

**tests**, the 26 files of JoinMarket's own test suite that use the node (they name its fixture
`setup_regtest_bitcoind`; `test/unified/ygrunner.py`, which also does, is a helper that runs yield generators, not a
test), run as its `test/run_tests.sh` runs them, with its arguments and its regtest configuration
(`test/regtest_joinmarket.cfg`: `blockchain_source = regtest`, JoinMarket's regtest interface over the same Core RPC).
Its `conftest.py` starts the node itself (`bitcoind -regtest -daemon`, from the directory given as `--btcroot`, with
`test/bitcoin.conf` in a datadir on `/dev/shm`) and two miniircd servers, and stops them when the session ends. So the
suite also shows our launcher going to the background (`spec/07-launcher.md` LA-003).

`conftest.py` asks for the node wallet the suite mines to and pays from, `jm-test-wallet`, as a legacy wallet on
version 22 and later, which Core 30 and later refuse. The lab makes it a descriptor wallet with keys before
`conftest.py` starts the node (on a start of its own, once the node answers `getblockchaininfo`, as in the scenario);
`conftest.py`'s own `createwallet` then fails because it exists, and its `loadwallet` loads it. Our launcher reports version v0.0.1, so on ours `conftest.py` and the lab take the branch for nodes before 22
and 26 (a plain `createwallet`, no `-allowignoredconf`, no `deprecatedrpc=create_bdb`); that `createwallet` fails
the same way. The run is root in its VM, and miniircd refuses root unless given `--setuid root`: the `miniircd` that
`conftest.py` finds beside it is a two-line wrapper that adds that flag to the pinned miniircd.

227 tests run, and pass on Core 32.1. Deselected, and printed with their reason in each run:

- 61 that need a legacy wallet: the suite's `jm-test-wallet` must hold keys and also take JoinMarket's watch-only
  `addr()` imports, and a descriptor wallet with keys refuses those ("Cannot import descriptor without private keys
  to a wallet with private keys enabled", JoinMarket's sync then stops with its "conflicted state" error). Whole files:
  `test/jmclient/` `test_blockchaininterface.py`, `test_coinjoin.py`, `test_payjoin.py`, `test_snicker.py`,
  `test_tx_creation.py`, `test_wallet_rpc.py`, `test_walletservice.py`, and `test/unified/test_e2e_coinjoin.py`; and
  in `test/jmclient/`: `test_psbt_wallet.py` `test_create_and_sign_psbt_with_legacy`, `test_create_psbt_and_sign` (6)
  and `test_payjoin_workflow`; `test_wallet.py` `test_cache_cleared` and `test_wallet_mixdepth_decrease`;
  `test_wallets.py` `test_query_utxo_set`; `test_yieldgenerator.py` `OidToOrderTests` `test_chooses_single_utxo` and
  `test_extra_with_dust_threshold`.
- 1 that expects an older Core's fee floor: `test/jmclient/test_wallets.py` `test_absurd_fee` checks that a fee
  estimate above `absurd_fee_per_kb` (set to 1000 sat/kvB) is refused. It needs the node's estimate to be above 1000
  sat/kvB, the minimum relay fee older Core releases default to. Core 32.1's is 100 sat/kvB, and once the earlier
  tests' transactions have fed its estimator, `estimatesmartfee` answers about that (the control run logs 112 sat/kvB),
  so the refusal never happens. Run alone, on a chain with no estimate, it passes (JoinMarket falls back to 20000
  sat/kvB).

Most of the 227 make no call to the node beyond the fixture (the messaging protocol, PoDLE commitments, schedules,
configuration, wallet derivation). Those that do: the signing tests of `test_wallet.py` and
`test_external_commitments` of `test_podle.py` fund addresses from `jm-test-wallet` (`sendtoaddress`, then
`generatetoaddress`) and the signing tests broadcast what they signed (`sendrawtransaction`); `test_wallets.py`
`test_pushtx_errors` sends an invalid transaction and expects the refusal; and `test_core_nohistory_sync.py` (5 tests)
syncs wallets through JoinMarket's no-history interface (`blockchain_source = bitcoin-rpc-no-history`), which uses
`scantxoutset` and no node wallet at all.

The run prints a `TEST <target> suite <outcome> <test>` line per test and, with `both`, the tests whose outcome
differs between the two targets. Test ids whose parameters are long (some are upstream's test vectors: a mnemonic,
PSBTs) print with a digest of the parameters in their place.

## What it found

At JoinMarket v0.9.12, Core 32.1 and the node at the commit `build_node.sh` pins, every scenario step passes on both
targets, and the 227 tests pass on both: no test has another outcome on ours.

Its first runs on ours met `spec/04-chain-sync.md` CS-072, which the Rust harness lab found at the same time:
- While the node was not serving yet, `createwallet` made the wallet's database and then answered -28, so a retry
  met `Database already exists`.
- `conftest.py` starts the node with `-daemon`, sends `createwallet` with `-rpcwait` for a wallet that exists, and
  then `loadwallet` with no wait.
  - With the bug, the `createwallet` answered -4 at once, so `-rpcwait` waited for nothing.
  - The `loadwallet` then met the node still starting, and the suite stopped at its setup, 2 starts in 5.
- With CS-072, the three calls that make or open a wallet answer -28 until the node serves.

No node gap.

## Not covered

- Native segwit wallets (`native = true`, JoinMarket's default). Through `bitcoin-rpc` on regtest JoinMarket gives
  testnet's addresses, which a regtest node refuses for segwit; its regtest-only interface gives regtest's but needs a
  node wallet with keys that also takes its imports, which only a legacy wallet is. The signet run (M2) covers native
  segwit through `bitcoin-rpc`.
- Signet and mainnet (M2, `spec/10-milestones.md`).
- The 62 deselected tests, and with them what only they reach: the regtest interface's sync of JoinMarket wallets
  (`test_blockchaininterface.py`, `test_walletservice.py`), the suite's own CoinJoins (`test_coinjoin.py`,
  `test_e2e_coinjoin.py`), payjoin, SNICKER, transaction building (`test_tx_creation.py`) and the wallet daemon's
  JSON-RPC and websocket (`test_wallet_rpc.py`). The scenario covers sync and CoinJoin through `bitcoin-rpc`.
- In the scenario: fidelity bonds, Tor and onion message channels, payjoin, the tumbler, the Qt GUI and the wallet
  daemon (`jmwalletd.py`).
- Fee estimation with an estimate: the scenario's chain gives none, so JoinMarket falls back to its 20000 sat/kvB on
  both nodes.
- The run does not compare the nodes' replies byte for byte; it compares what JoinMarket makes of them (balances,
  UTXOs, transactions, its own step outcomes and test outcomes).
