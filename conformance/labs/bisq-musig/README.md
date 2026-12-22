# The bisq-musig lab

spec/09 section 10, "bisq-musig testenv", milestone M1: bisq-musig's own test suite, unpatched, with our launcher as
`BITCOIND_EXEC` and without the faucet shim an earlier lab needed while the node had no wallet.

[bisq-musig](https://github.com/bisq-network/bisq-musig) is Bisq 2's MuSig2 trade protocol: the protocol crate, a BDK
wallet, the `musigd` gRPC daemon and its CLI. Its tests run on regtest. Its `testenv` crate gives each test that needs
a chain a `bitcoind` and an `electrs` of its own, and the tests fund themselves from that `bitcoind`'s wallet. The lab
runs the whole suite as upstream's CI runs it, `cargo test --workspace` with `RUST_LOG=off`, twice: once with Bitcoin
Core 32.1 (the control run) and once with our launcher, installed as `bitcoind` in front of the stock rbitcoin node.

## How testenv starts the node, and what sits in between

testenv finds its executables in two environment variables, and downloads Core 29 and electrs at build time when they
are unset (the lab sets `BITCOIND_SKIP_DOWNLOAD` and `ELECTRSD_SKIP_DOWNLOAD`, so nothing is downloaded):

- **`BITCOIND_EXEC`**, started through corepc-node (0.10.1, feature `29_0`) as
  `bitcoind -datadir=<temp> -rpcport=<free> -bind=127.0.0.1:<free> -regtest -fallbackfee=0.0001 -rpcbind=0.0.0.0
  -listen=1 -rpcallowip=0.0.0.0/0 -blockfilterindex=1 -peerblockfilters=1 -txindex=1 -rpcauth=bitcoin:<salt>$<hash>`,
  plus `-zmqpubrawtx` and `-zmqpubrawblock` for the two tests that ask for ZMQ. corepc-node waits for the cookie file,
  creates or loads the wallet `default` (`createwallet`, else `loadwallet`), and calls `getblockchaininfo` until it
  answers. It stops the node by killing the process (by `stop` first when the datadir is a persistent one).
- **`ELECTRS_EXEC`**, started through electrsd (0.36.1, feature `esplora_a33e97e1`): Blockstream's electrs with
  `--network regtest --cookie-file <datadir>/regtest/.cookie --daemon-rpc-addr 127.0.0.1:<rpcport> --jsonrpc-import`
  and its Electrum, Esplora and monitoring ports. With `--jsonrpc-import` electrs reads blocks with `getblock` over
  the node's JSON-RPC, not from Core's block files, so it runs against our launcher as it does against Core. Before
  it starts, electrsd mines one block if `getblockchaininfo` says the node is in initial block download; testenv sends
  electrs `SIGUSR1` to make it index after a block.

So between bisq-musig and the node there is only what its own test environment puts there: our launcher, answering
the JSON-RPC (the tests' wallet and chain calls, and electrs' block, mempool and broadcast calls), and the electrs
release upstream uses, answering Electrum and Esplora. The tests that sync over compact block filters speak P2P to
the address of `-bind`, the node's own listener. There is no shim, no faucet and no relay to the node's own Electrum
server.

One argument is added on both sides, `-deprecatedrpc=bip125`, by a one-line wrapper that `BITCOIND_EXEC` names:
testenv's RPC clients (corepc-node's `29_0` types and `bitcoincore-rpc` 0.19) need `bip125-replaceable` in
`gettransaction`, which Core 32 leaves out unless asked (`core:src/wallet/rpc/transactions.cpp:59-68`), and our wallet
does the same. `LAB_BIP125=0` leaves the wrapper out.

## Run

In a throwaway VM with network, never on a workstation:

```
kata-run --net --no-setup --max-wait 10800 --timeout 3300 --cwd <checkout> -- bash conformance/labs/bisq-musig/run.sh
```

`run.sh core` and `run.sh ours` run one target. The work directory defaults to `/tmp/rbw-lab`. `LAB_CARGO_ARGS`
(default `--workspace`, e.g. `-p testenv`) and `LAB_TEST_ARGS` (a libtest filter) narrow a run while a finding is
looked at. Each test binary is stopped after `LAB_BINARY_TIMEOUT` (900 s), so that a test that hangs costs its binary
and not the run; a test that was listed but printed no result counts as `missing`.

The summary lists per target the tests that passed, failed, were ignored and are missing, a table per test binary,
then every test with another outcome on ours than on Core, and the tests that failed on both with their messages. The
run fails when a test that passes on Core fails (or goes missing) on ours and `KNOWN` in `run.sh` does not name it with
a reason: a later milestone, a decision of the specification, or a node gap written up under spec/09 CF-080. A KNOWN
entry names one test as `<test binary>::<test>` (`testenv::tests::test_enable_zmq`,
`wallet_integration_test::test_cbf_imported`), or every test of a binary with a trailing `::`. Under each difference
KNOWN does not name, the summary prints the test's panic message or returned error on ours, and it lists the KNOWN
entries that no longer differ.

## What it found

At bisq-musig `04f07794b690`, Core 32.1 and the node at v0.10.3 (`9de2ab150`), with `-deprecatedrpc=bip125` on both
sides: the workspace has 162 tests, 3 of them ignored by upstream. Core passes the other 159. Ours passes 153. Every
test environment starts electrs beside the node, so each test of the protocol, the wallet and testenv that passes on
ours also shows electrs working against the launcher. The six that differ are all in KNOWN:

- 2 need the ZMQ publisher (M3): testenv's `test_enable_zmq` and `zmq`'s `test_stream_zmq_async_receives_broadcast_tx`.
  The launcher refuses `-zmqpubrawtx` and `-zmqpubrawblock` with `... is not supported with rbitcoin-node: the ZMQ
  publisher is not built yet`.
- 4 of `wallet_integration_test` sync a BDK wallet over compact block filters (`test_cbf_imported`,
  `test_cbf_imported_and_main`, `test_cbf_main_wallet`, `test_cbf_persistence`). Their client (bdk_kyoto with bip157
  0.6.3) is given the `-bind` address as its one trusted peer and speaks plain v1 P2P to it; the node takes v1 only on
  a listener of its own, so the client finds no peer and stops: `chain scanner error: compact-filter client stopped
  before producing updates: the node halted execution` (spec/11 U25).

No test fails on both sides, none goes missing and none passes on ours only. The first run had a fault of the lab: our
SQLite flags were exported into bisq-musig's build, whose wallet store then had no JSON functions, and 96 tests failed
on both sides with `no such function: json_extract`. The flags are now set for our build only.

A probe run beside the suite found a launcher bug that the suite does not meet, as corepc-node waits for the cookie
file: `bitcoin-cli -rpcwait`, started together with our `bitcoind`, read no cookie, met HTTP 401, which it does not
retry, and failed in 3 of 3 rounds, where Core passed 3 of 3. The launcher had bound the RPC port before the node was
started and wrote the cookie only once the edge was up. It now writes the cookie right after the bind, as Core does
(`spec/07-launcher.md` LA-212).

## Pins

- bisq-musig: `[lab.bisq-musig]` in `conformance/pins.toml`. It has no release tags, so the pin is main of 2026-12-17
  (`04f07794b690`), checked by its commit and fetched by `conformance/harness/fetch.py --lab bisq-musig`. It includes
  testenv's `wait_for_block` fix (bisq-network/bisq-musig#238), without which a node that indexes a block before
  electrs is asked about it times the test out. Its crates come from its own `Cargo.lock`, checked by cargo with
  `--locked`; the run itself is offline.
- electrs: `[[lab.bisq-musig.file]]`, the release zip electrsd downloads for `esplora_a33e97e1`, by the sha256 in
  electrsd's own `sha256` file.
- Bitcoin Core: `[core_release]` (32.1, by SHA256), the control run's `bitcoind`.
- Ours: the product release build of this checkout, `rbw-launcher` installed as `bitcoind` with `rbw-edge`,
  `rbw-util`, `rbw-chain`, `rbw-walletd` and the stock node (`[rbitcoin] node_commit`, built by `build_node.sh`) beside
  it. Our SQLite flags (`tools/sqlite-flags.sh`) are set for our build only: they leave out SQLite's JSON functions,
  which bisq-musig's own wallet store needs.
- Not pinned: the Debian packages the guest is missing, installed from its configured archive in the fetch step
  (`protobuf-compiler`, which upstream's CI installs the same way, and `libssl-dev`, `pkg-config`, `procps` where
  absent), and the Rust toolchain of the guest image (cargo 1.98.0 on the runs below; bisq-musig pins none).

Every datadir, electrs database and test wallet goes under `/dev/shm`: the guest's shared disk is FUSE, where our
wallets refuse to open (spec/05 WF-174). Both targets run with libtest's default number of threads; testenv itself
runs one environment at a time per test binary.

## Not covered

- bisq-musig's Java integration tests (Maven, `rpc/pom.xml`), which drive `musigd` from Bisq 2's side.
- `test_container_ui_manual` and the other tests upstream marks `#[ignore]`.
- testenv's default download of Core 29 and electrs: the lab names both executables.
