# The Rust harness lab

spec/09 section 10, "Rust harnesses", milestone M1: a Rust crate that spawns `bitcoind` for its tests starts our
launcher instead, unmodified.

The crate is corepc's `bitcoind` ("utility to run a regtest bitcoind process, useful in integration testing
environments"; spec/09 names it with corepc-node as well). It finds the executable in `BITCOIND_EXE`, makes a datadir
under the temporary directory, picks free ports, starts the node with its own arguments, and talks to it over RPC with
the cookie or `rpcauth`. Two of corepc's suites run unmodified:

- **bitcoind**: the crate's own tests (`cargo test -p bitcoind`). Nodes start, connect to each other over P2P, stop,
  and restart on the same datadir.
- **integration**: corepc's `integration_test` crate, about 260 tests. Each starts a node, with a wallet or without
  and with the arguments it needs (`-txindex`, `-blockfilterindex`, `-coinstatsindex`, `-prune`, `-signer`, ...),
  calls one RPC through corepc's typed client, and checks the answer against the types for the Core version the
  client was built for.

Both are built for `31_0`, the newest version the pinned crate knows. The control run, against Core 32.1, shows what
that costs: a test that fails on Core 32.1 too is no difference.

## Run

In a throwaway VM with network, never on a workstation:

```
kata-run --net --no-setup --max-wait 10800 --timeout 3300 --cwd <checkout> -- bash conformance/labs/rust-harnesses/run.sh
```

`run.sh core` and `run.sh ours` run one target. The work directory defaults to `/tmp/rbw-lab`, and `LAB_SUITES`
(`bitcoind`, `integration`) narrows a run to one suite. The summary lists, per target and suite, the tests that passed,
failed and were ignored, then every test with another outcome on ours than on Core. The run fails when a test that
passes on Core fails on ours and `KNOWN` in `run.sh` does not name it with a reason: a later milestone, a decision of
the specification, or a node gap written up under spec/09 CF-080. A KNOWN entry names one test, as
`<test binary>::<test>` (`lib::` for the bitcoind crate's own tests), or every test of a binary with a trailing `::`.
Under each difference KNOWN does not name, the summary prints the test's panic message on ours, and it lists the KNOWN
entries that no longer differ.

## What it found

At corepc `bd129f4`, Core 32.1 and the node at v0.10.3 (`9de2ab150`): Core passes the bitcoind crate's 14 tests and 193
of integration_test's 242 (the other 49 fail on Core too: the client's Core 31 types against 32.1). The first runs on
ours showed a bug of ours: while the node was not serving yet, `createwallet` made the wallet's database and then
answered `-28`, so the harness's retry met `Database already exists` and no node came up (fixed: spec/04 CS-072). After
the fix, ours passes 10 of the 14 and 145 of the 242, and every one of the 54 tests with another outcome is in KNOWN:

- 22 call a method the node does not have (spec/02 `node-absent`);
- 3 start the node with `-coinstatsindex` or `-txospenderindex`, which the launcher refuses (spec/07);
- 14 meet an answer of the node's in another shape than Core's (spec/11 U16 to U23);
- 11 start a node with `-connect` and find no peer in `getpeerinfo`: the node does not list the peer it holds while it
  catches up (spec/11 U24);
- 2 need the ZMQ publisher (M3), 1 the version number 210000 (spec/01 TR-090, decision D-a), and 1 reads our
  `restorewallet`, which carries the provenance warning of spec/05 section 1.7.

One test fails on Core and passes on ours.

## Pins

- corepc: `[lab.corepc]` in `conformance/pins.toml`, the release tag `bitcoind-0.41.0` checked by its commit, fetched
  by `conformance/harness/fetch.py --lab corepc`.
- Its crates: the workspace's own `Cargo-recent.lock` (as upstream's CI runs it), and for `integration_test`, which
  is outside the workspace and which upstream's CI resolves afresh on each run, `integration_test.Cargo.lock` here.
  `run.sh lock` makes that file in a VM and prints it; cargo checks it with `--locked`, and the run itself is offline.
- Bitcoin Core: `[core_release]` (32.1, by SHA256), the control run's `bitcoind`.
- Ours: the product release build of this checkout, `rbw-launcher` installed as `bitcoind` with `rbw-edge`,
  `rbw-util`, `rbw-chain`, `rbw-walletd` and the stock node (`[rbitcoin] node_commit`, built by `build_node.sh`) beside
  it.

Every datadir goes under `/dev/shm`: the guest's shared disk is FUSE, where our wallets refuse to open (spec/05
WF-174). Both targets run with the same number of test threads, at most four.

## Not covered

- corepc's `electrsd` crate: electrs reads Core's block files, which the rbitcoin node does not write.
- The `download` feature, which fetches Core itself: the lab names the executable.
- corepc's client against the 32 series of Core: the pinned crate has no `32_0` types yet.
