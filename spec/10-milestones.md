# 10 Milestones

Each milestone has an exit gate made of tests from `09-conformance.md`. A milestone is done when its gate is
green in CI, not when its features exist.

Order matters and was changed during review: Core's functional test framework imports a private key into every
test wallet at setup, so a first milestone without private keys would have no Core-test gate at all. The order
below reaches Core's tests early while keeping real funds out until the end.

```
M0 transparency ──► M1 regtest/signet hot wallet ──► M2 mainnet watch-only ──► M3 mainnet keys ──► R release
                                                                     M4 legacy wallets (after M2, beside M3)
G0 node window (parallel with M0) ─────► G1 wallet views (after M1) ─────────► G2 Qt parity (after M3)
```

## M0 Transparency

**Builds:** `rbw-launcher` (managed and sidecar, Core flag and `bitcoin.conf` parsing, four-valued option
mapping), `rbw-edge` with the full T0 transport (paths, all of Core's auth forms, batches, status mapping,
`-28`, dialect and response profiles), `rbw-util` (a confined helper that answers the stateless T2 gap-fill
RPCs: `createrawtransaction`, `combinerawtransaction`, `signrawtransactionwithkey`, `createmultisig`,
`deriveaddresses`, `getdescriptorinfo`, the PSBT utilities, message sign/verify, `gettxoutproof`,
`verifytxoutproof`, `scantxoutset`, `validateaddress`), a minimal `rbw-chain` that fetches for it,
`rbw-rpc-model`, the descriptor parser and printer, the PSBT module, the conformance runner and inventory with
every wallet test listed as `skip not-yet` and runnable on demand as expected-fail.

**Order:** 36 steps in three gates, in `docs/m0-plan.md`: M0a "front door" (launcher and edge against a fake
node; Core's transport tests), M0b "transparency" (the node's own tests through the front; the chain-side
gap-fill), M0c "descriptors and PSBT" (library work that runs beside the other two).

**Targets:** rbitcoin 0.10 as the first supported release (decided 2026-11-26; built against master until
2026-12-21, against 0.10.3 since and 0.10.5 from 2026-12-29), with the versioned table of its conf keys.

**Exit gate.** A gate is green when a recorded lab run at the tagged commit is green; unit and spawn tests run
on every merge request.
- **M0a:** Core `interface_rpc`, `rpc_users`, `rpc_whitelist`, `rpc_named_arguments`, `rpc_help`,
  `feature_shutdown`, `rpc_uptime`, `feature_uacomment`, `feature_includeconf`, `feature_help`, and
  `interface_bitcoin_cli` in the no-wallet profile with stock `bitcoin-cli`.
- **M0b:** transparency (CF-010); Core `interface_http`, `rpc_txoutproof`, `rpc_createmultisig`,
  `feature_signet`, `feature_startupnotify`, `wallet_disable`; sidecar smoke; regression labs: LND, NBXplorer
  and mempool unaffected.
- **M0c:** Core `rpc_deriveaddresses`, `rpc_getdescriptorinfo`, `rpc_signrawtransactionwithkey`,
  `rpc_signmessagewithprivkey`; the vectors of Core's `rpc_psbt.json` through the PSBT RPCs (`rpc_psbt.py` skips
  itself whole without a wallet, so it is an M3 test); descriptor differential (CF-034) and a PSBT
  differential; the descriptor and PSBT fuzz targets running; `rpc_rawtransaction` if it is green (the node's
  own inventory lists it as dialect).

## M1 Regtest and signet hot wallet (mainnet keys refused)

**Builds:** `rbw-chain` (the shared follower) and `rbw-walletd` (one confined process per loaded wallet, started
and stopped by the launcher): Core wallet file reading and writing with the safety rails, the key model and
keypool, the follower and the barrier, wallet transactions and balances, coin selection, fees, signing, labels,
locked coins, multi-wallet lifecycle, backup and restore, `settings.json` load-on-startup, and wallet
encryption byte-compatible with Core (`encryptwallet`, `walletpassphrase`, `walletlock`,
`walletpassphrasechange`): ten of the first-tranche tests encrypt a wallet (`09` §4), so it cannot wait for M3.
The mainnet-keys gate (`06` SE-082) is compiled in; keys, encrypted or not, exist only on regtest and signet.

**Method set:** everything upstream's own test adapter already found necessary that exists at the pin
(`createwallet`, `loadwallet`, `unloadwallet`, `listwallets`, `listwalletdir`, `getwalletinfo`,
`importdescriptors`, `getnewaddress`, `getrawchangeaddress`, `getaddressinfo`, `listunspent`, `getbalance`,
`getbalances`, `lockunspent`, `send`, `sendtoaddress`, `sendmany`, `fundrawtransaction`,
`signrawtransactionwithwallet`, `bumpfee`, `gettransaction`, `scantxoutset`; `rbitcoin:scripts/core-functional/rpc_wallet.py:156-181`),
plus `listdescriptors`, `rescanblockchain`, `abortrescan`, `listtransactions`, `listsinceblock`,
`listlockunspent`, `listlabels`, `setlabel`, `getaddressesbylabel`, `listaddressgroupings`,
`getreceivedbyaddress`, `listreceivedbyaddress`, `abandontransaction`, `walletcreatefundedpsbt`,
`walletprocesspsbt`, `backupwallet`, `restorewallet`, `signmessage`.

**Exit gate:**
- The first tranche of Core functional tests (`09` §4), also through the fault proxy with mild faults (CF-061). Of these
  `wallet_basic` cannot pass on this node (`11` U55): it is run as `conformance/oracles/basic_cases.py`, with three
  steps changed. `conformance/harness/lab_gate.sh` runs that with the rows of `M1`, and in each pass of `M1-faults`,
  and is red when it fails.
- Wallet-file oracles CF-040 to CF-046, and the encryption oracle CF-047.
- Deterministic differential runs (CF-030 to CF-032) for the send, fund and sign paths.
- **JoinMarket, both implementations, on regtest (goal G8):** joinmarket-ng's own e2e on its `descriptor_wallet`
  backend, and `joinmarket-clientserver` 0.9.12 through its Bitcoin Core interface with a descriptor wallet:
  wallet sync, a coinjoin with makers and a taker, a sweep, a reorg, a restart. Each has a Core control run of
  the same scenario. Neither is patched; no shim sits between them and the front.
- Consumer labs: Rust harnesses that spawn `bitcoind`; bisq-musig testenv without the faucet shim; cdk,
  ldk-server and rust-lightning integration tests.
- Secret canaries (CF-090) clean.
- Process isolation (CF-048).
- No custody risk: private keys exist only on regtest and signet.

**After the gate:** the repository goes public (GitHub and a Nostr origin beside the private GitLab), under the
name `rbitcoin-wallet` and the license `MIT OR Apache-2.0` (decided 2026-11-26).

## M2 Watch-only on mainnet

**Builds:** mainnet-scale rescans (filter path, progress, abort, survival of client disconnect), pruned-node
behaviour, the bounded mempool mode with measured defaults, `-walletnotify` and `-blocknotify` through the exec
broker, `scanblocks`, `exportwatchonlywallet`, `importprunedfunds`/`removeprunedfunds`, `avoid_reuse`, the
remaining listing and label RPCs, the reorg journal for `listsinceblock`.

**Exit gate:**
- Scale lab measurements recorded and defaults set (CF-070, CF-071).
- Core tests: `wallet_avoidreuse`, `wallet_importprunedfunds`, `wallet_exported_watchonly`,
  `wallet_transactiontime_rescan`, `wallet_timelock`, `wallet_orphanedreward`, `wallet_spend_unconfirmed`,
  `wallet_groups`, `wallet_avoid_mixing_output_types`, `wallet_simulaterawtx`, `wallet_reindex`,
  `rpc_getdescriptoractivity`, `feature_notifications`, `rpc_scantxoutset`; and at the node's test pin
  `wallet_listrawtransactions` (`09` CF-026).
- **JoinMarket, both implementations, on signet and then on mainnet watch-only (goal G8):** the M1 scenarios
  on public signet, then each client's wallet synced on mainnet beside a Core wallet with the same descriptors,
  with identical balances, UTXO sets and transaction lists. JoinMarket keeps its own keys; the wallet here holds
  none, so this needs no mainnet key in our code.
- Consumer labs: Sparrow, Specter, Liana and Electrum Personal Server against a watch-only wallet.
- Wallet-file oracles extended to watch-only wallets created by each consumer.
- A soak: a watch-only wallet following mainnet for 30 days beside a Core wallet with the same descriptors, with
  a daily comparison of the full read-out.

## M3 Mainnet keys

**Builds:** `psbtbumpfee`, `sendall`, `gethdkeys`, `createwalletdescriptor`, taproot script-path
and miniscript signing, MuSig2 as far as the pin has it, the external signer (HWI) and `rbw-signer` (the
software signer behind the same protocol; decided 2026-11-26); then the ZMQ publisher. Late and optional: legacy-RPC emulation, an `rbw-cli` drop-in for `bitcoin-cli`.

**Exit gate:**
- Core tests: `wallet_bumpfee`, `wallet_send`, `wallet_sendall`, `wallet_hd`,
  `wallet_gethdkeys`, `wallet_createwalletdescriptor`, `wallet_derivehdkey`, `wallet_taproot`,
  `wallet_miniscript`, `wallet_multisig_descriptor_psbt`,
  `wallet_miniscript_decaying_multisig_descriptor_psbt`, `wallet_musig`, `wallet_signer`, `rpc_signer`,
  `wallet_signmessagewithaddress`, `wallet_v3_txs`, `wallet_anchor`, `wallet_backup`, `wallet_crosschain`,
  `wallet_deprecated_rbf`, the wallet parts of `rpc_psbt`; `interface_zmq` when the publisher lands.
- The full oracle-4 set for encrypted wallets on mainnet-shaped data.
- External-signer lab with device emulators.
- Outside review of the wallet process, `rbw-signer`, the file format code and the signing path, with findings closed or accepted
  in writing by the owner.
- A canary: a small mainnet hot wallet run for 30 days beside a Core wallet with the same keys.
- Only then is the mainnet-keys gate lifted, by a recorded release decision.
- Consumer labs: Eclair (with ZMQ), Jam, Fully Noded.

## M4 Legacy wallets (after M2, beside M3)

Added 2026-11-30 for goal G9: three of the node's `no-wallet` tests need it.

**Builds:** a read-only parser for Berkeley DB wallet files (Core has one at the pin, without the BDB library:
`core:src/wallet/migrate.cpp`), `migratewallet` with Core's rules for turning legacy keys and scripts into
descriptors and for the watch-only and solvables wallets it splits off, and the conformance harness's support
for Core's previous releases as extra nodes (`test/get_previous_releases.py`, hashes pinned).

**Exit gate:**
- Core tests: `wallet_ancient_migration` (Core 0.14.3), `wallet_backwards_compatibility` (wallets exchanged with nine
  older releases down to 0.20.1), and every case of `wallet_migration` (legacy wallets made by Core 28.2) but its
  pruned one, which the node cannot run.
- A migrated wallet is record-for-record what Core 32.1 produces from the same BDB file (CF-040 conditions).
- The BDB reader is fuzzed and never writes.

**State on 2026-12-01:** built and linted, not run: the BDB reader (`rbw-bdb`, `05` WF-180), the loading of the
legacy records and the descriptors the migration makes (`rbw-spkm` `legacy`, WF-181, WF-182), and the harness's
previous releases (`conformance/pins.toml`, `fetch.py --previous-releases`). Not built: the migration's writes,
backup and rollback, the process side, the ported tests. `docs/m1-plan.md` §9 has the rest. The reader is fuzzed since
2026-12-29 (target `bdb`, `09` §11).
`wallet_migration` cannot pass on this node whatever is built: it prunes a node by hand with `pruneblockchain` (`09`
CF-025).

## G0 GUI: node window, stats, options (parallel with M0)

Needs no wallet. It is also where the toolkit is tested early.

**Builds:** the application shell, the launcher integration (managed mode), the node window (Information,
Console, Network Traffic, Peers), the rbitcoin extras from `/progress` and `/metrics`, the Options dialog and the
Node tab with the restart flow, the intro screen, the iced spikes named in `08-gui.md`.

**Exit gate:** every `G0` row of `08-gui-parity.toml` checked; the same build run against real Core 32.1 for
every `backend = "rpc"` row (CF-100); spike questions answered in writing, including a go or no-go on any that
would block parity.

## G1 GUI: wallet views on regtest and signet (after M1)

Overview, receive, transactions, send with coin control, address books, PSBT creation, wallet create, open,
close, backup and restore.

**Exit gate:** every `G1` row checked, against our front and against real Core.

## G2 GUI: full Bitcoin-Qt parity (after M3)

Encryption dialogs, sign and verify message, PSBT operations, external signer, fee bumping, tray, notifications,
`bitcoin:` URI handling, autostart, translations, the remaining options and command-line arguments.

**Exit gate:** every row of `08-gui-parity.toml` is checked or carries an accepted, written exception.

## R Release

Static binaries, `.deb`, AppImage, reproducible builds with published hashes, the systemd unit, user
documentation that states the custody arrangements (`06` §4) and the residual risks (`06` §12). A StartOS package
is later and separate.

## What is deliberately late

| Item | Why late |
|---|---|
| Legacy RPCs (`importmulti`, `importprivkey`, `dumpprivkey`, ...) | Not in Core 32.1. Only callers found: JoinMarket 0.9.12's legacy-wallet path and its test suite, a raspiblitz install script, chantools' generated scripts. |
| `migratewallet` from BDB | Needs a BDB reader: M4. Until then users migrate with Core once and bring the result. |
| ZMQ publisher | Node events, not wallet events; needed only by Eclair and Dojo among wallet clients. |
| `rbw-cli` | Stock `bitcoin-cli` already works against the front (an M0 gate). |
| Platforms other than Linux | `00` N7. |
