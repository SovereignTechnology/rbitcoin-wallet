# 00 Overview

## 1. What this is

A wallet for the rbitcoin full node, written in Rust, with two faces:

1. **A headless service** that makes a stock rbitcoin node look like Bitcoin Core's `bitcoind` with its wallet
   enabled: same RPC endpoint, same wallet RPCs, same wallet files, same process conventions.
2. **A desktop GUI** (iced) with Bitcoin-Qt's features, which also shows node statistics and applies node settings
   the way Bitcoin-Qt does on Linux.

The requirement that drives every document: software written against `bitcoind`'s wallet works unchanged.

**Unofficial and experimental.** This is not Bitcoin Core and not part of rbitcoin. Neither project's developers
make, review or endorse it; their names, and `bitcoind`, `bitcoin-cli` and Bitcoin-Qt, appear only to state what it is
compatible with. Until a release passes M3's exit gate (`10-milestones.md`), including outside review, it is
experimental: for regtest and signet with keys and coins one can afford to lose, never for real funds. Every
document, binary and GUI surface that describes the project says so (N9, `08-gui.md` GU-108).

## 2. Why it has to be a separate project

rbitcoin states that it will never contain a wallet:

- "Core wallet RPC (`importdescriptors`, `walletcreatefundedpsbt`, `signrawtransactionwithwallet`, and the rest of
  the keystore) is a permanent non-goal." (`rbitcoin:docs/wallets.md:12-15`)
- ZMQ: "A publisher. Out of scope." (`rbitcoin:docs/wallets.md:233-242`)
- "What this is not: a wallet, a GUI ..." (`rbitcoin:README.md:136-139`); "No wallet and no GUI"
  (`rbitcoin:docs/architecture.md:82`).
- Its crates are not a library: plain `pub` exists only for in-tree use or "a documented public library API (we
  do not have one)" (`rbitcoin:CONTRIBUTING.md:240-247`).

The same document lists the applications this blocks (`rbitcoin:docs/wallets.md:165-178`, `:233-242`): Sparrow in
Bitcoin Core mode, Specter's Core connection, Liana's bitcoind backend, Fully Noded, JoinMarket and Jam, Electrum
Personal Server, and Eclair and Dojo (which also need ZMQ). That list is the starting compatibility target.

So: the node stays stock and unpatched. We link none of its code. We talk to it over its JSON-RPC, and optionally
its Electrum and Esplora listeners and its health listener.

## 3. Goals

| # | Goal |
|---|---|
| G1 | Every wallet RPC of the pinned Bitcoin Core behaves as Core's does: names, parameters, result fields, error codes and error texts. |
| G2 | One endpoint that is indistinguishable from `bitcoind`'s for a wallet client: paths, authentication, JSON-RPC behaviour, plus the node-side utility RPCs wallet clients call that the node lacks. |
| G3 | Wallets live in Bitcoin Core's own SQLite descriptor-wallet format. A wallet directory opens in Core or here, never both at once. |
| G4 | Drop-in process behaviour: a program that launches `bitcoind` with Core flags and a `bitcoin.conf`, or shells out to `bitcoin-cli`, works. |
| G5 | A Rust GUI with Bitcoin-Qt's features, working as Bitcoin-Qt works on Linux. |
| G6 | "Compatible" is a tested property: Core's own functional tests, differential runs against real Core, wallet-file round trips, and real consumers in labs. |
| G7 | Key handling that is honest about what it protects against, with the strongest isolation placed at Core's own seam (the external-signer interface). |
| G8 | JoinMarket (`joinmarket-clientserver`) and joinmarket-ng use the wallet natively: through their own Bitcoin Core wallet backends, unpatched, with no shim in between. They are the named first consumers, and their end-to-end runs are milestone gates (`10-milestones.md`). |
| G9 | The Core functional tests that rbitcoin's own inventory skips for one reason, `no-wallet` (73 at its test pin on 2026-11-29), run green through stock rbitcoin plus this project: unmodified scripts, our launcher as `bitcoind`. Each is tracked by name with the milestone that turns it green (`conformance/inventory.toml`; `09` CF-025). Four cannot pass on this node and say why (`09` CF-025). Asked for by the maintainer on 2026-11-30. |

## 4. Non-goals

| # | Non-goal | Why |
|---|---|---|
| N1 | Patching or forking rbitcoin | Decided: the node stays stock. Gaps are reported upstream on the owner's go. |
| N2 | Legacy (BDB, non-descriptor) wallets | Core 30 removed them. Emulating legacy RPCs and migrating BDB files is a late optional tier; no production caller was found (§8). |
| N3 | Remote node management from the GUI | Decided: "match how core gui works on linux". Bitcoin-Qt runs its own node on the same machine. |
| N4 | A new wallet protocol or new wallet features | The contract is Core's. Extensions exist only where Bitcoin-Qt uses an internal interface with no RPC, in an `rbw_` namespace. |
| N5 | Making node RPCs more Core-like than the node is | The envelope a client sees is Core's; the node's result and error values pass through byte for byte, apart from a closed rewrite list (`01-transport.md` TR-082 to TR-086). |
| N6 | `gettxoutsetinfo` and anything else that needs a UTXO set | "No UTXO set and no descriptor scan" (`rbitcoin:docs/rpc.md:217`). |
| N8 | Feature parity with Go wallets and nodes (Neutrino, neutrino-api, btcwallet/btcd) | Decided: not wanted, as long as G8 holds. joinmarket-ng's other backend, which talks to neutrino-api, keeps working against the node directly as it does today and is unaffected by this project. |
| N9 | Presenting this project as Bitcoin Core, as part of rbitcoin, or as fit for real funds before M3 | It is neither project's, and it is experimental (§1). Compatibility with Core's interfaces, file formats and messages is the goal; Core's identity is not: where Bitcoin-Qt shows its own name, the GUI shows this project's (`08-gui.md` GU-108). |
| N7 | Platforms other than Linux in the first releases | rbitcoin: "Linux is the supported IO target" (`rbitcoin:README.md:142`). Nothing in the design blocks others later; the sandbox is Linux-only. |

## 5. The compatibility tiers

| Tier | Contract | Document | Proven by |
|---|---|---|---|
| T0 transport | The RPC endpoint: paths, authentication, JSON-RPC, errors, statuses, warmup | `01-transport.md` | Core `interface_rpc.py`, `interface_http.py`, `rpc_users.py`, `rpc_whitelist.py`; stock `bitcoin-cli` |
| T1 wallet RPC | Every wallet method of the pin | `02-rpc-matrix.*`, `03*.md` | Core `wallet_*.py`; response-schema check |
| T2 node gap-fill | Core RPCs wallet clients call that the node lacks | `02-rpc-matrix.*`, `01-transport.md` | Core `rpc_psbt.py`, `rpc_createmultisig.py`, ... |
| T3 behaviour | What the wallet does: balances, conflicts, coin selection, fees, rescans, sync guarantees | `03b-…md`, `04-chain-sync.md`, `04a-…md` | Core `wallet_*.py`; deterministic differential runs |
| T4 files | Core's wallet file format and directory rules | `05-wallet-file-format.md` | round trips with real Core; dump equality |
| T5 process | `bitcoind`/`bitcoin-cli` process conventions | `07-launcher.md` | Core's test framework launching our binary |
| T6 GUI | Bitcoin-Qt on Linux, feature for feature | `08-gui.md`, `08-gui-parity.toml` | the matrix; the GUI run against real Core |

## 6. Pins

| What | Pin | Used for |
|---|---|---|
| Bitcoin Core | tag **v32.1**, commit `f0de87f040621468b956f01f526a43a010310501` ("Finalise 32.1", 2026-10-26) | reference dialect; every `core:` citation; the wallet test list (67 `wallet_*.py` at the tag) |
| Bitcoin Core binary | `bitcoin-32.1-x86_64-linux-gnu.tar.gz`, sha256 `61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963` (same pin as `rbitcoin:scripts/core-functional/inventory.toml:7-13`) | probes, the differential oracle, the RPC matrix |
| rbitcoin | release **v0.10.5**, commit `05e86055e0c25e7a92f8063518d4d3921674998b` (2026-12-26) | every `rbitcoin:` citation, the node of the labs, the key table (`07` LA-060) |

One commit defines the wallet dialect. rbitcoin's own node inventory tests against a later Core master commit
(`e211dd01`, `rbitcoin:scripts/core-functional/inventory.toml:4-5`); we do not mix its test tree with a 32.1
matrix. When the pin moves, the matrix, the probes and the inventory move in the same change.

The pin was upstream `master` at `0e2d21f19` (2026-11-25, version 0.9.99) until 2026-12-21. rbitcoin is pre-1.0 and
moves daily, so a pin is a release: `conformance/pins.toml` names it, `conformance/tools/move_node_pin.py` moves the
citations whose lines did not change and lists the others for a reader, and the labs run again. A measurement that names
`0e2d21f19` was made at that commit and has not been made again.

## 7. Decisions and who made them

| Decision | Made by | Date |
|---|---|---|
| A separate project beside a stock node; the node is never patched | follows from rbitcoin's stated non-goal; owner's standing rule for rbitcoin labs | 2026-11-26 |
| Wallets stored natively in Bitcoin Core's SQLite descriptor-wallet format | The maintainer | 2026-11-26 |
| GUI toolkit: iced | The maintainer | 2026-11-26 |
| The GUI works like Bitcoin-Qt on Linux: local, Options dialog plus config file, restart to apply; no remote node management | The maintainer ("match how core gui works on linux") | 2026-11-26 |
| No parity with Go wallets or nodes; the requirement is that `joinmarket-clientserver` and joinmarket-ng can use this wallet natively | The maintainer ("as long as joinmarket-clientserver could natively use this wallet and jm-ng") | 2026-11-26 |
| One repository, two Cargo workspaces (daemon and GUI) with separate lockfiles | plan, approved by the maintainer | 2026-11-26 |
| Reference dialect: Bitcoin Core v32.1 | plan, approved | 2026-11-26 |
| Process split: a network-facing edge with no wallet data, a wallet process that never listens or execs, a launcher that is the only process to exec | plan after adversarial review, approved | 2026-11-26 |
| Milestone order: regtest/signet hot wallet first with mainnet keys refused, then mainnet watch-only, then mainnet keys | plan after review, approved | 2026-11-26 |
| Descriptor wallets only; legacy RPC emulation and BDB migration late and optional | plan, approved | 2026-11-26 |
| The project is unofficial and experimental, and its documentation says so plainly | The maintainer ("make sure that this wallet is not offical and should be treated as exprimental") | 2026-12-06 |
| The name is `rbitcoin-wallet`, for good | The maintainer | 2026-11-26 |
| License `MIT OR Apache-2.0` | The maintainer | 2026-11-26 |
| The repository is public on GitHub from 2026-12-07, before M1's exit gate (this replaces "public after M1's exit gate", 2026-11-26); there is no release until the wallet is usable | The maintainer | 2026-12-07 |
| First supported rbitcoin release: 0.10.0, when it ships | The maintainer | 2026-11-26 |
| The supported release is 0.10.5 alone, the one the labs run. 0.10.0 to 0.10.4 (from 2026-11-30) take the same conf keys, but lack fixes for what a peer can do to the node. Of them 0.10.3 was tested and supported before; the others are not tested, and 0.10.0 to 0.10.2 answer some RPCs differently | plan | 2026-12-21, the release 2026-12-29 |
| Identity: our own name everywhere; the front rewrites nothing in `getnetworkinfo`, so clients see the node's own `version` number (190000 unless the operator raises it with the node's flag) and the node's `subversion` | The maintainer | 2026-11-26 |
| Deprecated-but-supported result fields are included by default (compat profile); a strict listener exists for Core's own tests | The maintainer | 2026-11-26 |
| Core's `-prune` of 550 or more is mapped to the node's witness pruning, with a warning | The maintainer | 2026-11-26 |
| No "Restart node now" button in the GUI: Bitcoin-Qt's restart-required flow only | The maintainer | 2026-11-26 |
| One wallet process per loaded wallet, each confined to its wallet's folder; one shared chain follower | The maintainer ("most secure") | 2026-11-26 |
| `rbw-signer`, a software signer behind Core's external-signer protocol, is built in M3 | The maintainer | 2026-11-26 |
| Report the Core 32.1 lock finding publicly, with a fix | The maintainer | 2026-11-26 |
| Prepare and file four requests to rbitcoin (mempool-change signal, ban and network-toggle RPCs, tip argument on `waitfornewblock`, machine-readable flag list) | The maintainer | 2026-11-26 |
| The `-maxtxfee` check runs before signing, not after as in Core's `CreateTransaction`: a transaction above the cap that also fails to sign or is too heavy gets the fee error, not Core's (`03b` WT-609) | The maintainer ("keep the maxtxfee check before signing") | 2026-12-21 |

Still open: `11-open-questions.md`.

## 8. Who calls the Core wallet today

From an inventory of the local source checkouts (2026-11-26). It sizes the milestones; it is not the whole world.

| Consumer | Kind | What it needs |
|---|---|---|
| joinmarket-ng `descriptor_wallet` backend | production, watch-only descriptor wallet, no keys in the node | wallet lifecycle, `importdescriptors` (ranged `wpkh`, `addr()`), `listdescriptors`, `rescanblockchain` with polling of `getwalletinfo.scanning`, `listunspent` with `desc`, `listsinceblock`, batched `getaddressinfo`, `getbalances`, `gettransaction`; node side `getdescriptorinfo` |
| JoinMarket 0.9.12 (`joinmarket-clientserver`) | production, watch-only descriptor wallet (its legacy-wallet path needs `importmulti`, which Core 30 and later no longer have) | `addr()` imports with labels, `listtransactions`, `listaddressgroupings`, `listlabels`, `getaddressesbylabel`; node side `gettxoutproof`, `verifytxoutproof`, and `scantxoutset` only for its optional no-history mode |
| bisq-musig testenv, cdk, ldk-server, rust-lightning, lnd's optional bitcoind miner, vortex-ng, bipnip, eltor, rgb-lib | test harnesses that use the wallet as a regtest faucet (hot keys) | `createwallet`, `loadwallet`, `listwallets`, `getnewaddress`, `sendtoaddress`, `getbalance`, `getbalances`, `gettransaction`; some add the PSBT and raw-funding calls |
| Sparrow, Specter, Liana, Eclair, Fully Noded, Jam, Electrum Personal Server | named by rbitcoin's wallet document; no source checked out locally | inventoried from upstream source when each lab is built |
| LND, btcwallet, NBXplorer/BTCPay, mempool | no wallet RPC at all | the regression set: they keep the node's own port and must be unaffected |

Coverage of goal G8, checked mechanically against `02-rpc-overlay.toml` on 2026-11-26: every Core 32.1 method
`joinmarket-clientserver` 0.9.12 calls (30) and every method joinmarket-ng's `descriptor_wallet` backend calls
(28) has an owner in the matrix with milestone M0 or M1. Three further names in `joinmarket-clientserver`
(`importaddress`, `importmulti`, `setgenerate`) are not Core 32.1 methods; it reaches them only on its
legacy-wallet path and an old regtest helper, which Core 30 and later do not serve either.

No consumer found uses encrypted wallets, `sendmany`, `send`, `bumpfee`, `lockunspent` or `-walletnotify`. Those
stay in the contract because Core's own tests and Bitcoin-Qt parity need them; they gate no consumer.

## 9. Architecture in one picture

```
 clients (JoinMarket, Sparrow, Specter, Liana, harnesses, bitcoin-cli, the GUI)
    | Core JSON-RPC over HTTP, Basic auth
+---v--------------+   node methods: the node's result bytes     +-----------------------+
| rbw-edge         +---------------------------------------------> stock rbitcoin-node   |
| TCP, HTTP, auth, |                                             +-----------^-----------+
| whitelist, routes|                                                         | node RPC (unix socket)
| no wallet data   |  wallet methods: one socket per loaded wallet +---------+-----------+
+--+--------+------+-------+------------------+                    | rbw-chain           |
   |        |              |                  |                    | the follower: tip,  |
   |   +----v-----+   +----v-----+       +----v-----+   blocks,    | blocks, filters,    |
   |   | rbw-     |   | rbw-     |  ...  | rbw-     |<--mempool----+ mempool.            |
   |   | walletd A|   | walletd B|       | walletd N|  (socketpairs)| no wallet data,     |
   |   +----------+   +----------+       +----------+              | no keys             |
   |    one process per loaded wallet, confined to that wallet's   +---------------------+
   |    own folder: wallet file, engine, keys, signing.
   |    no network, never listens, never runs a program.
   |   rbw-util is one more process of that kind, without a wallet and without a folder: it answers
   |    the RPCs that need keys, addresses, descriptors or blocks and no wallet.
+--v-------------------------------------------------------------------------------------+
| rbw-launcher: parent of all. Core flags, bitcoin.conf, settings.json. Starts the node  |
| (managed) or attaches to one (sidecar). Starts and stops one wallet process per wallet.|
| The only process that runs external commands.                                          |
+----------------------------------------------------------------------------------------+
```

| Process | Holds | Never |
|---|---|---|
| `rbw-edge` | the listening sockets the launcher bound for it, RPC credentials of clients, a node link for proxied calls, one socket to `rbw-util` and one to each loaded wallet's process | wallet data, descriptors, addresses, keys |
| `rbw-chain` | the node link used to follow the chain; a cache of recent blocks, filters and mempool transactions | wallet data, descriptors, scripts, keys. It learns only the outpoints, txids and block ranges wallet processes ask about |
| `rbw-util` | the parameters of the call in progress, a private key among them when the method takes one; one socket to `rbw-edge` and one to `rbw-chain`, which it asks for blocks and coins | a network socket of any kind; a file; a listening socket; an external command; anything from one call to the next |
| `rbw-walletd`, one per loaded wallet | that wallet's files, its engine, its key material | a network socket of any kind; a file outside its own wallet folder; a listening socket; an external command |
| `rbw-launcher` | configuration, child processes, the node's conf file in managed mode, wallet names and paths, `settings.json`, its own copy of each RPC listening socket it bound and handed to `rbw-edge` (`01` TR-001) | parses the parameters of wallet methods; holds keys; accepts on, reads from or waits on a listening socket |
| `rbw-gui` | RPC credentials, a passphrase in transit | keys; wallet files; a private interface to the wallet |

Why one process per wallet (decided 2026-11-26): Core's wallet can open a wallet at any path, and a single wallet
process could only match that by having the whole filesystem. With a process per wallet, each is confined to the
one folder it needs, any path works exactly as in Core, a flaw exploited through one wallet's data cannot reach
another wallet or the rest of the disk, and a crash takes down one wallet only.

## 10. Documents

| File | Content | Requirement ids |
|---|---|---|
| `00-overview.md` | this file | |
| `01-transport.md` | T0: the endpoint | `TR-` |
| `02-rpc-matrix.toml`, `02-rpc-matrix.md` | T1 + T2: one row per Core RPC, generated from the pinned binary plus a hand-kept overlay | |
| `03-wallet-engine.md` | the engine's structure; index to 03a and 03b | `WE-` |
| `03a-descriptors-keys-psbt.md` | descriptors, key model, keypool, encryption semantics, signing, PSBT, external signer | `WK-` |
| `03b-transactions-coins-fees.md` | wallet transactions, balances, listing, coin selection, fees, bumping, broadcast | `WT-` |
| `04-chain-sync.md` | how the wallet follows a stock rbitcoin node | `CS-` |
| `04a-core-wallet-chain-contract.md` | what Core's wallet assumes of its node | `CC-` |
| `05-wallet-file-format.md` | T4: Core's wallet file, record by record, and our safety rails | `WF-` |
| `06-security.md` | threat model, process split, sandbox, secret-grade data, supply chain | `SE-` |
| `07-launcher.md` | T5: process contract, option mapping, managed and sidecar modes | `LA-` |
| `08-gui.md`, `08-gui-parity.toml` | T6 | `GU-` |
| `09-conformance.md` | how every tier is tested | `CF-` |
| `10-milestones.md` | build order and exit gates | |
| `11-open-questions.md` | undecided items, upstream asks | |

## 11. Conventions

- **Citations.** `core:<path>:<line>` is Bitcoin Core at the pinned commit. `rbitcoin:<path>:<line>` is rbitcoin at
  the pinned commit. `crate:<name>/<path>:<line>` is a Rust crate version named in the text. `probe:<name>` is a
  fact read off the pinned Core binary by `conformance/probes/`.
- **No statement about Core's internals is written from memory.** It carries a citation or sits in the document's
  "Unverified" list, which is not normative.
- **Requirements** use MUST, SHOULD and MAY, carry an id, and name how they are verified.
- **Secret-grade data.** In this project extended public keys, descriptors and addresses are treated like
  secrets: an xpub exposes a whole wallet and cannot be rotated. They are never logged, never placed in argv or
  environment variables, and never appear in this specification. Examples use placeholders (`<xpub>`, `<addr>`).
- **Words.** "The front" means `rbw-edge`, `rbw-chain`, `rbw-util` and the wallet processes as seen by a client. "Managed mode": the launcher
  starts the node. "Sidecar mode": the launcher attaches to a node something else runs. "Strict" and "compat" are
  the two response profiles of `01-transport.md`.
