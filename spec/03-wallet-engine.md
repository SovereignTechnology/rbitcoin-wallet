# 03 Wallet engine

The engine is the part of `rbw-walletd` that decides what the wallet knows and does. Its behaviour is Core's,
and is specified in two documents that follow Core's source closely:

| Document | Covers |
|---|---|
| `03a-descriptors-keys-psbt.md` (`WK-`) | Core's descriptor language and string forms, the key model of descriptor wallets, keypool and address issuance, encryption at the RPC level, signing, PSBT, the external signer |
| `03b-transactions-coins-fees.md` (`WT-`) | wallet transactions and their states, balances and trust, the listing RPCs, transaction creation and coin selection, fees, fee bumping, commit and broadcast, notifications |

Two neighbours complete it: `04-chain-sync.md` (how the engine learns about blocks and the mempool) and
`05-wallet-file-format.md` (how its state is stored). This file holds only what is ours to decide: the engine's
shape.

## 1. Why not an existing wallet library

The contract is Core's wallet, including its file. Three facts from the crates themselves settle it:

- `rust-miniscript` 12.3.8 parses `pkh`, `wpkh`, `sh`, `wsh`, `tr` and bare scripts at the top level and nothing
  else (`crate:miniscript-12.3.8/src/descriptor/mod.rs:924-934`); it has no `combo`, `addr`, `rawtr` or
  `sortedmulti_a`, and it cannot print Core's canonical string. Core hashes that string into the id under which a
  descriptor is stored (`05`). Details and the exact boundary: `03a`.
- `rust-bitcoin` 0.32 rejects any PSBT whose version is not 0 (`crate:bitcoin-0.32.102/src/psbt/map/global.rs:163-168`),
  and Core 32.1 creates version 2 by default (`03a`, PSBT; `probe:psbt`).
- A general wallet library's transaction graph picks one canonical transaction among conflicts and has no
  "abandoned" or "conflicted at depth N" state; Core's wallet stores exactly those states in its file (`03b`,
  `05`).

- **WE-001** The engine is built on `secp256k1` and `bitcoin_hashes`, and on first-party types for keys, scripts,
  addresses, transactions and signature hashes (`rbw-keys`, step S19 of `docs/m0-plan.md`). The first version of
  this requirement named the `bitcoin` crate for those: 0.32 brings second versions of `bitcoin_hashes` and
  `secp256k1` into the tree and gives neither Core's error texts nor its edge cases. The same holds for the
  `miniscript` crate, which needs `bitcoin` 0.32: step S29 took a port of Core's (`rbw-miniscript`). Descriptor
  parsing and printing, PSBT, the wallet-transaction model and coin selection are first-party, each a crate with its
  own differential and fuzz tests (`09`).
- **WE-002** Coin selection is a port of Core's algorithms and waste metric (`03b`), not a substitute with the
  same option names: the option semantics, the effective-value rules and the bounds on fees are part of T3.

## 2. Crates

| Crate | Role | May depend on |
|---|---|---|
| `rbw-rpc-model` | the table of Core's RPC methods with their arguments and help, error codes, amounts | `rbw-json` |
| `rbw-miniscript` | a port of Core's miniscript over the key type | `rbw-keys` |
| `rbw-descriptor` | Core's descriptor grammar: parse, the print forms, checksum, expansion, caches, inference | `rbw-keys`, `rbw-miniscript` |
| `rbw-psbt` | PSBT v0 and v2 with Core's field set and roles | `rbw-keys` |
| `rbw-keys` | scripts, addresses, transactions, signature hashes, derivation, signing with Core's grinding rule, message signing | `secp256k1`, `bitcoin_hashes`, `zeroize` |
| `rbw-script` | Core's script interpreter, with which what was signed is checked | `rbw-keys` |
| `rbw-sign` | Core's signing: solving, signature data, PSBT inputs, finalizing | `rbw-descriptor`, `rbw-miniscript`, `rbw-psbt`, `rbw-script` |
| `rbw-rpc-util` | what Core's RPC methods share that needs addresses or transactions, and merkle blocks | `rbw-descriptor`, `rbw-psbt`, `rbw-sign`, `rbw-json`, `rbw-rpc-model` |
| `rbw-walletdir` | wallet names, the wallet directory, the first look at a file, without SQLite | `bitcoin_hashes`, `rustix` |
| `rbw-walletdb` | Core's SQLite wallet file: container, record codecs, batches, the safety rails | `rusqlite`, `rbw-walletdir`, `rbw-keys` |
| `rbw-bdb` | reading a legacy wallet's Berkeley DB file for `migratewallet`, bounded, without SQLite; never writes | `zeroize` |
| `rbw-spkm` | Core's descriptor key manager: keypool, caches, keys; Core's wallet encryption, with a port of its AES | `rbw-keys`, `rbw-descriptor`, `rbw-psbt`, `rbw-sign`, `rbw-walletdb` |
| `rbw-coinselect` | the port of Core's selection | `rbw-keys` |
| `rbw-wallet` | the engine: one `Wallet` per loaded wallet, composing the crates above | all of the above |
| `rbw-worker` | the frames of a call, its reply and an interruption, and which process answers which method | `rbw-rpc-model` |
| `rbw-walletproc` | the process around a wallet: its channel, its links, its stop | `rbw-ipc`, `rbw-worker`, `rbw-chainlink` |
| `rbw-walletd` | that process with the engine: the follower, the clock, the lock of calls and blocks | `rbw-wallet`, `rbw-walletproc`, `rbw-chainlink` |
| `rbw-nodelink` | the client of the node's RPC (`04` §9) | `rbw-http`, `rbw-json`, `rustix` |
| `rbw-chainlink` | blocks, headers, txids and outpoints as raw bytes, and the questions a process without a network puts to `rbw-chain` (`04` CS-085, CS-086) | `bitcoin_hashes`, `rbw-worker` |
| `rbw-signerlink` | the calls of the external signer, between a process and the launcher (`07` LA-121) | `rbw-coreutil` |
| `rbw-chain` | the process that has the node link for the others (`04` §2a); what applies blocks and mempool changes is in `rbw-walletd` and `rbw-wallet` | `rbw-nodelink`, `rbw-chainlink`, `rbw-ipc`, `rbw-json` |
| `rbw-ipc` | the launcher's control channels: messages, their JSON, passing the ends of socket pairs | `rbw-json`, `rustix` |

- **WE-003** No crate in this table uses an async runtime. `rbw-walletd` and `rbw-chain` are threads and blocking
  I/O (`06` SE-061).

## 3. One wallet, one process, one writer

- **WE-015** Each loaded wallet runs in its own `rbw-walletd` process, started by the launcher for that
  wallet's folder and stopped at unload (`07`, wallet processes; `06` SE-014). A wallet process loads exactly
  one wallet. Nothing below depends on two wallets sharing memory.

- **WE-010** Each loaded wallet has exactly one writer: a single thread owns the `Wallet` value and the SQLite
  handle, and every state change (an RPC that mutates, a block, a mempool event, a rescan batch) is a message to
  it, applied in arrival order. This is the outside equivalent of Core's wallet lock, and it is what makes
  "one block is one atomic batch" (`04` CS-020) simple to guarantee.
- **WE-011** Read-only RPCs run against the writer too, in order, after the barrier of `04` §7. Parallel readers
  are a later optimisation and need their own proof that a response is computed from one consistent state.
- **WE-012** Long work never blocks the writer for its whole duration: a rescan is a sequence of bounded batches
  between which other messages are served; Core answers `getwalletinfo` during a rescan and so must we.
- **WE-013** The order of two RPCs on one connection is preserved. Across connections, an RPC that returned
  before another was sent has taken effect before the other is answered.
- **WE-014** Wallets are independent: one wallet's rescan, slow disk or crash does not delay or stop another
  wallet's RPCs. They share only `rbw-chain` and its node-request budget (`04` §9).

## 4. Where each piece of state lives

| State | Owner | Persisted |
|---|---|---|
| Descriptors, caches, keys, wallet transactions, address book, locked coins, flags, best block | `Wallet` | `wallet.dat`, in Core's records only (`05`) |
| Stored receive requests of the GUI | `Wallet` | `wallet.dat`, in the records Bitcoin-Qt uses (`05`, `08`) |
| Unlock state and its timer | `Wallet` | never |
| The wallet's recent chain, mempool view and reorg journal | the wallet's process | a sidecar file in the wallet directory; rebuildable (`04` CS-011) |
| Shared caches of blocks, filters and mempool transactions | `rbw-chain` | not persisted beyond a cache; holds no wallet data |
| Last-writer marker (who wrote `wallet.dat` last) | `rbw-walletdb` | a sidecar file (`05`, safety rails) |
| Load-on-startup list | launcher | `settings.json`, in Core's shape (`07`) |

- **WE-020** Nothing the engine needs to be correct is stored outside `wallet.dat`. Deleting every sidecar file
  costs a rescan from the best-block record at worst, never data.
- **WE-021** Nothing of ours is added to `wallet.dat`: no new record types, no extra tables, no pragmas Core does
  not set. A wallet we have used is a wallet Core would have written.

## 5. Option surface

Core's wallet options (`-keypool`, `-addresstype`, `-changetype`, `-fallbackfee`, `-mintxfee`, `-maxtxfee`,
`-discardfee`, `-consolidatefeerate`, `-maxapsfee`, `-txconfirmtarget`, `-spendzeroconfchange`,
`-avoidpartialspends`, `-walletbroadcast`, `-walletnotify`, `-signer`, `-wallet`, `-walletdir`,
`-disablewallet`, `-walletcrosschain`, `-unsafesqlitesync`) are accepted by the launcher with Core's names,
defaults and units and handed to `rbw-walletd` (`07`, option table). Their behaviour is specified where they act
(`03a`, `03b`, `05`).

Two options older clients may still pass are gone or going at the pin: `-walletrbf` is accepted with Core's
deprecation warning (`core:src/wallet/wallet.cpp:3120-3124`), and `-paytxfee` and the `settxfee` RPC no longer
exist in Core 32.1 (`03b`, fees).

- **WE-030** Where Core's wallet reads a policy constant from its node (minimum relay fee, dust relay fee,
  incremental relay fee, maximum standard weight, mempool minimum fee), the engine uses the node's reported value
  when the node reports one, and otherwise Core's default at the pin, never the node's looser rule. The node does
  not enforce dust and replaces by feerate without BIP125 rules
  (`rbitcoin:docs/operator/operations.md:713-728`); a wallet that followed the node there would create
  transactions Core's network would not relay. The table of constants and their sources is in `03b`.
