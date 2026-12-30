# M1: the wallet

M1 is the regtest and signet wallet of `spec/10-milestones.md`: wallet processes, the wallet file, descriptors, coin
selection, signing, and the RPCs of Core 32.1's wallet. Goal G9 (Core's 73 `no-wallet` tests pass unmodified) is the
measure. What M0 built and how work is done is `docs/m0-plan.md`; its rules hold here.

## 1. The processes

```text
clients -- TCP --> rbw-edge --(pair)--> rbw-walletd, one per loaded wallet --(pair)--> rbw-chain --> node
                      |                      |
                      +------ control -------+------ control ------> rbw-launcher
```

| Who | Knows | Does not know |
|---|---|---|
| `rbw-edge` | the names of the loaded wallets, in the order they were loaded | any wallet data |
| `rbw-launcher` | the table of wallets and their folders, `settings.json` | parameters of a call, wallet data |
| `rbw-walletd` | one wallet | the other wallets, the network |

### 1.1 A call to a wallet

The edge resolves the wallet (TR-050 to TR-052) and hands the call on as the client wrote it, as it does to
`rbw-util`. The wallet process applies Core's rules for arguments. When no wallet is found the edge applies them
itself, since Core's errors about arguments come before -18 and -19 (`core:src/rpc/util.cpp`, `HandleRequest`).

The edge answers `listwallets` from its table. `listwalletdir` is the launcher's (LA-202).

### 1.2 `createwallet`, `loadwallet`, `restorewallet`

1. The edge applies the argument rules and reads the name, nothing else (LA-203). It asks the launcher for a process:
   `wallet_start {id, name, purpose}`.
2. The launcher resolves the name (LA-202) and starts an `rbw-walletd`. What it found travels in `wallet_config`: the
   folder, or the error Core's `MakeWalletDatabase` or `LoadWallet` would give. Core's other checks come before that
   one, so the process runs Core's function and reaches the launcher's answer where Core reaches the disk. For
   `restorewallet` it also holds `restore_to`, the place Core joins of the wallet directory and the name.
3. The launcher gives the edge its end of the pair: `wallet_started {id, name}`, then `worker_link`. Or
   `wallet_start_failed {id, text}` when no process could be started.
4. The edge sends the call to the process. Only the process sees a passphrase.
5. The process opens the wallet and reports `wallet_opened {load_on_startup}`. The launcher updates `settings.json`
   and answers `settings_updated {ok}`. The process answers the call, with Core's warning if the update failed.
6. With a result in hand the edge puts the wallet in its table and answers the client. With an error it drops the
   pair and the process exits. Before it answers with the error it reports `wallet_closed`, which frees the name.

### 1.3 `unloadwallet`

The edge finds the wallet by path or parameter (`EnsureUniqueWalletName`, TR-052) and hands the call on. The process
closes the file, reports `wallet_closed {load_on_startup}`, waits for `settings_updated`, answers and exits. The launcher
frees the name at `wallet_closed`, so that a `loadwallet` after the answer finds it free.

### 1.4 At startup

`-wallet`, the `wallet` list of `settings.json` and an unnamed default wallet, as Core's `VerifyWallets` and
`LoadWallets` have them (`core:src/wallet/load.cpp`). The launcher starts these processes after `rbw-chain`, with
`open_at_start`, and the edge stays in warmup (-28) until `warmup_finished`, which comes after the last
`wallet_opened` and is answered by `warmup_ended`. One that cannot be opened is an init error with Core's text. A wallet is verified and loaded in one
step; Core verifies all of them first.

### 1.5 A process that ends

An exit nobody asked for: the launcher logs it, frees the name and sends the edge `wallet_gone {name}`; the wallet's
calls answer -18 from then on (LA-206). The other wallets go on.

### 1.6 What a wallet is told of the chain

`rbw_walletd::Follower` takes the place of Core's validation interface. It keeps one cursor, the wallet's own last block, and
a pass goes from there to the node's best block: the way as the best block's ancestors, which `rbw-chain` answers for every
wallet from the chain it has walked, or by headers back to a block the wallet has; the blocks in full; then the mempool's list
against the list of the pass before. A pass counts when the best block is the same at its end. What changed is told in Core's order:
blocks that went, transactions that a block contradicts, what came into the mempool (parents first), what left it, blocks
that came, the tip (CC-205). A thread makes a pass at each new tip and every two seconds; every call of Core's that waits for
the queue (`BlockUntilSyncedToCurrentChain`) makes one of its own, or shares one that began after it came.

Not done, each a point of the spec: a mempool of more than 5000 transactions is listed by the thread and by
`syncwithvalidationinterfacequeue`, not by every call, and what spends the wallet's coins is not asked for with
`gettxspendingprevout` (CS-051); the first look at the mempool is part of the load (CS-054); a block that went is asked of
the node, so that one the node has no more stops the follower (CS-023); the scripts of CS-042's rule 4 are not in the set
that filters are tested with, so that a rescan with filters is Core's.

A rescan uses filters when the node has their index. They come 50 at a time in one batch, for the block the rescan is at and
the ones after it on the active chain (`rbw_chainlink::BasicFilter`, `WalletChain::filters`).

The clocks are `rbw_walletd::host::Clock`: Core's mockable time, and a steady one that `mockscheduler` moves. What Core's
scheduler does for a wallet is looked at every second: the relock after `walletpassphrase`, and `MaybeResendWalletTxs` once a
minute of the steady clock. A wallet whose memory is not what is in its file ends its process (LA-206).

`-walletnotify`: the process says `wallet_transaction` with the txid and the block, and the launcher, which knows the
command and the wallet's name, runs it.

## 2. Steps

| Step | Crate | What |
|---|---|---|
| W1 | `rbw-ipc`, `rbw-edge-core` | the messages above (protocol 6 with W3), the edge's table, routing and lifecycle |
| W2 | `rbw-launcher-core`, `rbw-walletdir` | names to folders, `listwalletdir`, processes, startup wallets, the `wallet` list of `settings.json` |
| W3 | `rbw-walletproc`, `rbw-walletd` | the process: its life (control channel, links, what it says to the launcher) in the first, which the launcher's tests use with a stand-in for the engine; the engine put into it, and the thread that follows the chain, in the second |
| W4 | `rbw-chain`, `rbw-chainlink` | what the wallet asks of the node: headers with times, mempool, fees, broadcast, waiting for a tip |
| W5 | `rbw-walletdb` | the file |
| W6a | `rbw-spkm` | descriptor key managers and wallet encryption, section 4 |
| W6 | `rbw-wallet` | the engine: create, load, descriptors and keypool, encryption, address book, transactions and their states, sync with the chain, balances; the RPCs that read |
| W7 | `rbw-wallet` | coins, coin selection, creating transactions, fees, bumping; the RPCs that spend; PSBT |
| W8 | conformance | the inventory, row by row: `wallet_disable.py`, `wallet_startup.py`, `wallet_coinbase_category.py`, then by what each needs |

`W8`'s fault-proxy lab (CF-061) is `conformance/harness/lab_gate.sh M1-faults <work dir>`: the first tranche's
`run` rows through `conformance/harness/fault_proxy.py`, three passes at 5 ms and every 20th request of each client
a 503. The lab installs the proxy as `rbitcoin-node` with the real node as `rbitcoin-node.real`; the proxy copies
`rbw-node.conf` with `rpc_socket` pointing at a short sibling for the node and binds the socket the launcher
expects once the node's own accepts.

## 3. `rbw-wallet`

- It is a library without sockets, processes or threads of its own. `rbw_wallet::Wallet` is Core's `CWallet`: one mutex
  (`cs_wallet`), and the functions of Core with Core's names in Rust's spelling. A file of Core maps to a module:
  `wallet.cpp`, `transaction.cpp`, `scriptpubkeyman.cpp`, `crypter.cpp`, `receive.cpp`, `walletutil.cpp`, `coincontrol.cpp`,
  `fees.cpp`, `spend.cpp`, `feebumper.cpp`, and `rpc/*.cpp`.
- `rbw_wallet::chain::Chain` is the part of Core's `interfaces::Chain` the wallet calls. `rbw-walletd` implements it over
  `rbw-chain`; tests have a played one. What the chain tells the wallet (`blockConnected`, `blockDisconnected`,
  `transactionAddedToMempool`, `transactionRemovedFromMempool`, `updatedBlockTip`, `chainStateFlushed`) are methods of
  `Wallet`.
- `rbw_wallet::rpc::call(&Process, &Call)` answers one call: `Method::prepare`, then the method. `Process` holds the wallet or
  none, what the launcher resolved, and two callbacks: the load-on-startup report and the log.
- Keys are refused on `main` (`spec/10` M1): creating or importing one is an error with a text of ours. Watch-only wallets
  are not refused.
- Nothing of the wallet is in a log line, a `Debug` or an error but what the caller sent (SE-001).

## 4. W6a (`rbw-spkm`)

A library on `rbw-keys`, `rbw-descriptor`, `rbw-psbt`, `rbw-sign` and `rbw-walletdb`; `rbw-wallet` is built on it. The files
`scriptpubkeyman.cpp`, `crypter.cpp` and the descriptor half of `walletutil.cpp` that section 3 lists are its modules, as is
Core's bitsliced AES (`core:src/crypto/ctaes/ctaes.c`), so that no cipher crate is needed. There are no legacy managers.

**What is where.** `crypter`: `CCrypter`, `EncryptSecret`, `DecryptSecret`, `DecryptKey`, and the two functions of `wallet.cpp` that encrypt
the master key with a passphrase. `wallet_descriptor`: `WalletDescriptor`, `GenerateWalletDescriptor`, the writing of cache items.
`spkm`: the interface `ScriptPubKeyMan`. `descriptor_spkm`: `DescriptorScriptPubKeyMan`. `storage`: `WalletStorage`, which a
wallet implements. `load`: `LoadCheck`, what `rbw_walletdb::load` asks of the engine; it makes the managers while the file is
read, and the wallet takes them afterwards. `signing`: the search for keys of `SignTransaction` and `FillPSBT`, and `SignMessage`.

**Locks.** A manager has one mutex. The order is the wallet's lock, the manager's, the database. A manager holds no
reference to its wallet: each function that needs one takes a `&dyn WalletStorage`. What a manager calls there runs with
the manager's lock held, so it must not call the manager.

**Signing.** `sign_transaction` and `fill_psbt` sign with `rbw-sign`. A manager keeps the MuSig2 secret nonces of its providers.

**Not built.** `ExternalSignerScriptPubKeyMan`, which would be another type with the trait `ScriptPubKeyMan`.

Core 32.1 has no `AddKey`, `AddCryptedKey`, `SetCache`, `SetupDescriptorGeneration` or `AddDescriptorKey` any more: keys and cache come with
`LoadFromStorage`, a new descriptor with `GenerateNewSingleSig` or `CreateFromImport`.

**Where it differs from Core.**

1. *One transaction* (WF-176). A function without a batch does all its writes in one transaction of its own, and takes back
   what it changed in memory when that is not committed. Core does so in `TopUp` only, and leaves memory ahead of the file.
   So `getnewaddress` tops up and moves the index in one transaction. For a caller with a transaction each such function has a
   twin that ends in `_with_db`. Where Core does not look whether the descriptor's record was written, neither does this.
2. When another batch has a transaction, Core waits for it, which on one thread is forever. Here `top_up` answers false, as
   Core does when it can begin none, and the others answer an error.
3. `Encrypt` fails when a key cannot be written, and then keeps its plain keys. Core does not look.
4. `UpdateWalletDescriptor` that fails leaves the manager as it was. Core's is left without scripts.
5. Private keys are refused on `main` (`spec/10` M1): `SpkmError::PrivateKeysRefused`, from the one function that takes a key in. A
   wallet asks `private_keys_refused` first. A key that a file holds already is loaded.
6. Assertions are errors or nothing: an address type that is unknown, a wallet without the flag of descriptors or with the
   one against private keys, an index that does not expand, a range end for a descriptor that has none.
7. `GetKeys` leaves out a key that does not decrypt, where Core's map has an invalid one. An unknown derivation method leaves
   no key set.
8. Time is a parameter (`GenerateNewSingleSig`, `EncryptMasterKey`). Sums of indexes are checked: a keypool that does not fit leaves
   the range as it is.
9. Cache items are written in the order of their numbers; Core's maps have none. The two signals of a manager go to the
   wallet from every manager, and the wallet decides.
10. SE-051: the hash engines of the passphrase's derivation and the locals of the AES rounds are not wiped. The keys, the
    key schedule, passphrases and plaintexts are.

**Tests.** Core's `wallet_crypto_tests`, the AES vectors of `crypto_tests`, `scriptpubkeyman_tests` (on regtest, as `main` takes no
private key), and the descriptors of `walletload_tests`. The random half of the first has fixed data and 100 rounds instead of
up to 30000. Our own: the keypool (new, reserved, returned and used addresses, a locked wallet, `combo`, descriptors without
a range), caches written, loaded and upgraded, encryption and what a wrong or a broken key does, updates of a descriptor,
what is left after a write that fails, and a `wallet.dat` with nine keys that is encrypted, vacuumed, closed and loaded twice. What
the functional tests of the keypool check through RPCs waits for `rbw-wallet`.

## 5. W6b (`rbw-wallet`)

`CWallet` without spending, on `rbw-spkm` and `rbw-walletdb`. Section 3 is its contract.

**What is where.** `wallet`: `CWallet`, in the parts `create` (making, loading, attaching to the chain, closing), `keys` (which manager
is what, new addresses, imports), `book` (address book, locked coins), `txs` (transactions, their states, conflicts, spends),
`sync` (what the chain says, what is sent again), `scan` (rescans, with block filters too), `crypt` (passphrases), `options`
(`LoadWalletArgs`). `transaction`: `CWalletTx` without its record, which is `rbw_walletdb::wallet_tx`'s. `receive`: `receive.cpp`, as functions
of `State`. `chain`: `Chain`, what the wallet asks of the node, and `Host`, what it asks of its process (two clocks, randomness,
`-walletnotify`). `process`: the wallet a process holds, with Core's `CreateWallet`, `LoadWallet`, `RemoveWallet` and `WaitForDeleteWallet`.
`rpc`: 37 methods, in Core's files. `rpc::decode` has its own copy of `ScriptToUniv` and `TxToUniv`; `rbw-sign` has one of the first.

**The process's part.** It calls `Process::open` or `rpc::call`, then `Wallet::block_connected`, `block_disconnected`,
`transaction_added_to_mempool`, `transaction_removed_from_mempool` and `updated_block_tip` from one thread at a time without the
wallet's lock, `Process::tick` every second (the relock after `walletpassphrase`, `MaybeResendWalletTxs`), and `Process::stop` at the end.
When `Process::is_broken` says so it has to end: memory is ahead of the file, where Core asserts and stops.
`Wallet::touches` tells whether a transaction is worth following.

**Locks.** `unlock_mutex`, `relock_mutex`, `cs_wallet`, a manager's, the database's. The slot of `Process` is taken with none of them held,
and nothing is asked with it held. The chain is asked with `cs_wallet` held, as in Core, but for
`wait_for_notifications_if_tip_changed`, which runs the calls above.

**Not built here.** Spending, coin control, fees, bumping, PSBT, and with them `listunspent`, whose body is `AvailableCoins`:
W7a. Pruned funds, `restorewallet`, `addhdkey`, `derivehdkey`, `exportwatchonlywallet`: section 6. External signers: section 8.
`migratewallet` is not built at all. `chainStateFlushed` is in section 3, and Core 32.1's `CWallet` has none: the best block is written by `blockConnected`
when a transaction of the wallet changed and every 144 blocks, by `blockDisconnected`, rescans, `backupwallet` and the unload.

**Where it differs from Core.**

1. Private keys are refused on `main` (`spec/10` M1). `createwallet` answers -4 before anything is made, unless the wallet is blank or
   without private keys; an import is refused descriptor by descriptor.
2. The node can be away. `ChainError` is -28 with its text, and the call has changed nothing but what it wrote before. An unload
   does not need the node: the best block is then not written, and the blocks since are read again.
3. Assertions are errors with code -1, `Internal error: …`. Where Core stops because memory and file differ (a transaction
   of `EncryptWallet` that does not commit) the process is broken, and every call answers -4.
4. Sets without an order in Core have one. Managers are ordered by identifier: that decides which of several `getaddressinfo`
   names. `mapWallet` is ordered by txid: that decides the order of `listsinceblock` and
   of the `txids` of `listreceivedbyaddress`.
5. The relock is by a clock that does not go back, and `unlocked_until` is the time of day as in Core. `setmocktime` and `mockscheduler`
   are the process's.
6. Lines with record data are private lines (SE-001), and the line of `DelAddressBook` about an address has none. Lines of the
   load carry the wallet's name.
7. An import whose range ends above 2^31 - 1 is an error; Core's conversion wraps. Sums of amounts are checked.
8. After `encryptwallet` the file is closed and opened again, and the copies of it from before are deleted (WF-170, WF-178).
9. `backupwallet` writes where it is told, into the file the launcher opened there for the wallet's process (SE-053, LA-205): SQLite's copy is made in the process's directory of copies first and its bytes then fill the file. Core's tests that name a backup file outside the folder run with the path rules on.
10. A passphrase in the parameters of a call is in a `Value` that is not wiped. What is made of it is.

**Tests.** A chain that is played (`played`): blocks, reorganizations, a mempool, pruning, block filters, a node that is away.
Of Core's: `wallet_tests` without spending, settings and a wallet without a chain (`update_non_range_descriptor`, the two scans,
`ComputeTimeSmart`, `LoadReceiveRequests`, `wallet_disableprivkeys`, `CreateWallet`, `RemoveTxs`), `walletload_tests`,
`wallet_transaction_tests`. Our own: every method with the errors Core's functional tests look for and the members of its result in
their order, opening and closing, passphrases and the relock, the log without secrets, reorganizations and conflicts,
resending, rescans at load, calls from several threads. Core's functional tests are W8's.

## 6. W7b: the wallet RPCs that create no transaction

`signrawtransactionwithwallet`, `walletprocesspsbt`, `simulaterawtransaction`, `importprunedfunds`, `removeprunedfunds`,
`restorewallet`, `addhdkey`, `derivehdkey`, `exportwatchonlywallet`.

**What is where.** `rbw_wallet::rpc::sign`: the two that sign, and `findCoins` for the inputs of a transaction. `rpc::backup`:
`importprunedfunds`, `removeprunedfunds`, `restorewallet`. `rpc::wallet`: `simulaterawtransaction`, `addhdkey`, `derivehdkey`,
`exportwatchonlywallet`. `wallet::restore`: `RestoreWallet`. `wallet::export`: `core:src/wallet/export.cpp`.
`rbw_walletdb::rails::restore`: what `RestoreWallet` does with files. `rbw_rpc_util::merkleblock`: `CMerkleBlock`, which was in
`rbw-util`; both link it now.

**`restorewallet` across the crates.** The edge asks for a process with the purpose `restore` and the name, and hands the call
on. The launcher resolves the name (LA-202) and adds `restore_to`; the protocol is 7. A name it finds nothing wrong with is
`Folder` there too, whether or not there is a folder. The process looks at what Core looks at first (no name, no backup, a
file where the wallet would be), reaches the launcher's answer, copies the backup byte for byte, and loads the copy as it
loads any file another program wrote: header, audit on a copy (WF-170, WF-173), then SQLite. A sidecar of a wallet that was
at that path is removed before the copy, so the records are always audited. When the wallet cannot be loaded the file, its
journal, its sidecar, the copy of the audit and the folder that was made go; what was in the folder before stays.

**`exportwatchonlywallet`.** The wallet is made in memory, as Core's, with `Wallet::create_new` and a chain without blocks, and
written with `Database::backup`. Nothing of it can ask the node or stop what the first wallet is told.

**Where it differs from Core.**

1. The wallet process reads the backup of `restorewallet` and writes the files of `exportwatchonlywallet` and `backupwallet`
   through descriptors the launcher opened for it on the edge's word (SE-053, LA-205; LA-203 names that one parameter). A
   destination that is there and not a database, or that another process has locked, is refused before anything is written,
   with the warning Core's SQLite gives at its first step.
2. `restorewallet` says what is wrong with the name, or that the wallet is loading, before it copies (WF-007). Core copies
   first and takes the copy away. The order of the texts is the same.
3. The restored file is its owner's alone (0600), where Core's has the mode of the backup. A copy that is not whole is
   removed. A `wallet.dat-journal` without a `wallet.dat` is refused (WF-171), whatever `-rbwforcejournal` says. So is a
   restore when the copies that are kept of that wallet cannot be listed (WF-007).
4. An exception in Core's `RestoreWallet` leaves the status unset; its code here is -4. An error while something is removed
   is logged, and the caller gets the reason there is no wallet. Core throws it.
5. The name of a loaded wallet whose file is gone is -35 before anything is made. A name that is not UTF-8 is refused, as for
   `createwallet`.
6. `exportwatchonlywallet` makes a file of its own for its owner alone and follows no link. A failure removes that file and no
   other that has its name by then. A write into the wallet in memory that fails is the commit's error; Core looks at two of
   them. The locked coins are copied after the transactions: in Core a coin that is locked and was the input of an abandoned
   transaction is unlocked inside the transaction of the database, and the call never ends.
7. `addhdkey` and `derivehdkey` hold the wallet's lock from the check that it is unlocked on. Core lets go between.
8. `addhdkey` makes no key on `main`, and takes none (`spec/10` M1). `derivehdkey` finds none there.
9. Assertions and `CHECK_NONFATAL` are errors of ours: a PSBT that is complete and has no transaction, a position in a block that does
   not fit, a descriptor of the export that does not parse, an active one without a type, an `unused()` without its key.
10. A PSBT that cannot be written as base64 is what the stream throws in Core, with our text for the key.

**Tests.** `psbt_updater_test` of `psbt_wallet_tests.cpp`. From the functional tests: `wallet_signrawtransactionwithwallet.py`,
the part of `rpc_psbt.py` that is `walletprocesspsbt` and needs nothing that spends, `wallet_importprunedfunds.py`,
`wallet_simulaterawtx.py`, the restores of `wallet_backup.py`, `wallet_derivehdkey.py`, `test_addhdkey` of `wallet_hd.py`, and
`wallet_exported_watchonly.py` without its sends. `wallet_multiwallet.py` and `wallet_createwallet.py` call no
`restorewallet`. Our own: hostile and half files for `restorewallet` in `rbw-walletdb`, the messages in `rbw-ipc`, the call through
the edge, and through a launcher with its stand-in for the engine; a blank wallet of the main chain; that the wallet that
exports still hears of the chain, and that its file holds no key record.

**Not built.** `migratewallet`. The edge and launcher tests of `restorewallet` end at a
stand-in: the whole path, from a client to a file, is for the conformance runs of W8.

## 7. W7a (`rbw-wallet`: creating, sending and bumping)

Core's `coincontrol.cpp`, `fees.cpp`, `spend.cpp`, `feebumper.cpp`, the rest of `wallet.cpp` that they call, and the RPCs `listunspent`,
`sendtoaddress`, `sendmany`, `send`, `sendall`, `fundrawtransaction`, `walletcreatefundedpsbt`, `bumpfee`, `psbtbumpfee`.

**What is where.** `policy`: sizes, weights, dust, the numbers of Core's `policy.h`. `coincontrol`, `fees`. `spend::size`: what an input or
a whole transaction weighs when it is signed. `spend::coins`: `AvailableCoins`, `CoinsResult`, `FetchSelectedInputs`, `ListCoins`.
`spend::select`: groups, `SelectCoins` and what is below it; the algorithms are `rbw-coinselect`'s. `spend::create`:
`CreateTransaction`, `FundTransaction`, the lock time. `wallet::commit`: `CommitTransaction`, `TransactionChangeType`,
`ReserveDestination`. `mini_miner`: Core's `MiniMiner`, which a node has no call for. `feebumper`. `rpc::spend`: the RPCs, and
`rpc::coins` has `listunspent`. `rbw_walletd::node` answers the new questions of `Chain`; `NodeOptions` has what stock
rbitcoin cannot be asked: `-dustrelayfee`, `-limitancestorcount`, `-limitdescendantcount`.

**Random numbers** are of a `FastRandomContext` with a seed of `Host::random` for each transaction, and are used in Core's order.

**Locks.** One RPC holds the wallet from its coins to the commit. Core takes the lock piece by piece in `send`, `sendall` and
`walletcreatefundedpsbt`. The node is asked with the lock held, as in Core.

**A transaction that is committed is kept.** It is in the file before the node is asked. A node that does not answer is one
that did not take it: the line in the log is Core's, the result is the txid, and the wallet sends it again later.

**Where it differs from Core.**

1. Assertions and `STR_INTERNAL_BUG` are `WalletError::internal`, -1 with a text of ours. `at()` of a map that has no such
   element is Core's exception, -1 "map::at".
2. Outputs of the wallet are looked at in the order of their outpoints; Core's map has no order. Of two TRUC transactions with
   coins of the same value the one with the lower txid is taken. With the same random numbers the results are Core's but for this.
3. What is confirmed is not looked for in the mempool when coins are grouped, and no bump fee is asked for no coin.
4. `AvailableCoins` without a coin control cannot look at versions: an internal error. Core dereferences.
5. `CreateRecipients(ParseOutputs(…), InterpretSubtractFeeFromOutputInstructions(…))`: the last argument is evaluated first, as GCC
   does it. It decides which of two errors is said.
6. The second selection with `-maxapsfee`: an error of the wallet or the node ends the call. Core ignores what it gets as a
   result, which are the refusals.
7. `fund_transaction` asks the node for the coins of inputs that are not the wallet's, and for no others.
8. Private keys in `solving_data` are in memory for the dummy signatures, as in Core, and go with the call.
9. `TransactionCanBeBumped` is the GUI's and not ported. A node that is away while `bumpfee` marks the old transaction counts
   as "not marked", with Core's error text. In the weight of an input a Taproot signature adds nothing (Core asserts).

**Where stock rbitcoin gives something else.**

1. *The mini miner* is made of several answers (entries, spenders, clusters). What leaves the mempool between two of them needs
   no fee. The limit of 500 transactions is Core's.
2. *Cluster limits* (`checkChainLimits`): from `getmempoolcluster` and the entries, in virtual bytes. Core adds up weights, so a
   cluster within a few virtual bytes of the limit can be refused here and not there.
3. *Estimates* are the node's dialect (WT-500). A target outside 1 to 1008 has none. So `GetDiscardRate` asks for 1008.
4. *`mempoolMinFee`*: the node says the greater one of it and the relay fee. While that is the relay fee it counts as zero.
5. `-dustrelayfee`, `-limitancestorcount` and `-limitdescendantcount` are read from the options of the process (WT-470).

**Tests.** Core's `spend_tests`, the wallet's part of `coinselector_tests`, `group_outputs_tests`, `feebumper_tests`, the cases `ListCoins`,
`wallet_disableprivkeys` and `BasicOutputTypesTest` of `wallet_tests`, the cases of `miniminer_tests` that ask for bump fees. Differences:
`SelectCoins_test` has 5 rounds, not 100; `check_max_selection_weight` has inputs of given sizes, not 5000 addresses; `ListCoins` has an
estimate of 1 sat/vB where Core's wallet of the test allows a fallback fee of zero. From the functional tests, with their
lines: `wallet_basic`, `wallet_send`, `wallet_sendall`, `wallet_sendmany`, `wallet_fundrawtransaction`, `wallet_bumpfee`,
`wallet_create_tx`, `wallet_fallbackfee`, `wallet_change_address`, `wallet_spend_unconfirmed`, `wallet_v3_txs`. They are against a chain
that is played: it has a mempool with replacements and clusters, and checks no script.

**Not built when written.** External signers (`send` and `bumpfee` with them): built since, section 8. The functional
tests themselves have not been run.

## 8. The external signer

`-signer`: `enumeratesigners`, `walletdisplayaddress`, `createwallet` with `external_signer`, and signing with such a wallet in `send`,
`sendall`, `sendtoaddress`, `bumpfee`, `walletprocesspsbt` and the rest of what signs.

**What is where.** `spec/03a` §8.3 has the table. `rbw-signerlink` is new: the four calls and their replies as bytes, and the client of the link.
`rbw-launcher-core`'s `signer.rs` is the runner, `exec.rs` starts the program. `rbw-rpc-util`'s `external_signer.rs` is `ExternalSigner`
after the run, for `rbw-util` (`enumeratesigners`) and for `rbw-wallet` (`wallet/signer.rs`: creation, signing, `walletdisplayaddress`).
`rbw-walletproc` and `rbw-util` take the link as their third. The control protocol is 8.

**What was settled.**

1. The calls have a socket pair of their own, launcher to asker, made only with `-signer` (`06` SE-011, `07` LA-121). A frame of the control
   channel from a child is 256 KiB at most, a PSBT is megabytes, and a person may take minutes to press a button.
2. A request is one of four, with a fingerprint and what the call is about. It has no command and no chain: the launcher makes the
   command line. The launcher reads nothing of what the signer writes but where the first line ends. Who asked parses it.
3. The command is in some of Core's error texts. The launcher puts the texts of a failed run together. Those of `Enumerate` are
   made by who parses, so the reply to `enumerate` carries the command, and nothing else does: no configuration has it.
4. `enumeratesigners` is `rbw-util`'s, owner `gapfill` in the overlay where it was `wallet`: it needs no wallet, it works with
   `-disablewallet`, and what it parses is untrusted. It is always listed, so the profile `zmq-rpc` of the conformance run declares the external
   signer too.
5. There is no time limit, as in Core. LA-128 says what ends a call: the signer, the end of its asker, or the stop, after 30 s of grace.

**Where it differs from Core.**

1. A PSBT that comes back must be of the transaction that was sent (SE-033). Core's own `wallet_signer.py` depends on there being no
   such check: its signer returns a transaction of another wallet, and the test asserts that the send is complete. So the conformance launcher turns
   the check off (CM-022). `rbw-walletd` has no conformance build: the switch is a field of its configuration, and the product's launcher always says no.
2. A process that asks has one call at a time, and the next waits: two `enumeratesigners`, or two calls of one wallet, which Core's
   `cs_wallet` mostly keeps apart as well. Different wallets ask at once, as in Core.
3. The program has a process group of its own, the default action of SIGPIPE, and no descriptor but the three pipes (LA-126). Its standard input is closed
   after the request, and at once when there is none.
4. Bounds: 128 MiB of standard output, 16 MiB of standard error, 64 MiB for a PSBT that is sent, 128 KiB for a descriptor, 100000
   commas and opening brackets in a reply, 1 MiB of each text of the signer's in an error. Core has none. What is over them fails with a text of
   ours (`External signer wrote too much`, `The request to the external signer is too large`) or, for a reply's parts, Core's `Unable to parse JSON: `.
5. While the launcher stops a call goes on for 30 s and then fails with `External signer call ended because of shutdown`. Core's stop waits for ever. A
   program that does not heed SIGTERM is left.
6. `execve failed: ` is what every failure to start the program says, one to make its pipes among them, where Core has a text for each. A script without `#!` is not started: Core's
   `execvp` gives it to `/bin/sh`.
7. The log says `Failed to sign: ` and one of five fixed reasons. Core's line has the fingerprint, the PSBT and the signer's words (SE-001).
8. Where Core dereferences a null provider (`DisplayAddress`) the answer is an internal error.
9. A descriptor of the signer's that is not UTF-8 is refused with `Invalid descriptor`, with no reason in the parentheses.
10. A link that is gone is -1 with `The external signer cannot be reached`.

**As in Core, and worth knowing.** The wallet's lock is held while the signer works. Every descriptor manager of the wallet asks the signer again while an
input is unsigned: four runs for a transaction it does not sign. A descriptor imported into the wallet is an ordinary one until the wallet is loaded again.
`exportwatchonlywallet` of such a wallet keeps the flag and asks the signer for descriptors.

**Tests.** `rbw-signerlink`: frames cut at every byte, lengths and fields that are too long, descriptors with control characters.
`rbw-launcher-core`: the split, every argument vector, a reply without a newline, of megabytes, without end, of no UTF-8, exit codes and signals, a program that
closes its pipes and goes on, one that never reads its input, two askers, an asker that goes away, the stop.
`rbw-rpc-util`: replies that are no JSON, deeply nested, of the wrong type, of many parts, of another transaction. `rbw-util`:
`enumeratesigners`, and the process with its third link. `rbw-wallet`: what `wallet_signer.py` does, against a signer that is played, and hostile replies. The launcher's
spawn tests: the real edge and `rbw-util` with a script as the signer, and a signer that never ends while the launcher stops.

**Not built.** `rbw-signer` (SE-021). Nothing was tried with a real device or with HWI. `migratewallet`.

## 9. M4: `migratewallet` (partly built)

The reading of a legacy wallet and the descriptors its migration makes. Nothing of this has run: no unit test, no
functional test, no harness fetch. Everything was linted with clippy `-D warnings`.

**What is where.**

- `rbw-bdb` (new) reads a Berkeley DB wallet file as `core:src/wallet/migrate.cpp` does, without the BDB library and
  without SQLite, and never writes it. It gives the records as a map in which the first of two equal keys wins,
  as Core's `emplace`. Its `writer` feature makes files for the tests.
- `rbw-spkm` `legacy`:
  - `load` is `LoadLegacyWalletRecords` over those records, with Core's order, results, texts and summary line.
  - `LegacyData` is `LegacyDataSPKM`: the key and script lookups, `IsMine`, `CanProvide`, the output script sets,
    and the decryption check.
  - `migrate_to_descriptor` is `MigrateToDescriptor` without writing. It gives a `MigrationPlan`: for the main wallet,
    each descriptor with its keys, creation time and range end; the texts for the watchonly and the solvables
    wallets; and the master key. The engine is to make the managers from it with a keypool of 0.
- `conformance/pins.toml` pins Core's eleven previous releases, with the hashes of `test/get_previous_releases.py`.
  `fetch.py --previous-releases` fetches them. `lab_gate.sh` asks for them when a test it runs needs them.

**Where it differs from Core.** Each difference refuses a file that Core reads, or ends where Core asserts:

1. `05` WF-180: bounds on the BDB file. Core 32.1 never ends on an overflow page that points at itself and holds no
   data. Its time grows exponentially with the depth of internal pages that share children. It keeps a copy of
   an overflow chain for each record that points at it. The texts of the bounds are ours: `BTree page has a
   record outside the page`, `Overflow page has data outside the page`, `Overflow records read more pages than
   the database has`, `Records are larger than the database file`.
2. WF-181: a `key` record whose private key does not give its public key is refused, even when its hash is right.
   A wallet with both `key` and `ckey` records is `CORRUPT`, with a text of ours: Core asserts.
3. WF-182: an HD chain whose counter is above the number of the wallet's keys is refused. Core derives that many
   keys, up to 2^31.
4. Where Core asserts in `MigrateToDescriptor`, the plan is an error with a text of ours. An inferred descriptor
   that does not give back its own script is refused: Core loops forever there.
5. Core's descriptors come out in the order of a salted hash set. Ours are in the order of the scripts' bytes.
6. A watched script's creation time is a `u64` here, as Core reads it. Core then stores it in an `int64_t`.

**The process side: proposed, not built.** These are the owner's decisions.

1. The edge applies Core's name check and reads `load_wallet`. It never reads the passphrase (`06` SE-010). A
   loaded wallet's name gives Core's `-4 Error: This wallet is already a descriptor wallet`.
2. The launcher resolves the name, and also `<prefix>_watchonly` and `<prefix>_solvables`. The prefix is the name,
   or `default_wallet` for the default wallet. The names go in a new optional field, `WalletConfig.migrate`. The
   launcher still sees no parameter of the call (`07` LA-203).
3. The process is `WalletPurpose::Migrate`. It reads the BDB file, writes up to three SQLite wallets and a backup,
   and ends. The edge then loads the wallets with its own `loadwallet` calls.
4. A new message from the process to the launcher, `wallet_setting {wallet, load_on_startup}`, is allowed only for
   the names of that migration. `PROTOCOL_VERSION` becomes 9.
5. Known gaps:
   - The wallet is opened twice: once to migrate, once to load.
   - Core rolls back when the load after the migration fails. This design does not.
   - The process needs write access to three wallet folders and to the backup's folder. `06` SE-014 gives a process
     one folder.

**The three tests and v2-only P2P.** The gate passes `--v2transport`, so every node from 26.0 on speaks v2.

- `wallet_ancient_migration.py`: no P2P. Blocks of Core 0.14.3 reach our node by `submitblock`. It needs our load
  of a migrated wallet to log no `Rescanning`.
- `wallet_migration.py`: one peer, Core 28.2, over v2. Its last case restarts our node with `-fastprune -prune=1`
  and calls `pruneblockchain`, which the node does not have (`02`: `node-absent`). That case cannot pass as long as
  the node lacks it. `test_loading_failure_after_migration` needs the rollback after a failed load, which item 5
  above leaves out.
- `wallet_backwards_compatibility.py`: the nodes form a chain, and ours meet only each other and Core 31.1, both
  over v2. The v1-only releases meet Core nodes only. It also needs:
  - Core's startup warning for a legacy wallet;
  - `-18` for `restorewallet` of a legacy backup;
  - old releases reading our SQLite files;
  - the "Wallet corrupted" of 31.0 and 31.1 on miniscript.

**Tests.** Written, not run:

- `rbw-bdb`: every Core refusal, both byte orders, page sizes 512, 4096 and 65536, a roundtrip through the writer,
  every truncation and single-byte change of a small file, loops, shared pages, deleted records and duplicate keys.
- `rbw-spkm` `legacy_tests`:
  - the key checks;
  - encrypted keys, mixed with plain ones;
  - inactive HD chains and their path errors;
  - watched scripts;
  - `wkey`, `defaultkey`, and an exception that ends the load;
  - the summary line;
  - single-key, watch-only and locked plans.

**Not built.** The migration's writes:

- the records of the three wallets;
- the address book, transactions, labels, flags, locked coins and `avoid_reuse`;
- the backup and its name;
- the rollback, and the RPC result.

Also not built: the process side above and the ported functional tests. (The fuzz target is there since 2026-12-29:
`fuzz/`, target `bdb`.) There is no test of an HD plan against Core's own descriptors.
