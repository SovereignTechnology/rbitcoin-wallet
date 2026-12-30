# 04a. The Core wallet's chain contract, mapped onto rbitcoin

Status: draft. Pins: Bitcoin Core v32.1 (tag commit `f0de87f04062`) and rbitcoin v0.10.5 (`05e86055e`).
Core's wallet talks to its node only through `interfaces::Chain` and the `Chain::Notifications` callbacks
(core:src/interfaces/chain.h:116-395). rbw-walletd runs in another process beside a stock rbitcoin node, so every
method and every callback has to be answered from rbitcoin's JSON-RPC, REST, Esplora or Electrum surface, or by rbw
itself. This file states what each one means in Core and where rbw gets it. Wallet semantics built on top (states,
balances, creation, fees) are in `03b-transactions-coins-fees.md`.

## 0. Conventions

- `core:<path>:<line>` is Core v32.1 source; `rbitcoin:<path>:<line>` is rbitcoin at `upstream/master`.
- Requirement ids `CC-NNN`; MUST / SHOULD / MAY in the RFC 2119 sense.
- "Verified by": a Core functional test that exists at the tag, a Core unit test file, `probe:<name>` (listed in
  "Facts to confirm"), or `differential` (same inputs to real Core 32.1 and to rbw, records and RPC output compared).
- "The follower" is rbw-walletd's chain follower; "the barrier" is the sync barrier of section 3; "the edge" is
  rbw-edge (plan, architecture).
- rbitcoin RPC reaches rbw over the unix socket or TCP with Bearer auth (rbitcoin:docs/rpc.md:56-59, 68-70). The
  node serves at most 16 HTTP RPC calls in flight and answers HTTP 503 when full (rbitcoin:docs/rpc.md:64).

**CC-001** MUST. rbw keeps its node calls inside rbitcoin's 16-slot work queue: at most 4 in flight, one connection
reserved for barrier calls (plan, sync barrier). An HTTP 503 `Work queue depth exceeded` is retried with backoff and
never surfaces as a wallet error. Verified by: `differential` under load (16 concurrent clients on the node).

## 1. `interfaces::Chain` methods

Callers are the wallet sites that use each method at 32.1. "rbw" in the last column means rbw computes the answer
itself.

| Method (chain.h line) | Wallet callers | rbitcoin source | Rule |
|---|---|---|---|
| `getHeight` (124) | AttachChain, wallet creation | `getblockcount` (rbitcoin:docs/rpc.md:167) | CC-101 |
| `getBlockHash` (127) | AttachChain, wallet creation | `getblockhash` (rbitcoin:docs/rpc.md:167) | CC-101 |
| `haveBlockOnDisk` (131) | core:src/wallet/wallet.cpp:3302 | `getblockchaininfo.pruned`, `pruneheight` (rbitcoin:docs/rpc.md:167-168) | CC-105 |
| `findLocatorFork` (136) | core:src/wallet/wallet.cpp:3268 | `getblockheader` per locator hash (`confirmations: -1` off the active chain, rbitcoin:docs/rpc.md:168) | CC-104 |
| `hasBlockFilterIndex` (139) | core:src/wallet/wallet.cpp:1912 | `getindexinfo` lists `basic block filter index` under `--block-filter-index` (rbitcoin:docs/rpc.md:199) | CC-106 |
| `blockFilterMatchesAny` (143) | core:src/wallet/wallet.cpp:351 | `getblockfilter <hash> basic` (rbitcoin:docs/rpc.md:197); match computed by rbw | CC-106 |
| `findBlock` (147) | core:src/wallet/spend.cpp:987; core:src/wallet/wallet.cpp:1872, 1963, 1972, 2864, 4625; core:src/wallet/rpc/backup.cpp:400; core:src/wallet/interfaces.cpp:345; core:src/wallet/transaction.cpp:40; core:src/wallet/rpc/transactions.cpp:34, 663 | `getblockheader`, `getblock` (rbitcoin:docs/rpc.md:168); `maxTime` by rbw | CC-102 |
| `findFirstBlockWithTimeAndHeight` (153) | core:src/wallet/wallet.cpp:1864, 3288 | rbw (header time table) | CC-103 |
| `findAncestorByHeight` (157) | core:src/wallet/wallet.cpp:1920; core:src/wallet/rpc/transactions.cpp:680, 925 | `getblockhash` on the active chain, else `previousblockhash` walk | CC-102 |
| `findAncestorByHash` (161) | core:src/wallet/rpc/backup.cpp:73 | header walk | CC-102 |
| `findCommonAncestor` (167) | core:src/wallet/rpc/transactions.cpp:627 | header walk | CC-102 |
| `findCoins` (176) | core:src/wallet/spend.cpp:1518; core:src/wallet/feebumper.cpp:196; core:src/wallet/rpc/spend.cpp:921; core:src/wallet/rpc/wallet.cpp:549 | `gettxout` with `include_mempool=false`, `getrawtransaction` for mempool parents | CC-107 |
| none: rbw's `find_transactions` | the fast rescan's match set (`04` CS-042 rule 4); the value and script of an input the wallet has no record of, where Core takes `findCoins`'s (`03b` WT-411, WT-608) | `getrawtransaction` verbosity 0, in batches; the txid of each answer is checked | `04` CS-042, `03b` WT-608 |
| `guessVerificationProgress` (180) | scan progress, core:src/wallet/wallet.cpp:1900-2048 | none per block | CC-108 |
| `hasBlocks` (185) | core:src/wallet/rpc/transactions.cpp:915 | `pruneheight` | CC-105 |
| `isRBFOptIn` (188) | core:src/wallet/rpc/transactions.cpp:62 | `getmempoolentry.bip125-replaceable` (rbitcoin:docs/rpc.md:177) | CC-109 |
| `isInMempool` (191) | core:src/wallet/wallet.cpp:154 | `getmempoolentry` (absent is an error) | CC-110 |
| `hasDescendantsInMempool` (194) | core:src/wallet/feebumper.cpp:32 | `getmempooldescendants` (exclusive walk, rbitcoin:docs/rpc.md:192) | CC-110 |
| `broadcastTransaction` (205) | core:src/wallet/wallet.cpp:2088 | `sendrawtransaction` (rbitcoin:docs/rpc.md:183) | CC-111 |
| `getTransactionAncestry` (211) | core:src/wallet/spend.cpp:405, 582, 639; core:src/wallet/rpc/coins.cpp:669 | `getmempoolentry` ancestor fields; `getmempoolcluster.txcount` | CC-112 |
| `calculateIndividualBumpFees` (240) | core:src/wallet/spend.cpp:270, 512 | rbw from `getmempoolancestors`/`getmempooldescendants` verbose | CC-113 |
| `calculateCombinedBumpFee` (248) | core:src/wallet/feebumper.cpp:84; core:src/wallet/spend.cpp:794; core:src/wallet/rpc/spend.cpp:1519 | as above | CC-113 |
| `getPackageLimits` (253) | core:src/wallet/spend.cpp:878 | none | CC-114 |
| `checkChainLimits` (256) | core:src/wallet/spend.cpp:1426 | `getmempoolcluster` of unconfirmed parents | CC-114 |
| `getFeeRateEstimate` (259) | core:src/wallet/fees.cpp:61, 93 | `estimatesmartfee` | 03b WT-502 |
| `maximumFeeEstimationTargetBlocks` (262) | core:src/wallet/fees.cpp:92; core:src/wallet/rpc/spend.cpp:238 | constant 1008 (rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1126-1130) | 03b WT-503 |
| `mempoolMinFee` (265) | core:src/wallet/fees.cpp:77; core:src/wallet/feebumper.cpp:68 | `getmempoolinfo.mempoolminfee` | 03b 4.8 |
| `relayMinFee` (268) | core:src/wallet/fees.cpp:29; core:src/wallet/spend.cpp:1168; core:src/wallet/wallet.cpp:3095, 3113; core:src/wallet/rpc/spend.cpp:1453 | `getmempoolinfo.minrelaytxfee` | 03b 4.8 |
| `relayIncrementalFee` (271) | core:src/wallet/feebumper.cpp:91, 136 | `getmempoolinfo.incrementalrelayfee` | 03b 4.8 |
| `relayDustFee` (274) | core:src/wallet/fees.cpp:98; core:src/wallet/spend.cpp:1093, 1379; core:src/wallet/rpc/spend.cpp:1566, 1571 | none (node has no dust rule) | 03b WT-470 |
| `havePruned` (277) | core:src/wallet/wallet.cpp:3300, 3316; core:src/wallet/rpc/backup.cpp:452; core:src/wallet/rpc/transactions.cpp:916 | `getblockchaininfo.pruned` | CC-105 |
| `getPruneHeight` (280) | core:src/wallet/rpc/transactions.cpp:916 | `getblockchaininfo.pruneheight` | CC-105 |
| `isReadyToBroadcast` (283) | core:src/wallet/wallet.cpp:2111 | node serving and not IBD | CC-115 |
| `isInitialBlockDownload` (286) | core:src/wallet/spend.cpp:982 | `getblockchaininfo.initialblockdownload` | CC-115 |
| `shutdownRequested` (289) | scan loop | rbw's own shutdown flag | CC-116 |
| `initMessage` / `initWarning` / `initError` (292-298) | core:src/wallet/load.cpp:40-162; core:src/wallet/wallet.cpp:295, 428, 3328 | rbw (edge warmup text, launcher log) | CC-401 |
| `showProgress` (301) | none (the wallet uses its own signal) | not needed | none |
| `handleNotifications` (331) | core:src/wallet/wallet.cpp:3259 | the follower | section 2 |
| `waitForNotificationsIfTipChanged` (335) | core:src/wallet/wallet.cpp:1658 | the barrier | section 3 |
| `waitForNotifications` (338) | core:src/wallet/wallet.cpp:4670 | the barrier, full form | section 3 |
| `handleRpc` (342) | core:src/wallet/interfaces.cpp:554 | the edge | plan T0 |
| `rpcEnableDeprecated` (345) | core:src/wallet/rpc/backup.cpp:115 (`removeprunedfunds`); core:src/wallet/rpc/transactions.cpp:59 (`bip125`) | rbw's own `-deprecatedrpc` and the profile | CC-117 |
| `getSetting` / `getSettingsList` (348-351) | core:src/wallet/load.cpp:81, 123 | rbw-launcher config | CC-118 |
| `getRwSetting`, `updateRwSetting`, `overwriteRwSetting`, `deleteRwSettings` (354-375) | core:src/wallet/wallet.cpp:109, 131; core:src/wallet/load.cpp:74 | rbw's own `settings.json` | CC-118 |
| `requestMempoolTransactions` (385) | core:src/wallet/wallet.cpp:2035, 3369 | `getrawmempool false true` + `getrawtransaction` | section 6 |
| `hasAssumedValidChain` (390) | core:src/wallet/wallet.cpp:3300; core:src/wallet/rpc/transactions.cpp:919; core:src/wallet/rpc/backup.cpp:456 | none: `loadtxoutset` is not in rbitcoin's method table (rbitcoin:docs/rpc.md:160-206) | CC-119 |

**CC-101** MUST. Wallet state never uses the node tip directly: depth, `lastprocessedblock` and anti-fee-sniping
use the wallet's own last processed block (core:src/wallet/wallet.cpp:3378-3390). `getblockcount` /
`getbestblockhash` are read only by the follower and the barrier. rbitcoin's `getblockcount` and
`getbestblockhash` wait for the in-flight tip accept (rbitcoin:docs/rpc.md:167). Verified by:
`test/functional/wallet_balance.py` (`lastprocessedblock`).

**CC-102** MUST. `findBlock` and the ancestor methods return Core's `FoundBlock` fields
(core:src/interfaces/chain.h:51-67; filled by core:src/node/interfaces.cpp:448-466): `hash`; `height`; `time`;
`maxTime` = maximum header time over the block and all ancestors; `mtpTime` = median time past (`mediantime`);
`inActiveChain` (rbitcoin `getblockheader.confirmations >= 0`; a stored header off the active chain reports -1,
rbitcoin:docs/rpc.md:168); `locator`; `nextBlock` (`nextblockhash`); `data` (`getblock <hash> 0`, decoded). An
unknown hash is "not found" (rbitcoin `-5`). The ancestor methods (core:src/node/interfaces.cpp:613-645) use
`getblockhash` for a block on the active chain and a `previousblockhash` walk otherwise; `findAncestorByHash`
returns not-found when the hash is not an ancestor. Verified by: `test/functional/wallet_listsinceblock.py`,
`test/functional/wallet_reorgsrestore.py`, `test/functional/wallet_transactiontime_rescan.py`.

**CC-103** MUST. rbw keeps a persisted table of active-chain header times and running max times, extended by the
follower and cut back on reorg, because rbitcoin's RPC has no max-time field. `findFirstBlockWithTimeAndHeight`
returns the earliest active block with max time >= `min_time` and height >= `min_height`
(`FindEarliestAtLeast`, core:src/node/interfaces.cpp:607-612), by binary search over that table. As built, the table is
`rbw-chain`'s (`04` CS-086), one for all wallets, in memory (36 bytes a block), and read from the node in batches when
somebody asks; it is not persisted yet. Verified by:
`test/functional/wallet_transactiontime_rescan.py`, `test/functional/wallet_importdescriptors.py`.

**CC-104** MUST. `findLocatorFork` returns the height of the first locator hash that is on the active chain, or none
(core:src/node/interfaces.cpp:580-587). Verified by: `test/functional/wallet_reorgsrestore.py`.

**CC-105** MUST. Block availability. The node's `pruneheight` is the last height whose body it dropped, and is there
once it dropped one (rbitcoin:crates/rbitcoin-query/src/lib.rs:1624-1714;
rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:110-112). Core's function `GetPruneHeight` means the same block
(core:src/rpc/blockchain.cpp:923-946), and Core's `getblockchaininfo` shows one more, the first that is left (`:1430`,
`:1485`). So `getPruneHeight` is the node's `pruneheight`; `havePruned` is that there is one, as Core's flag is set when
the first file is pruned and not when pruning is on (core:src/node/interfaces.cpp:771-780);
`haveBlockOnDisk(h)` and `hasBlocks(hash, min, max)` are true exactly when every height in the range is above it
(core:src/node/interfaces.cpp:574-579, 652-670). `rbw-chain` hands on the first height that is left. A client sees
the node's number (`11` U21): a rescan that begins there is refused with Core's text, and one that begins one higher
is not. Under `--prune-seqsigwit`, `getblock` verbosity 0 and 2 fail at `pruneheight` and below with `-1` "Block not
available (pruned data)" (rbitcoin:docs/rpc.md:168), and a block that cannot be read is treated as Core treats a pruned
block. Verified by: `test/functional/feature_pruning.py`; `rbw-walletd` `a_pruned_node_and_one_that_is_not_ready`,
`a_young_wallet_on_a_pruned_node`; `rbw-chain` `chain_info_is_asked_for_each_time`.

**CC-106** MUST. Fast rescan: `hasBlockFilterIndex(BASIC)` is true when rbitcoin's `getindexinfo` lists `basic block
filter index` (rbitcoin:docs/rpc.md:199). `blockFilterMatchesAny` fetches `getblockfilter <hash> basic` and matches
the wallet's element set with BIP158 GCS parameters (core:src/node/interfaces.cpp:592-601). Every refusal from
rbitcoin (unsealed gap, stale branch deeper than 10,000 blocks, not connected, index off,
rbitcoin:docs/rpc.md:197) is "no answer" (`std::nullopt`), which makes the scan fetch the block, as Core does when
its filter is missing (core:src/wallet/wallet.cpp:318-371, 1900-2048). Verified by:
`test/functional/wallet_fast_rescan.py`.

**CC-107** MUST. `findCoins` returns Core's view: the UTXO set overlaid with mempool outputs, where a coin spent by
a mempool transaction is still returned (core:src/node/coin.cpp:12-26; core:src/txmempool.cpp:790-811). rbitcoin's
`gettxout` with the default `include_mempool=true` returns null for a confirmed output spent in the mempool and for a
mempool output spent by another mempool transaction (rbitcoin:docs/rpc.md:198). rbw therefore: (1) if the outpoint's
txid is in the node mempool, takes the output from `getrawtransaction` at mempool height; (2) otherwise asks
`gettxout <txid> <n> false`; (3) null means not found. Core waits for its lock while a block is being connected and
never fails here; the node waits 5 s and then answers -1 `chain view moved`, or `spend annotations pending`
(rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1556-1594; rbitcoin:crates/rbitcoin-net/src/tx_relay.rs:1859-1861), so
rbw asks again on these two texts for up to 60 s. Verified by: `test/functional/wallet_simulaterawtx.py`,
`test/functional/wallet_fundrawtransaction.py`, `test/functional/wallet_signrawtransactionwithwallet.py`; `fake-node`.

**CC-108** SHOULD. `guessVerificationProgress` per block has no rbitcoin source (`verificationprogress` is tip-level,
`blocks / headers`, rbitcoin:docs/rpc.md:167). Scan progress in `getwalletinfo.scanning.progress` is the height
fraction `(h - start) / (stop - start)` clamped to `[0, 1]`. This is a recorded deviation in value, not in shape.
Verified by: `differential` (shape only), `test/functional/wallet_importdescriptors.py`.

**CC-109** MUST. `isRBFOptIn` (core:src/policy/rbf.cpp:24-49): REPLACEABLE if the transaction itself signals;
UNKNOWN if it is not in the node mempool; otherwise REPLACEABLE if any in-mempool ancestor signals, else FINAL.
rbw checks the transaction's own sequences, then reads `getmempoolentry`: absent is UNKNOWN; `bip125-replaceable`
true or false maps to REPLACEABLE or FINAL (rbitcoin computes it from the tx and its in-mempool ancestors,
rbitcoin:docs/rpc.md:177). Verified by: `test/functional/wallet_deprecated_rbf.py`.

**CC-110** MUST. `isInMempool` is `getmempoolentry` succeeding (core:src/node/interfaces.cpp:677-681).
`hasDescendantsInMempool` is a non-empty `getmempooldescendants` (core:src/node/interfaces.cpp:682-686). Both are
read at the time of the call, never from cache. Verified by: `test/functional/wallet_bumpfee.py`,
`test/functional/wallet_abandonconflict.py`.

**CC-111** MUST. `broadcastTransaction` is `sendrawtransaction`; maximum fee handling is 03b WT-703. Outcomes map to
Core's (core:src/node/transaction.cpp:32-140): a txid result is success, including a transaction already in the
mempool (rbitcoin returns the txid, rbitcoin:docs/rpc.md:183); `-27` "Transaction outputs already in utxo set" is
ALREADY_IN_UTXO_SET; any other error is a failure carrying the node's message. Core's wallet path does not wait for
the validation queue (`wait_callback=false`, core:src/node/interfaces.cpp:687-697); rbw records its own submission
in the wallet before returning, as the plan's "own submissions are exact" requires. Verified by:
`test/functional/wallet_basic.py`, `test/functional/wallet_resendwallettransactions.py`.

**CC-112** MUST. `getTransactionAncestry` returns ancestor count, ancestor size, ancestor fees with fee deltas, and
the size of the transaction's cluster, all zero when the transaction is not in the mempool
(core:src/node/interfaces.cpp:698-703; core:src/txmempool.cpp:991-1002). From rbitcoin: `ancestorcount`,
`ancestorsize` and `fees.ancestor` of `getmempoolentry` (rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:195-197;
rbitcoin:docs/rpc.md:177) and `txcount` of `getmempoolcluster`
(rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1504-1506). Verified by:
`test/functional/wallet_basic.py` (`listunspent` ancestor fields), `differential`.

**CC-113** MUST. Bump fees follow Core's `MiniMiner` (core:src/node/interfaces.cpp:705-723) computed by rbw over the
mempool subgraph of the outpoints' unconfirmed ancestors and their descendants, read with verbose
`getmempoolancestors` / `getmempooldescendants` (rbitcoin:docs/rpc.md:192), using modified fees and the sigop-adjusted
vsize rbitcoin reports (rbitcoin:docs/rpc.md:177). With no mempool the result is 0 per outpoint, as Core. Verified
by: `src/test/miniminer_tests.cpp`, `test/functional/wallet_spend_unconfirmed.py`.

**CC-114** MUST. `getPackageLimits` returns 25 / 25 or the launcher's mapped values (03b WT-421); `checkChainLimits`
is 03b WT-471. Verified by: `test/functional/wallet_basic.py`.

**CC-115** MUST. `isInitialBlockDownload` is `getblockchaininfo.initialblockdownload`, which rbitcoin defines as
relay-inhibited by `--min-chain-work` and `--max-tip-age` (rbitcoin:docs/rpc.md:167;
rbitcoin:docs/operator/operations.md:145). `isReadyToBroadcast` is "node serving RPC and not IBD"
(core:src/node/interfaces.cpp:781). Uses: anti-fee-sniping and rebroadcast (03b WT-441, WT-705). Verified by:
`test/functional/wallet_create_tx.py`, `test/functional/wallet_resendwallettransactions.py`.

**CC-116** MUST. A wallet shutdown request stops a running scan with USER_ABORT semantics, as Core's shutdown check
does (core:src/wallet/wallet.cpp:1900-2048). Verified by: `differential`.

**CC-117** MUST. `rpcEnableDeprecated(name)` is true when rbw was started with `-deprecatedrpc=<name>`, and for
`bip125` also when the listener's profile is Compat (03b WT-302). It is never true for `removeprunedfunds` by
profile alone (03b WT-345). Verified by: `test/functional/rpc_deprecated.py`,
`test/functional/wallet_deprecated_rbf.py`.

**CC-118** MUST. Settings: `-wallet` and the `wallet` read-write setting (load on startup) live in rbw's own
datadir `settings.json`, with Core's update and delete semantics (core:src/node/interfaces.cpp:812-857). The node's
config is never edited. Verified by: `test/functional/wallet_startup.py`.

**CC-119** MUST. `hasAssumedValidChain` is false: rbitcoin's documented methods have no snapshot load. The
assumeutxo error branches of AttachChain and `rescanblockchain` are unreachable on rbitcoin, and
`test/functional/wallet_assumeutxo.py` is recorded as not applicable in the matrix. Verified by: `differential`
(attach on a pruned node yields only the prune texts).

## 2. Notifications

Core delivers six callbacks on a background queue (core:src/interfaces/chain.h:304-314). CWallet handles five and
does not override `chainStateFlushed` (core:src/wallet/wallet.h:638-660).

| Callback | Core handler | rbw source of the event |
|---|---|---|
| `blockConnected(role, BlockInfo)` | core:src/wallet/wallet.cpp:1570-1597 | the follower: next block by hash, parent checked |
| `blockDisconnected(BlockInfo)` | core:src/wallet/wallet.cpp:1599-1644 | the follower: processed block no longer active |
| `transactionAddedToMempool(tx)` | core:src/wallet/wallet.cpp:1458-1499 | mempool diff (section 6) |
| `transactionRemovedFromMempool(tx, reason)` | core:src/wallet/wallet.cpp:1501-1568 | mempool diff plus reason (CC-206) |
| `updatedBlockTip()` | core:src/wallet/wallet.cpp:1646-1649 | after each processed tip change |
| `chainStateFlushed` | not overridden | none |

**CC-201** MUST. The follower walks the chain by hash, from the node's best block back to one the wallet has processed
(`04` §4.2), then for each block of that path, oldest first, fetches the full block
(`getblock <hash> 0`) and delivers `blockConnected` with Core's `BlockInfo` fields: hash, previous hash, height,
block data and `chain_time_max` (core:src/kernel/chain.h:20-33) from the CC-103 table. Every tip block is fetched in
full; filters are for historical rescans only (plan, chain sync). Tip signal: `waitforblockheight h+1` (a long-poll
that holds no work-queue slot, rbitcoin:docs/rpc.md:64, 203) plus a `getbestblockhash` check at each barrier and on a
short timer. Verified by: `test/functional/wallet_basic.py`, `test/functional/wallet_txn_doublespend.py`.

**CC-202** MUST. `blockConnected` behaves as Core's (core:src/wallet/wallet.cpp:1570-1597): skip historical
(background chainstate) blocks; record the block as last processed in memory first; if `chain_time_max` is older
than `birth_time - 2 x TIMESTAMP_WINDOW` (7200 s, core:src/chain.h:29, 37), process nothing else; otherwise sync each
transaction as Confirmed at its index and then treat it as removed from the mempool with reason BLOCK; write the
best block locator when a transaction changed or the height is a multiple of 144. rbw never writes a best block
past a height every descriptor has been scanned to (plan, file safety rails). Verified by:
`test/functional/wallet_basic.py`, `test/functional/wallet_importdescriptors.py`.

**CC-203** MUST. `blockDisconnected` (core:src/wallet/wallet.cpp:1599-1644) syncs every transaction of the block as
Inactive, abandoned only for the coinbase (index 0); returns to Inactive every transaction block-conflicted at a
height at or above the disconnected height, with its descendants; then sets the last processed block to the parent.
Core reads them from the block's data. We take the wallet's transactions that are recorded as confirmed in that block or
as conflicted by it, so that no body is needed (`04` CS-023); the states must come out the same. Verified by: `test/functional/wallet_reorgsrestore.py`,
`test/functional/wallet_orphanedreward.py`, `test/functional/wallet_abandonconflict.py`.

**CC-204** MUST. `updatedBlockTip` sets `m_best_block_time` from the wallet's clock (section 7) once per processed
tip change (core:src/wallet/wallet.cpp:1646-1649). Verified by:
`test/functional/wallet_resendwallettransactions.py`.

**CC-205** MUST. Order of events. Core queues, for one tip change (core:src/validation.cpp:3199-3280, 3400-3432):
`blockDisconnected` for each disconnected block, tip first (validation.cpp:2996); during each connect, removals with
reason CONFLICT of mempool transactions that double-spend the block (validation.cpp:3082;
core:src/txmempool.cpp:388-419); then mempool re-admission of disconnected transactions
(`MaybeUpdateMempoolForReorg`, validation.cpp:3275), which queues `transactionAddedToMempool` and REORG removals
(core:src/txmempool.cpp:378); then `blockConnected` for each connected block (validation.cpp:3408); then
`updatedBlockTip` (validation.cpp:3432). Removals with reason BLOCK are not signalled (core:src/txmempool.cpp:269-275);
the wallet synthesizes them inside `blockConnected`. rbw delivers its events in the same order: disconnects; CONFLICT
removals of wallet-relevant transactions spent by the new blocks; adds of transactions the node mempool holds after
the change; other removals; connects; tip update. Verified by: `test/functional/wallet_listsinceblock.py`,
`test/functional/wallet_conflicts.py`, `probe:reorg-event-order`.

**CC-206** MUST. Removal reasons are Core's six (EXPIRY, SIZELIMIT, REORG, BLOCK, CONFLICT, REPLACED,
core:src/kernel/mempool_removal_reason.h:13-20). Only CONFLICT changes wallet behaviour beyond the common path: it
re-syncs the transaction as Inactive, which runs `-walletnotify` (core:src/wallet/wallet.cpp:1501-1568). rbw takes the
reason from Esplora `GET /mempool/removed` when `--esplora-listen` is on and the row is still held
(rbitcoin:COMPAT.md:312; rbitcoin:docs/operator/interfaces.md:235-262), using the `mempool_sequence` window procedure
there. Otherwise it derives it: a spender in a newly connected block is CONFLICT; the transaction itself in a newly
connected block is BLOCK; a spender in the mempool (`gettxspendingprevout`, rbitcoin:docs/rpc.md:195) is REPLACED;
anything else is EXPIRY (indistinguishable from SIZELIMIT and REORG for the wallet). Verified by:
`test/functional/wallet_conflicts.py`, `test/functional/feature_notifications.py`.

**CC-207** MUST. `transactionAddedToMempool` (core:src/wallet/wallet.cpp:1458-1499) syncs the transaction as
InMempool, refreshes its status, adds its txid to `mempool_conflicts` of every other wallet spender of its inputs and
their descendants, and handles TRUC sibling state. `transactionRemovedFromMempool` refreshes status from the node
(`isInMempool`, core:src/wallet/wallet.cpp:152-159), removes the txid from every `mempool_conflicts` set for every
reason, and clears TRUC state. Verified by: `test/functional/wallet_conflicts.py`,
`test/functional/wallet_v3_txs.py`.

**CC-208** MUST NOT. rbw does not depend on ZMQ, `-blocknotify` or any push from the node: rbitcoin has none
(rbitcoin:docs/wallets.md:240; plan, "Absent"). Electrum subscriptions MAY be used as an extra wake-up signal but
never as the source of truth. Verified by: `differential` with Electrum off.

## 3. Sync guarantees

Core's guarantee: a wallet RPC that reads chain-dependent state first calls `BlockUntilSyncedToCurrentChain`
(core:src/wallet/wallet.cpp:1651-1659), which returns at once when the wallet's last processed block is the active
tip, and otherwise drains the validation queue (core:src/node/interfaces.cpp:798-802). Separately,
`sendrawtransaction` and `submitpackage` drain the queue before replying (core:src/rpc/mempool.cpp:164-169,
1521-1526), so a transaction submitted through RPC is in the wallet before the next call. Block generation and
`invalidateblock` do not drain it (core:src/rpc/mining.cpp:168-203; core:src/rpc/blockchain.cpp:1753-1792); the next
wallet call's tip check covers them. The queue is limited to 10 pending callbacks during block processing
(core:src/validation.cpp:3323-3329).

RPCs that call `BlockUntilSyncedToCurrentChain` at 32.1: `importdescriptors` (backup.cpp:384), `backupwallet`
(582); `getreceivedbyaddress` (coins.cpp:112), `getreceivedbylabel` (154), `getbalance` (196), `lockunspent` (266),
`getbalances` (433), `listunspent` (591); `listaddressgroupings` (addresses.cpp:190); `listreceivedbyaddress`
(transactions.cpp:247), `listreceivedbylabel` (292), `listtransactions` (492), `listsinceblock` (614),
`gettransaction` (755), `abandontransaction` (832), `rescanblockchain` (881); `sendtoaddress` (spend.cpp:299),
`sendmany` (406), the `FundTransaction` helper (484, so `fundrawtransaction` and `send`), the bumpfee helper (1105),
`sendall` (1383), `walletprocesspsbt` (1630), `walletcreatefundedpsbt` (1762); `getwalletinfo` (wallet.cpp:88). All
paths are under `core:src/wallet/rpc/`. Not calling it: `listlockunspent`, `getnewaddress`, `getaddressinfo`,
`setlabel`, `listlabels`, `getaddressesbylabel`, `abortrescan`, `signmessage`, the encryption RPCs.

**CC-301** MUST. Before each RPC in the list above answers, the barrier holds: (a) the wallet has processed the block
`getbestblockhash` returns at barrier time, including any reorg to it; (b) every transaction that rbw itself
submitted (wallet sends, and `sendrawtransaction` / `submitpackage` passing through the edge) has been delivered to
the wallet; (c) for every unspent wallet outpoint, the node's mempool spender (`gettxspendingprevout`) matches the
wallet's view; (d) the mempool txid diff of section 6 has been applied. RPCs not in the list do not wait. Verified by:
`test/functional/wallet_basic.py`, `test/functional/wallet_balance.py`, `test/functional/wallet_txn_clone.py`.

**CC-302** MUST. `sendrawtransaction` and `submitpackage` arriving at the edge (plan, rewrite list) are forwarded to
the node unchanged; on success the edge delivers the accepted transactions to the wallet as mempool adds and only then
replies, mirroring Core's queue drain. Verified by: `test/functional/wallet_txn_doublespend.py`,
`test/functional/wallet_abandonconflict.py`.

**CC-303** MUST. `generatetoaddress`, `generatetodescriptor`, `generateblock`, `generate`, `invalidateblock` and
`reconsiderblock` are forwarded, and the edge runs barrier step (a) before replying, so the next wallet call needs no
tip wait (stronger than Core, never weaker). Verified by: `test/functional/wallet_basic.py`,
`test/functional/wallet_reorgsrestore.py`.

**CC-304** MUST. `syncwithvalidationinterfacequeue` (absent on rbitcoin, rbitcoin:COMPAT.md:187) is answered by the
edge with a full barrier, every step exact regardless of mempool size, then `null` (Core:
core:src/rpc/blockchain.cpp:515-528). Verified by: `test/functional/mempool_persist.py`.

**CC-305** SHOULD. Step (d) is exact. Above an operator-set number of new mempool txids per barrier, rbw MAY answer
from the last completed diff, provided steps (a) to (c) are exact; the threshold and the maximum age of such a view
are configuration documented with the product, and `-28`-free. Verified by: `differential` (small pools exact).

**CC-306** MUST. While the node does not answer RPC, or the follower cannot reach the node tip, a barrier-gated RPC
returns `-28` with progress text (plan, sync barrier), but for `backupwallet`, which goes on without the barrier (`04`
CS-070). `send*` already committed to the wallet stays committed and is rebroadcast later (03b WT-701, WT-705).
Verified by: `probe:warmup-28-texts`.

**CC-307** MUST. What does not pass by itself is not a warmup: clients ask again on `-28` for as long as it comes. When
the follower cannot reach the tip because the node pruned a block that the wallet has to read (`04` CS-031), or
because the wallet and the node have no block in common in the last 2016 (`04` CS-032), a barrier-gated RPC returns `-4`
with a text that says what is missing; `backupwallet` is the exception here too. Core has no such answer, because its
chain never leaves a wallet behind.
Verified by: `rbw-walletd` `a_wallet_that_pruning_overtook`, `progress_and_the_end`.

## 4. Startup attach

Core's `AttachChain` (core:src/wallet/wallet.cpp:3232-3350) and `postInitProcess` (3362-3370), in order:

1. Unless `-walletcrosschain`, compare the genesis hash with the last entry of the wallet's best-block locator;
   mismatch fails "Wallet files should not be reused across chains. Restart bitcoind with -walletcrosschain to
   override." (wallet.cpp:3240-3247).
2. Register for notifications before any scan (wallet.cpp:3259).
3. Fork point from the locator (`findLocatorFork`, 3268); with no locator the last processed block is the tip
   (3276) or none (3278).
4. Move the rescan start forward to the first block at or after `birth_time - TIMESTAMP_WINDOW` (3288).
5. On a pruned node, walk back while block data exists; if the scan would need missing data, fail with "Prune: last
   wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case
   of a pruned node)" (3300-3323).
6. "Rescanning…" init message (3328), scan from the start to the tip; failures "Failed to acquire rescan reserver
   during wallet initialization" or "Failed to rescan the wallet during initialization"; set the last processed block
   to the last scanned block.
7. `postInitProcess`: resubmit unconfirmed transactions to the mempool without relay (3366), then
   `requestMempoolTransactions` (3369).

**CC-401** MUST. rbw performs steps 1 to 6 with the CC-1xx mappings and Core's texts. While loading, barrier-gated
RPCs answer `-28` with the current init message ("Loading wallet…", "Rescanning…", core:src/wallet/load.cpp:149;
core:src/wallet/wallet.cpp:295, 3328). Verified by: `test/functional/wallet_crosschain.py`,
`test/functional/feature_pruning.py`, `test/functional/wallet_startup.py`, `probe:warmup-28-texts`.

**CC-402** MUST. Node readiness. rbitcoin binds RPC only after catch-up (rbitcoin:crates/rbitcoin-node/src/run.rs:1507-1510),
except that a catch-up waiting for peers binds it early (rbitcoin:crates/rbitcoin-node/src/run.rs:1159-1163), and it
never answers `-28`. So "RPC answers" does not mean "caught up": rbw treats the node as ready only when
`getblockchaininfo.blocks == headers` and `initialblockdownload` is false, or the operator has confirmed a
stand-alone chain (regtest). Until then the wallet loads and scans to the node's current tip but reports `-28` for
send RPCs that need a current tip. Verified by: `probe:warmup-28-texts`, `differential`.

**CC-403** MUST. Step 2 ordering is kept: the follower records tip changes from the moment of attach and applies them
after the attach scan, so no block between scan end and live follow is missed. Verified by:
`test/functional/wallet_startup.py`, `test/functional/wallet_reorgsrestore.py`.

**CC-404** MUST. Step 7 is replaced as in 03b WT-706 (no submission outside regtest; mempool state read from the
node), followed by section 6's initial mempool load. Verified by: `probe:startup-resubmit-no-relay`.

## 5. Rescans

**CC-501** MUST. A scan reserves the wallet (`WalletRescanReserver`, core:src/wallet/wallet.h:1114-1158); a second
scan fails, and `rescanblockchain` then returns `-4` "Wallet is currently rescanning. Abort existing rescan or wait."
(core:src/wallet/rpc/transactions.cpp:850-944). `getwalletinfo.scanning` is `{duration, progress}` while reserved,
else `false`; `duration` is elapsed seconds on the steady clock (core:src/wallet/rpc/wallet.cpp:110-115;
core:src/wallet/wallet.h:590). Verified by: `test/functional/wallet_importdescriptors.py`,
`test/functional/wallet_fast_rescan.py`.

**CC-502** MUST. `ScanForWalletTransactions` semantics (core:src/wallet/wallet.cpp:1900-2048): walk the active chain
from the start block; with a filter index, test each block's filter against the wallet's current scripts, refreshed
when the keypool tops up, and fetch the block on a match or when no filter is available; on a block that is no
longer active, end with FAILURE; on a block without data, record FAILURE and continue; stop at the given stop height
or at the wallet's last processed height; with no stop height, finish with `requestMempoolTransactions`; on
`abortrescan` or shutdown, end with USER_ABORT; save progress periodically; log "Still rescanning" every 60 s.
Verified by: `test/functional/wallet_fast_rescan.py`, `test/functional/wallet_rescan_unconfirmed.py`,
`test/functional/wallet_transactiontime_rescan.py`.

**CC-503** MUST. `rescanblockchain start_height stop_height` (core:src/wallet/rpc/transactions.cpp:850-944): unlocks
required (`-13`); invalid heights rejected with Core's texts; on a pruned node a start below the prune height is `-1`
"Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height."; failure is `-1`
"Rescan failed. Potentially corrupted data files."; abort is `-1` "Rescan aborted."; the result is
`{start_height, stop_height}`. `abortrescan` returns whether a scan was running
(core:src/wallet/rpc/transactions.cpp:946-971). Verified by: `test/functional/wallet_importdescriptors.py`,
`test/functional/feature_pruning.py`.

**CC-504** MUST. `RescanFromTime` (core:src/wallet/wallet.cpp:1857-1877) starts at the first block with max time >=
`start_time - TIMESTAMP_WINDOW` and, on failure, returns the failed block's max time + `TIMESTAMP_WINDOW` + 1;
`importdescriptors` uses it and its "now" is the median time past of the wallet's last processed block
(core:src/wallet/rpc/backup.cpp:392-400, 424-456). Verified by: `test/functional/wallet_importdescriptors.py`,
`probe:importdescriptors-now`.

**CC-505** MUST. The rescan cursor runs beside the live follower (plan, two cursors): the scan never passes the
wallet's last processed height, and live blocks keep being processed while it runs, as Core's notifications keep
arriving during a scan. Verified by: `test/functional/wallet_importdescriptors.py`.

**CC-506** MUST. A scan started by an RPC continues to its end when the client disconnects (joinmarket-ng starts one
with a 2-second client timeout, plan). Verified by: `probe:rescan-survives-hangup`.

## 6. Mempool on load and on reorg

**CC-601** MUST. Initial load (`requestMempoolTransactions`, core:src/node/interfaces.cpp:859-866): deliver
`transactionAddedToMempool` for the node's mempool. rbw reads `getrawmempool false true` (txids and
`mempool_sequence`, rbitcoin:docs/rpc.md:177) and fetches with `getrawtransaction` every transaction it cannot rule
out. It MAY rule transactions out with the scripthash index (Electrum/Esplora mempool history for wallet scripts
under `--sh-index`, rbitcoin:docs/wallets.md:19-23) plus `gettxspendingprevout` for wallet outpoints; without the
index it fetches all. Like Core, these deliveries are not ordered against live events, so a removal of an unknown
transaction and a second add of a known one are ignored (core:src/interfaces/chain.h:377-385). Verified by:
`test/functional/wallet_rescan_unconfirmed.py`, `test/functional/mempool_persist.py`.

**CC-602** MUST. Ongoing diff: at each barrier and on a timer, rbw compares `getrawmempool false true` with its
previous listing. An equal `mempool_sequence` means equal membership only within one node run (`04` CS-052 keeps a
node-run marker beside it); a lower one, or a changed marker, means the node restarted and the listing is taken as
new (rbitcoin:docs/operator/interfaces.md:245-259). Added transactions are delivered parents
first, and in acceptance order when Esplora `/mempool/recent` is available (rbitcoin:COMPAT.md:311); removed ones per
CC-206. Verified by: `test/functional/wallet_conflicts.py`, `test/functional/wallet_basic.py`.

**CC-603** MUST. On a reorg rbw applies CC-205's order and takes the post-reorg mempool from the node, never assuming
the node re-admitted the disconnected transactions. A disconnected wallet transaction ends InMempool if the node
holds it, else Inactive. Verified by: `test/functional/wallet_reorgsrestore.py`,
`test/functional/wallet_listsinceblock.py`, `probe:reorg-event-order`.

## 7. Clock

| Use | Core clock | Source |
|---|---|---|
| `nTimeReceived` | `GetTime()`, mockable | core:src/wallet/wallet.cpp:1104; core:src/util/time.cpp:38-50, 88 |
| `m_best_block_time` | `GetTime()` | core:src/wallet/wallet.cpp:1648 |
| anti-fee-sniping "current" | `GetTime()` | core:src/wallet/spend.cpp:985-988 |
| resend schedule | `NodeClock::now()`, mockable | core:src/wallet/wallet.cpp:2115, 2120 |
| passphrase relock | `GetTime()` plus a scheduler task | core:src/wallet/rpc/encrypt.cpp:89, 102 |
| scan duration | steady clock, not mockable | core:src/wallet/wallet.h:590, 1136 |
| `importdescriptors` "now" | chain median time past | core:src/wallet/rpc/backup.cpp:400 |

**CC-701** MUST. rbw-walletd uses one mockable clock for every Core use above that reads `GetTime()` /
`NodeClock`, and a steady clock for scan duration. Verified by: `test/functional/wallet_resendwallettransactions.py`,
`test/functional/wallet_encryption.py`.

**CC-702** MUST. `setmocktime` (regtest only in both Core and rbitcoin, core:src/rpc/node.cpp:67-69;
rbitcoin:docs/rpc.md:204) is on the rewrite list: the edge forwards it to the node, and on success sets walletd's
mock clock to the same value before replying, as Core sets the node clock and each chain client's
(core:src/rpc/node.cpp:86-90; core:src/wallet/interfaces.cpp:565). Out-of-range values return Core's `-8` "Mocktime
must be in the range [0, %s], not %s." (core:src/rpc/node.cpp:80-84). Verified by:
`test/functional/wallet_resendwallettransactions.py`, `test/functional/wallet_timelock.py`.

**CC-703** MUST. `mockscheduler delta_time` (regtest only; 1 to 3600, else "delta_time must be between 1 and 3600
seconds (1 hr)", core:src/rpc/node.cpp:97-123): forward to the node (rbitcoin rebroadcasts its unbroadcast set,
rbitcoin:docs/rpc.md:205), then advance walletd's scheduler by the same delta, running due tasks (the one-minute
resend tick, core:src/wallet/load.cpp:173, and relock timers), then run a full barrier, matching Core's
`MockForward`, queue drain and chain-client forward (core:src/rpc/node.cpp:119-122). Verified by:
`test/functional/wallet_resendwallettransactions.py`.

**CC-704** MUST. In managed mode on regtest the launcher passes Core's `-mocktime` to the node as `mock_time`
(rbitcoin:docs/operator/operations.md:144), has the edge set the node's other clocks with `setmocktime` before any
wallet is opened (`07` LA-057), and passes it to walletd. In sidecar mode rbw cannot read a node mock time (no
rbitcoin RPC reporting the node clock was found) and refuses to start on regtest unless given the same value or told
the node uses the wall clock. Verified by: `differential`.

## 8. What breaks when a contract item fails

| Contract item | What breaks | Where it shows |
|---|---|---|
| CC-101 depth from wallet tip | `confirmations` disagree with `lastprocessedblock`; balances flicker | `wallet_balance.py`; typed clients comparing heights |
| CC-102/103 `maxTime` and time table | `nTimeSmart` differs from Core, so `listtransactions` order and `time` differ; birth-time skip wrong | `wallet_transactiontime_rescan.py`; record-level dump equality |
| CC-105 prune mapping | wallet attaches past missing data, or refuses a scan Core allows | `feature_pruning.py` |
| CC-106 filter refusal as "no answer" | rescans skip unsealed blocks and miss payments | `wallet_fast_rescan.py` |
| CC-107 `findCoins` view | `simulaterawtransaction` and funding with external inputs fail on mempool-spent coins | `wallet_simulaterawtx.py`, `wallet_fundrawtransaction.py` |
| CC-109 replaceability | `bip125-replaceable` wrong in Compat | bitcoincore-rpc-json clients; `wallet_deprecated_rbf.py` |
| CC-110 live mempool reads | abandon allowed on a tx the node holds; bumpfee on a tx with descendants | `wallet_abandonconflict.py`, `wallet_bumpfee.py` |
| CC-111 broadcast outcome | send RPCs fail where Core succeeds (duplicate submit), or state left Inactive | `wallet_basic.py`, `wallet_resendwallettransactions.py` |
| CC-112/113 ancestry, bump fees | unconfirmed-input spends underpay; `listunspent` ancestor fields wrong | `wallet_spend_unconfirmed.py` |
| CC-201/203 hash walk and disconnect data | missed or double-applied blocks after a reorg; coinbase not abandoned | `wallet_reorgsrestore.py`, `wallet_orphanedreward.py` |
| CC-205 event order | conflicts marked on the wrong tx; `listsinceblock.removed` wrong | `wallet_listsinceblock.py`, `wallet_conflicts.py` |
| CC-206 CONFLICT reason | missing `-walletnotify` call for conflicted txs | `feature_notifications.py` |
| CC-301/302 barrier and own submits | `gettransaction` right after `sendrawtransaction` is `-5`; stale balances | `wallet_txn_doublespend.py`, `wallet_txn_clone.py`; faucet harnesses (cdk, ldk-server, bisq-musig) |
| CC-303 generate barrier | `getbalance` right after `generatetoaddress` misses the coinbase | nearly every `wallet_*.py` |
| CC-304 `syncwithvalidationinterfacequeue` | tests that flush the queue before reading the wallet fail | `mempool_persist.py`, `wallet_basic.py` |
| CC-306/402 readiness and `-28` | clients send against a node still catching up; harnesses that poll `-28` hang or race | joinmarket-ng; `interface_rpc.py` |
| CC-501/506 rescan reserve and hang-up | double scans; scan killed by a client timeout | joinmarket-ng (2 s timeout); `wallet_importdescriptors.py` |
| CC-601/602 mempool load and diff | incoming unconfirmed payments missing; `untrusted_pending` wrong | `wallet_rescan_unconfirmed.py`, `wallet_balance.py` |
| CC-702/703 mock clock | resend tests never fire; anti-fee-sniping locktime 0 on regtest | `wallet_resendwallettransactions.py`, `wallet_create_tx.py` |
| CC-001 queue discipline | 503s from the node surface as wallet errors; LND or mempool clients on the same node starve | LND, mempool.space on the shared node |

## Facts to confirm on the 32.1 binary

| Probe | Question | Expected from source |
|---|---|---|
| `probe:reorg-event-order` | Order of `AddToWallet` log lines (`-debug=walletdb` not required; status line at core:src/wallet/wallet.cpp:1161) for a two-block reorg that re-mines one wallet tx and conflicts another | disconnects, CONFLICT re-sync, mempool re-adds, connects |
| `probe:warmup-28-texts` | `-28` messages returned by a wallet RPC while a large wallet loads and rescans | "Loading wallet…", then "Rescanning…" |
| `probe:rescan-survives-hangup` | `rescanblockchain` with a 2 s client timeout: does the scan finish and `getwalletinfo.scanning` go false? | finishes |
| `probe:importdescriptors-now` | Birth time stored for `timestamp: "now"` vs the tip's `mediantime` | equal |
| `probe:startup-resubmit-no-relay` | Shared with 03b | |

## Unverified

- Whether rbitcoin re-admits transactions from disconnected blocks to its mempool after a reorg (CC-603 avoids
  depending on it).
- Whether `getblock` verbosity 3 is refused at `pruneheight` and below like verbosity 2.
- Whether rbitcoin's `initialblockdownload` changes at the same moments as Core's `IsInitialBlockDownload`
  (rbitcoin documents it as relay-inhibited).
- The iteration order of Core's `requestMempoolTransactions` (`entryAll()`, core:src/node/interfaces.cpp:863).
- The interval of Core's scan progress save (CC-502 cites the function, not the constant).
- That no rbitcoin RPC reports the node clock (CC-704); the method table in rbitcoin:docs/rpc.md:160-206 shows none.
- `getmempoolcluster`'s request form for a given txid (only its result fields were read).
