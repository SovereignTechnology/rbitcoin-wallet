# 03b. Transactions, coins and fees

Status: draft. Pins: Bitcoin Core v32.1 (tag commit `f0de87f04062`) and rbitcoin `upstream/master`
(`05e86055e`). This file covers the wallet's transaction records, balances, the listing RPCs, transaction
creation, fees, fee bumping, commit and broadcast, and `-walletnotify`. How the wallet learns about blocks and the
mempool from rbitcoin is in `04a-core-wallet-chain-contract.md`.

## 0. Conventions

- `core:<path>:<line>` is Core v32.1 source. `rbitcoin:<path>:<line>` is rbitcoin at `upstream/master`, read with
  `git show upstream/master:<path>`.
- Requirements carry an id `WT-NNN` and MUST / SHOULD / MAY in the RFC 2119 sense.
- "Verified by" names one of: a Core functional test (`test/functional/<name>.py`, present at the tag); a Core unit
  test file; `probe:<name>` (a fact to confirm on the real 32.1 binary, listed in "Facts to confirm"); or
  `differential` (the same inputs run against real Core 32.1 and against rbw, with records and RPC output compared).
- "Core-identical" means the same JSON field set, field order, types and values, and the same error code and message,
  as Core 32.1 in the Strict profile.
- Response profiles come from the plan: *Strict* is Core 32.1 defaults; *Compat* (default) is Strict plus every field
  Core gates behind `-deprecatedrpc`. On the coin side the only gated field is `bip125-replaceable`
  (core:src/wallet/rpc/transactions.cpp:59). `removeprunedfunds` is a gated *method*, handled in WT-345.
- Units: `BTC` amounts are 8-decimal JSON numbers; `sat/vB` and `BTC/kvB` are written out wherever a fee appears.
  1 sat/vB = 1000 sat/kvB = 0.00001 BTC/kvB.

**WT-001** MUST. Every rule Core implements inside the wallet (`src/wallet/`) is implemented by rbw-walletd with
Core's result, including rules a Core node would also enforce at relay (dust, replacement fee, feerate floors). The
rbitcoin node does not enforce dust and accepts full RBF by feerate (rbitcoin:docs/operator/operations.md:725-728,
rbitcoin:COMPAT.md:99), so a wallet that leaned on node rejection would build transactions Core peers refuse.
Verified by: `differential`.

## 1. Wallet transaction model

### 1.1 States

| State | Fields | Serialized `(hashBlock, nIndex)` | Source |
|---|---|---|---|
| Confirmed | block hash, height, position in block | `(block hash, index >= 0)` | core:src/wallet/transaction.h:34-41, 119 |
| InMempool | none | `(0, 0)`, same as Inactive | core:src/wallet/transaction.h:44-46, 106, 118 |
| BlockConflicted | conflicting block hash, height | `(block hash, -1)` | core:src/wallet/transaction.h:49-55, 108, 120 |
| Inactive | `abandoned` flag | `(0, 0)`; abandoned is `(ONE, -1)` | core:src/wallet/transaction.h:61-66, 105, 117 |
| Unrecognized | raw hash and index | preserved as read | core:src/wallet/transaction.h:72-78, 87-99 |

Heights are not serialized: a loaded Confirmed or BlockConflicted state has height -1 until `updateState` looks the
block up (core:src/wallet/transaction.h:94-96; core:src/wallet/transaction.cpp:30-53).

**WT-101** MUST. Implement exactly these five states, the serialization mapping above and its inverse
`TxStateInterpretSerialized` (core:src/wallet/transaction.h:87-123). An Unrecognized state is kept byte for byte and
treated as Inactive. Verified by: `src/wallet/test/wallet_transaction_tests.cpp`, `differential` (record-level dump
equality after a round trip through real Core).

**WT-102** MUST. On load, a Confirmed or BlockConflicted transaction whose block is not found or not in the active
chain becomes `Inactive{}` (not abandoned), and the canonical witness variant is recomputed
(core:src/wallet/transaction.cpp:30-53). Verified by: `test/functional/wallet_reorgsrestore.py`.

**WT-103** MUST. Depth is computed against the wallet's own last processed block, not the node tip: Confirmed is
`last_height - height + 1`, BlockConflicted is `-(last_height - conflicting_height + 1)`, anything else is 0
(core:src/wallet/wallet.cpp:3378-3390). Blocks to maturity is `max(0, (COINBASE_MATURITY + 1) - depth)` for a
coinbase, 0 otherwise, with `COINBASE_MATURITY = 100` (core:src/wallet/wallet.cpp:3392-3402;
core:src/consensus/consensus.h:19). Verified by: `test/functional/wallet_coinbase_category.py`,
`test/functional/wallet_orphanedreward.py`.

**WT-104** MUST. Predicates are Core's (core:src/wallet/transaction.h:384-389): abandoned = Inactive with the flag;
mempool-conflicted = non-empty `mempool_conflicts` set of txids; block-conflicted; confirmed; and
`isUnconfirmed = !abandoned && !blockConflicted && !mempoolConflicted && !confirmed`. Verified by:
`test/functional/wallet_conflicts.py`.

### 1.2 Record contents

**WT-110** MUST. The `mapValue` keys Core reads and writes are carried with Core's meaning: `comment`, `to`,
`replaces_txid`, `replaced_by_txid`, `n` (order position), `timesmart`, `fromaccount` (always written as an empty
string), plus `from` and `message`; `vOrderForm` carries `Message` and `PaymentRequest` entries
(core:src/wallet/transaction.h:274-349). An unexpected key in the strings map fails the load with Core's
"Unexpected value in CWalletTx strings value map" error (same lines). Verified by: `differential` (record dump),
`src/wallet/test/walletload_tests.cpp`.

**WT-111** MUST. Witness variants: a transaction is keyed by txid and may hold several witness variants keyed by
wtxid, each written as its own `wtxvariant` record when first seen (core:src/wallet/transaction.cpp:55-66). The
canonical variant is the confirmed one while confirmed; otherwise the variant with witness data and then the least
weight (core:src/wallet/transaction.cpp:69-108). `alternate_wtxids` in RPC output lists the non-canonical variants
(core:src/wallet/rpc/transactions.cpp:20-75). Verified by: `test/functional/wallet_basic.py`,
`test/functional/wallet_listtransactions.py` (both read `alternate_wtxids`).

**WT-112** MUST. `nTimeReceived` is set once, at first insertion, from the mockable node clock (`GetTime()`,
core:src/wallet/wallet.cpp:1104; core:src/util/time.cpp:38-50, 88). `GetTxTime` is `nTimeSmart` if non-zero, else
`nTimeReceived` (core:src/wallet/transaction.cpp:24-28). Verified by:
`test/functional/wallet_transactiontime_rescan.py`.

**WT-113** MUST. `nTimeSmart` follows `ComputeTimeSmart` (core:src/wallet/wallet.cpp:2851-2900): during a rescan of
an old block it is the block's max time; otherwise it starts from `nTimeReceived` and, for a confirmed transaction,
becomes `max(latestEntry, min(blocktime, latestNow))`, where `latestNow` is raised by later wallet entries within a
300-second tolerance. Block max time is the maximum header time over the block and all its ancestors
(`FoundBlock::maxTime`, core:src/interfaces/chain.h:57). Verified by:
`test/functional/wallet_transactiontime_rescan.py`, `differential`.

**WT-114** MUST. Order positions come from `IncOrderPosNext` and are rewritten by `ReorderTransactions` as Core does
(core:src/wallet/wallet.cpp:925-992). Verified by: `test/functional/wallet_listtransactions.py`.

### 1.3 Which transactions enter the wallet

**WT-120** MUST. A transaction seen in a block, in the mempool or during a rescan is added when it is already in the
wallet, or any output is ours (`IsMine`), or any input spends a wallet output (`IsFromMe`)
(core:src/wallet/wallet.cpp:1235-1298, 1673-1732). A new receive destination missing from the address book is added
with label `""` and purpose `receive` (same lines). Verified by: `test/functional/wallet_basic.py`.

**WT-121** MUST. When the incoming state is Confirmed, every other wallet transaction spending one of its inputs is
marked conflicted with that block (`MarkConflicted`) before the add (core:src/wallet/wallet.cpp:1235-1298).
Verified by: `test/functional/wallet_txn_doublespend.py`, `test/functional/wallet_txn_clone.py`.

**WT-122** MUST. A database write failure during this add does not leave a half-written record, and ends the wallet's
process with the reason (`04` CS-029). Core's text here is "DB error adding transaction to wallet, write failed"
(core:src/wallet/wallet.cpp:1235-1298). Verified by: `rbw-wallet` `tests/unwritten.rs`.

**WT-123** MUST. `AddToWallet` (core:src/wallet/wallet.cpp:1078-1201): for a new transaction set `nTimeReceived`,
order position, `nTimeSmart`, spends index, malleated-variant metadata sync and birth time, then write the full
record; for a known transaction call `Update`, which writes a new variant and metadata only when they changed
(core:src/wallet/transaction.cpp:55-96). With `avoid_reuse`, mark spent destinations as used
(core:src/wallet/wallet.cpp:1046-1076). An inactive coinbase and its descendants are marked abandoned. Verified by:
`test/functional/wallet_avoidreuse.py`, `test/functional/wallet_orphanedreward.py`.

### 1.4 Spends and conflicts

**WT-130** MUST. Keep Core's spends multimap (outpoint to spending txids). An outpoint is spent if any spender is not
abandoned, not block-conflicted and not mempool-conflicted (`IsSpent`, core:src/wallet/wallet.cpp:793-808).
`HowSpent` classifies the spend as confirmed, mempool or non-mempool (core:src/wallet/wallet.cpp:810-831). Adding a
spend unlocks the coin (core:src/wallet/wallet.cpp:833-848). Verified by: `test/functional/wallet_balance.py`,
`test/functional/wallet_abandonconflict.py`.

**WT-131** MUST. `walletconflicts` is the set of other wallet transactions sharing an input (`GetConflicts`, spends
with more than one entry, core:src/wallet/wallet.cpp:695-716). `mempoolconflicts` is the transaction's
`mempool_conflicts` set (core:src/wallet/transaction.h:262-268). Verified by: `test/functional/wallet_conflicts.py`.

**WT-132** MUST. `MarkConflicted(block, height, txid)` sets BlockConflicted on the transaction and all wallet
descendants, but only when the new conflict is deeper than the current one, and does nothing when the wallet's
last processed height or the conflicting height is negative (core:src/wallet/wallet.cpp:1372-1400, descendants walked
by `RecursiveUpdateTxState`, 1402-1444). Verified by: `test/functional/wallet_abandonconflict.py`,
`test/functional/wallet_conflicts.py`.

**WT-133** MUST. Mempool conflicts follow the notification rules of 04a section 6: on a mempool add, the added txid
goes into `mempool_conflicts` of every other wallet spender of its inputs and their descendants; on any mempool
removal it is taken out again (core:src/wallet/wallet.cpp:1458-1568). Verified by:
`test/functional/wallet_conflicts.py`.

### 1.5 Abandon

**WT-140** MUST. `abandontransaction` succeeds only for a wallet transaction with depth 0 that is not in the mempool
(`TransactionCanBeAbandoned`, core:src/wallet/wallet.cpp:1300-1305). It marks the transaction and its wallet
descendants Inactive with `abandoned = true`, skipping those already block-conflicted or abandoned
(core:src/wallet/wallet.cpp:1342-1370). Failure is `-5` "Transaction not eligible for abandonment"; an unknown txid is
`-5` "Invalid or non-wallet transaction id" (core:src/wallet/rpc/transactions.cpp:808-848). Verified by:
`test/functional/wallet_abandonconflict.py`.

**WT-141** MUST. "Not in the mempool" is answered by the node at call time (04a, `isInMempool`), not from a cached
state. A transaction rbw believes is Inactive but the node holds is not abandonable. Verified by:
`test/functional/wallet_abandonconflict.py`.

### 1.6 Replacement metadata

**WT-150** MUST. A bump records `replaces_txid` on the new transaction and `replaced_by_txid` on the original and on
each of its witness variants, then refreshes the original's mempool status (`MarkReplaced`,
core:src/wallet/wallet.cpp:1003-1044; called from core:src/wallet/feebumper.cpp:352-381). Verified by:
`test/functional/wallet_bumpfee.py`.

## 2. Balances and trust

**WT-201** MUST. Trust follows `CachedTxIsTrusted` (core:src/wallet/receive.cpp:205-236): confirmed is trusted;
block-conflicted is not; an unconfirmed transaction is trusted only if `-spendzeroconfchange` is on, it is from the
wallet, it is in the node mempool, and every input's parent is a wallet transaction with an output of ours that is
itself trusted. Verified by: `test/functional/wallet_balance.py`.

**WT-202** MUST. Balances follow `GetBalance` (core:src/wallet/receive.cpp:245-295) over the wallet's TXO cache:
an output spent by a confirmed or mempool spender is excluded; one spent only by a non-mempool spender is counted and
reported in `nonmempool` when requested. Buckets: `immature` (immature coinbase that is confirmed), `trusted`
(trusted and depth >= min depth), `untrusted_pending` (untrusted and in the mempool), `used` (avoid-reuse wallets,
spent destinations). Credit of an immature coinbase is 0 (core:src/wallet/receive.cpp:110-120). Verified by:
`test/functional/wallet_balance.py`, `test/functional/wallet_avoidreuse.py`.

**WT-203** MUST. `getbalances` returns `mine.{trusted, untrusted_pending, immature, nonmempool}`, `mine.used` only
with `avoid_reuse`, and `lastprocessedblock {hash, height}`; there is no `watchonly` object at 32.1
(core:src/wallet/rpc/coins.cpp:402-455; core:src/wallet/rpc/util.cpp:156-163). Verified by:
`test/functional/wallet_balance.py`, `probe:getbalances-shape`.

**WT-204** MUST. `getbalance` requires dummy `"*"` when given, else `-32` (core:src/wallet/rpc/coins.cpp:164-213);
`minconf` default 0; `avoid_reuse` is checked by `GetAvoidReuseFlag`, which fails with `-4` "wallet does not have the
"avoid reuse" feature enabled" (core:src/wallet/rpc/util.cpp:22-31); the result is the `trusted` bucket. Verified by:
`test/functional/wallet_balance.py`, `test/functional/wallet_avoidreuse.py`.

**WT-205** MUST. `getreceivedbyaddress` and `getreceivedbylabel` follow `GetReceived`
(core:src/wallet/rpc/coins.cpp:21-77): errors `-5` "Invalid Bitcoin address", `-4` "Address not found in wallet",
`-4` "Label not found in wallet". Verified by: `test/functional/wallet_listreceivedby.py`.

**WT-206** MUST. Change detection is `ScriptIsChange`: ours and either no destination or not in the address book
(core:src/wallet/receive.cpp:52-72). It drives `listtransactions` send entries, `include_change`, bumpfee change
detection and `listaddressgroupings` (core:src/wallet/receive.cpp:325-416). Verified by:
`test/functional/wallet_change_address.py`, `test/functional/wallet_groups.py`.

**WT-207** MUST. Balance-reading RPCs wait for the wallet to reach the node's current tip before answering
(`BlockUntilSyncedToCurrentChain`, core:src/wallet/wallet.cpp:1651-1659). The list of RPCs that do this, and the rbw
barrier that replaces it, are in 04a section 3. Verified by: `test/functional/wallet_balance.py`.

## 3. Listing RPCs

### 3.1 Shared transaction JSON

**WT-301** MUST. `WalletTxToJSON` (core:src/wallet/rpc/transactions.cpp:20-75) is reproduced field for field:
`confirmations`; `generated` (coinbase only); then either `blockhash`, `blockheight`, `blockindex`, `blocktime` or
`trusted`; `txid`, `wtxid`, `alternate_wtxids`; `walletconflicts`; `mempoolconflicts`; `replaced_by_txid` and
`replaces_txid` when set; `bip125-replaceable` (see WT-302); `time`, `timereceived`; `comment` and `to` when set; and
`lastprocessedblock` where the caller appends it. Field order is Core's. Verified by: `differential`,
`test/functional/wallet_basic.py`.

**WT-302** MUST. `bip125-replaceable` is present in Compat and absent in Strict, unless Strict was started with
`-deprecatedrpc=bip125` (core:src/wallet/rpc/transactions.cpp:59). Value: `"no"` when depth > 0, otherwise from the
node's replaceability answer (`isRBFOptIn`, 04a): `"yes"`, `"unknown"` or `"no"`. Verified by:
`test/functional/wallet_deprecated_rbf.py`, `probe:deprecatedrpc-bip125`.

### 3.2 Per-RPC rules

| RPC | Rules (all Core-identical) | Source | Verified by |
|---|---|---|---|
| `listtransactions label count skip include_watchonly` | `label` `"*"` means all; an empty label is `-8` `Label argument must be a valid label name or "*".`; negative `count` or `skip` errors; walks `wtxOrdered` newest first, returns oldest to newest; `include_watchonly` accepted and ignored | core:src/wallet/rpc/transactions.cpp:435-541 | `wallet_listtransactions.py` |
| entry categories | `send` (with `fee`, `abandoned`), `receive` (with `parent_descs`), and for coinbase `orphan` (depth < 1), `immature`, `generate` | core:src/wallet/rpc/transactions.cpp:320-393 | `wallet_coinbase_category.py` |
| `listsinceblock blockhash target_confirmations include_watchonly include_removed include_change label` | unknown block `-5` "Block not found"; `target_confirmations < 1` is `-8` "Invalid parameter"; includes a tx when `abs(depth) < lastheight + 1 - height_of_blockhash`; `removed` walks the blocks of the stale branch; `lastblock` is the ancestor at `lastheight + 1 - target_confirmations`; a missing block during the walk is `-32603` "Can't read block from disk" | core:src/wallet/rpc/transactions.cpp:570-690 | `wallet_listsinceblock.py` |
| `gettransaction txid include_watchonly verbose` | `amount = credit - debit - fee`; `fee` only when from the wallet; `details`; `hex`; `decoded` when verbose; `lastprocessedblock`; unknown txid `-5` "Invalid or non-wallet transaction id" | core:src/wallet/rpc/transactions.cpp:692-806 | `wallet_basic.py` |
| `listreceivedbyaddress minconf include_empty include_watchonly address_filter include_immature_coinbase` | defaults 1, false, false (deprecated, ignored), none, false | core:src/wallet/rpc/transactions.cpp:85-256 | `wallet_listreceivedby.py` |
| `listreceivedbylabel minconf include_empty include_watchonly include_immature_coinbase` | as above, per label | core:src/wallet/rpc/transactions.cpp:258-301 | `wallet_listreceivedby.py` |
| `listunspent minconf maxconf addresses include_unsafe query_options` | defaults `1`, `9999999`, all, `true`; options `minimumAmount`, `maximumAmount`, `maximumCount`, `minimumSumAmount`, `include_immature_coinbase`; fields `txid vout address label scriptPubKey amount confirmations ancestorcount ancestorsize ancestorfees redeemScript witnessScript spendable solvable reused desc parent_descs safe`; `spendable` is always `true` (deprecated); `reused` only with `avoid_reuse` | core:src/wallet/rpc/coins.cpp:457-694 | `wallet_basic.py`, `wallet_avoidreuse.py` |
| `lockunspent unlock transactions persistent` | locks are memory-only unless `persistent`; Core's error texts | core:src/wallet/rpc/coins.cpp:215-346; core:src/wallet/wallet.cpp:2770-2826 | `wallet_basic.py` |
| `listlockunspent` | lists memory and persistent locks | core:src/wallet/rpc/coins.cpp:348-400 | `wallet_basic.py` |
| `listaddressgroupings` | `GetAddressGroupings` | core:src/wallet/receive.cpp:325-416; core:src/wallet/rpc/addresses.cpp:157 | `wallet_groups.py` |
| `abandontransaction` | WT-140 | core:src/wallet/rpc/transactions.cpp:808-848 | `wallet_abandonconflict.py` |
| `importprunedfunds rawtransaction txoutproof` | adds a confirmed tx proven by a merkle block; errors "Something wrong with merkleblock", "Block not found in chain", "Transaction given doesn't exist in proof", "No addresses in wallet correspond to included transaction" | core:src/wallet/rpc/backup.cpp:40-93 | `wallet_importprunedfunds.py` |
| `simulaterawtransaction rawtxs options` | balance change from wallet debits and credits; double use of an outpoint and spent or missing inputs are `-8` | core:src/wallet/rpc/wallet.cpp:498-590 | `wallet_simulaterawtx.py` |

**WT-310** MUST. Each row of the table above. Verified by: the test in its row.

**WT-311** MUST. `listunspent.ancestorfees` is the modified fee (fee deltas included), in satoshis
(core:src/wallet/rpc/coins.cpp:498). Taken from rbitcoin, that is the verbose `fees.ancestor` (which includes
`prioritisetransaction` deltas) converted to satoshis, not the top-level `ancestorfees`, which rbitcoin keeps as base
satoshis (rbitcoin:docs/rpc.md:177). Verified by: `differential` with a `prioritisetransaction` delta.

**WT-312** MUST. `include_watchonly` / `includeWatching` / `include_watching` are accepted wherever Core accepts them
and ignored ("(DEPRECATED) No longer used", core:src/wallet/rpc/transactions.cpp:205-301, 435;
core:src/wallet/rpc/spend.cpp:741, 1210, 1331, 1719). Verified by: `test/functional/wallet_basic.py`.

**WT-345** MUST. `removeprunedfunds` returns `-32` with Core's deprecation text unless `-deprecatedrpc=removeprunedfunds`
is set, in both profiles (core:src/wallet/rpc/backup.cpp:95-120). Compat does not turn it on: it deletes wallet
records. Verified by: `test/functional/rpc_deprecated.py`, `test/functional/wallet_importprunedfunds.py`.

## 4. Transaction creation

### 4.1 Pipeline

**WT-401** MUST. `sendtoaddress`, `sendmany`, `send`, `fundrawtransaction` and `walletcreatefundedpsbt` build through
Core's `CreateTransaction` / `CreateTransactionInternal` / `FundTransaction` (core:src/wallet/spend.cpp:1060-1548);
`sendall` has its own path (WT-460); `bumpfee` / `psbtbumpfee` go through the fee bumper (section 6). The same
inputs, coin set, node answers and random draws give the same transaction. Verified by:
`src/wallet/test/spend_tests.cpp`, `src/wallet/test/coinselector_tests.cpp`, and a `differential` against Core's
selection functions compiled with one random seed on both sides (a stock `bitcoind` takes no seed).

**WT-402** MUST. Steps of `CreateTransactionInternal`, in order (core:src/wallet/spend.cpp:1060-1440):

1. Version from coin control (default `CTransaction::CURRENT_VERSION` = 2, core:src/primitives/transaction.h:290;
   core:src/wallet/coincontrol.h:21-119). `max_tx_weight` outside `[minimum, MAX_STANDARD_TX_WEIGHT]` fails with
   "Maximum transaction weight must be between %d and %d" (spend.cpp:1081).
2. Long-term feerate is `-consolidatefeerate`; the no-input size is `10 + compactsize(outputs)`.
3. A recipient below the dust threshold at the node's dust feerate fails "Transaction amount too small"
   (spend.cpp:1094).
4. Change destination reserved (or `destChange`); failure is "Transaction needs a change address, but we can't
   generate it." plus the cause (spend.cpp:1127). Change spend size falls back to 91 vbytes
   (`DUMMY_NESTED_P2WPKH_INPUT_SIZE`, core:src/wallet/wallet.h:105-148).
5. Feerate from section 5; discard feerate from WT-505.
6. A user feerate the minimum rules raised fails "Fee rate (%s) is lower than the minimum fee rate setting (%s)."
   with the `-mintxfee` / `-minrelaytxfee` hint (spend.cpp:1160-1170). Fallback needed but disabled fails "Fee
   estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee." (spend.cpp:1174).
7. Cost of change, change target (`GenerateChangeTarget`), and minimum viable change
   `max(change_spend_fee + 1, dust at the discard feerate)`.
8. Zero target fails "Transaction requires one destination of non-zero value, a non-zero feerate, or a pre-selected
   input" (spend.cpp:1201).
9. Coin selection (4.3). Failure: "The total exceeds your balance when the %s transaction fee is included." when
   the balance covers the amounts only, else "Insufficient funds" (spend.cpp:1237-1242).
10. Change inserted at a random position unless fixed; out of range fails "Transaction change output index out of
    range" (spend.cpp:1265).
11. Inputs shuffled; preselected inputs keep their order. Sequence and locktime per 4.5.
12. Size estimated with dummy signatures; failure is "Missing solving data for estimating transaction size"
    (spend.cpp:1334). Overpayment goes to change; with subtract-fee-from-outputs the fee is split per WT-430.
13. Signed (if private keys); failure "Signing transaction failed" (spend.cpp:1407). Weight above
    `MAX_STANDARD_TX_WEIGHT` (400000) fails "Transaction too large" (spend.cpp:1417;
    core:src/policy/policy.h:36-84). Fee above `-maxtxfee` fails "Fee exceeds maximum configured by user (e.g.
    -maxtxfee, maxfeerate)" (spend.cpp:1421; core:src/common/messages.cpp:131-132). Then `checkChainLimits`
    (spend.cpp:1426-1428). This wallet compares the fee before it signs (WT-609).

Verified by: `test/functional/wallet_create_tx.py`, `test/functional/wallet_basic.py`,
`test/functional/wallet_fallbackfee.py`, `test/functional/wallet_fundrawtransaction.py`.

**WT-403** MUST. `CreateTransaction` rejects no recipients ("Transaction must have at least one recipient") and
negative amounts ("Transaction amounts must not be negative"), then, when `-maxapsfee > -1`, retries with
avoid-partial-spends grouping and keeps the grouped result if its fee is within the ungrouped fee plus
`-maxapsfee` (core:src/wallet/spend.cpp:1442-1494). Verified by: `test/functional/wallet_groups.py`.

### 4.2 Coin eligibility

**WT-410** MUST. `AvailableCoins` (core:src/wallet/spend.cpp:316-522) skips immature coinbase, negative depth, and
depth 0 not in the node mempool; applies min/max depth, amount range, preselection, locks, spent state and avoid
reuse; marks `solvable` when the input size is known. `safe` is "trusted", forced false for an unconfirmed
transaction that replaces or was replaced. TRUC (version 3) parents and children are checked as Core does.
Verified by: `test/functional/wallet_spend_unconfirmed.py`, `test/functional/wallet_v3_txs.py`.

**WT-411** MUST. Preselected inputs: not found is "Not found pre-selected input %s", unsolvable is "Not solvable
pre-selected input %s", TRUC mismatches use Core's two texts (core:src/wallet/spend.cpp:265-314). An input that is
not ours is external and is looked up through the node (`findCoins`, 04a) with failure "Unable to find UTXO for
external input" (core:src/wallet/spend.cpp:1496-1548, text at 1525). The node says only whether it is unspent: its
value and script are the wallet's record of the output, or else the output of the transaction that made it, fetched
by its txid and checked against it, as for a bump (WT-608), where Core takes the node's. An external input whose
transaction the node does not give (withheld, or pruned) is not found, with the same text. Verified by:
`test/functional/wallet_fundrawtransaction.py`, `test/functional/wallet_send.py`, and
`an_external_input_the_node_misstates` in `crates/rbw-wallet/src/tests/fund_rpc.rs` (a bitcoin more or less: the fee
reported is the fee paid; withheld: not found).

**WT-412** MUST. Where the node's coin answer (`findCoins`, 04a CC-107; `find_coins` in rbw) is still taken, and why
that is safe. Funding (WT-411) and a bump (WT-608) take from it only whether an input is unspent. Core's fourth caller,
`simulaterawtransaction` (`core:src/wallet/rpc/wallet.cpp:549`), takes only whether an input is there: the value it
counts is the wallet's debit, in Core and in rbw. `signrawtransactionwithwallet` takes values and scripts from it, and
from `prevtxs`, which replace the node's (`core:src/wallet/rpc/spend.cpp:915-924`,
`core:src/rpc/rawtransaction_util.cpp:234-249`), and so does rbw: not the wallet's records, as Core does not. This is
safe because there the values only go into signature hashes. The wallet adds no input or output, computes no fee, and
returns none: the transaction pays what the caller wrote. A value the node misstates gives no signature that the
same transaction with the true values would not get. A witness v0 signature commits to its own input's amount only
(BIP143). It is unchanged when another input is misstated, and good for no transaction when its own is. A taproot
signature commits to every input's amount and script (BIP341), and is good for no transaction with the true ones.
A legacy signature commits to no amount. In each case no error is said for the input, as in Core, which checks only a
signature that is not complete (`core:src/script/sign.cpp:1075`). Verified by: `a_foreign_input_the_node_misstates`
in `crates/rbw-wallet/src/tests/sign.rs` (an input that is not the wallet's, 40,000 satoshis less and a bitcoin more,
beside the wallet's P2WPKH and P2TR inputs: the P2WPKH signature is the honest one; the P2TR one verifies only with
the misstated amount; with the amount in `prevtxs` both are the honest ones; the outputs are the caller's).

### 4.3 Selection

**WT-420** MUST. Output grouping (`GroupOutputs`, at most `OUTPUT_GROUP_MAX_ENTRIES` = 100 per group,
core:src/wallet/spend.cpp:46, 568-684), the eligibility filter ladder of `AutomaticCoinSelection`
(core:src/wallet/spend.cpp:869-978), per-output-type attempts with mixing last (`AttemptSelection`, 698-723), and the
choice among BnB, Knapsack, CoinGrinder and SRD by least waste, more inputs on a tie (`ChooseSelectionResult`,
725-809), are Core's. BnB is skipped when the fee comes from outputs; CoinGrinder runs only above 3x the long-term
feerate; SRD adds `CHANGE_LOWER` (50000 sat) plus change fee to its target (core:src/wallet/coinselection.cpp:620;
core:src/wallet/coinselection.h:23-25). Verified by: `src/wallet/test/coinselector_tests.cpp`,
`src/wallet/test/coinselection_tests.cpp`, `src/wallet/test/group_outputs_tests.cpp`.

**WT-421** MUST. The ancestor and cluster limits that shape the filter ladder come from `getPackageLimits`, which
returns Core's ancestor and descendant counts (default 25 and 25, core:src/policy/policy.h:76-78;
core:src/wallet/spend.cpp:870-881). rbitcoin has cluster caps only (rbitcoin:docs/operator/operations.md:730,
139-140), so rbw uses Core's defaults, or the values of `-limitancestorcount` / `-limitdescendantcount` if the
launcher maps them. Verified by: `test/functional/wallet_basic.py` (long unconfirmed chains), `differential`.

**WT-422** MUST. When unconfirmed coins exist but spending them would break those limits, the error is
"Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the
mempool" (core:src/wallet/spend.cpp:942). Verified by: `test/functional/wallet_basic.py`.

**WT-423** MUST. Bump fees for unconfirmed inputs (the fee needed to lift low-feerate unconfirmed ancestors to the
target feerate) are computed with Core's `MiniMiner` semantics (`calculateIndividualBumpFees`,
`calculateCombinedBumpFee`, core:src/node/interfaces.cpp:705-723; used at core:src/wallet/spend.cpp:270, 512, 794).
rbitcoin has no RPC for this; rbw computes it from the node's mempool graph (04a, CC table). Failure is "Failed to
calculate bump fees, because unconfirmed UTXOs depend on an enormous cluster of unconfirmed transactions."
(core:src/wallet/spend.cpp:796, core:src/wallet/feebumper.cpp:86), but in `sendall` (WT-460). The node is asked only
about outputs whose transaction the wallet does not have in a block, for automatic and preselected inputs, `sendall`
and a bump alike; any other costs nothing. Core asks about all of them, and its own mempool knows no transaction of a
block. Here the answer comes from another process, and the wallet would pay what it says. Verified by:
`src/test/miniminer_tests.cpp`, `test/functional/wallet_spend_unconfirmed.py`,
`a_coin_of_a_block_has_no_ancestors_to_pay_for` in `crates/rbw-wallet/src/tests/send_rpc.rs`, and
`a_bump_pays_for_no_parent_of_a_block` in `crates/rbw-wallet/src/tests/bump_rpc.rs`.

### 4.4 Subtract fee from outputs

**WT-430** MUST. The fee is split equally among the chosen outputs and the remainder taken from the first of them;
an output that cannot pay its share fails "The transaction amount is too small to pay the fee", one left at dust
fails "The transaction amount is too small to send after the fee has been deducted"
(core:src/wallet/spend.cpp:1381-1383). Verified by: `test/functional/wallet_basic.py`,
`test/functional/wallet_fundrawtransaction.py`.

### 4.5 Version, sequence, locktime

**WT-440** MUST. Default sequence is `0xfffffffd` (`MAX_BIP125_RBF_SEQUENCE`, core:src/util/rbf.h:12) when the
transaction signals replaceability (coin control `m_signal_bip125_rbf`, else the wallet's `m_signal_rbf`), else
`0xfffffffe`. Explicit inputs given to `send` / `walletcreatefundedpsbt` / `sendall` get `0xfffffffd` when `rbf` is
unset or true, `0xfffffffe` when false with a non-zero locktime, `0xffffffff` otherwise, and `replaceable: true`
with a contradicting explicit sequence is `-8` "Invalid parameter combination: Sequence number(s) contradict
replaceable option" (core:src/rpc/rawtransaction_util.cpp:57-65, 161-185). Verified by:
`test/functional/wallet_send.py`, `test/functional/rpc_psbt.py`.

**WT-441** MUST. Anti-fee-sniping (`DiscourageFeeSniping`, core:src/wallet/spend.cpp:994-1048): when the tip is
current (not IBD and tip time >= now - 8 h, core:src/wallet/spend.cpp:980-992), `nLockTime` is the wallet's last
processed height, lowered by `randrange(100)` with probability 1/10 and floored at 0; when not current, 0. It is
skipped when the caller set a locktime or any input sequence. "Current" uses the wallet's processed tip, the node's
IBD answer (04a) and the mockable clock. Verified by: `test/functional/wallet_create_tx.py`.

**WT-442** MUST. `version` (send, sendall, walletcreatefundedpsbt) must lie in the standard range, else `-8`
"Invalid parameter, version out of range(%d~%d)" (core:src/rpc/rawtransaction_util.cpp:172-174). Version 3 caps
the weight at `TRUC_MAX_WEIGHT` (40000) and at `TRUC_CHILD_MAX_WEIGHT` (4000) when spending an unconfirmed parent
(core:src/policy/truc_policy.h:20-34; core:src/wallet/rpc/spend.cpp:676-680, 1434-1438, 1496-1499). Verified by:
`test/functional/wallet_v3_txs.py`.

### 4.6 Option tables

Fee units below are exact: `fee_rate` is **sat/vB with at most 3 decimals** (parsed with 3 decimals,
core:src/wallet/rpc/spend.cpp:228-229); `feeRate` is **BTC/kvB** (core:src/wallet/rpc/spend.cpp:563-575); amounts
are BTC.

**sendtoaddress** (core:src/wallet/rpc/spend.cpp:242-339)

| # | Name | Type | Default | Unit / note |
|---|---|---|---|---|
| 1 | `address` | string | required | |
| 2 | `amount` | amount | required | BTC |
| 3 | `comment` | string | none | stored as `comment` |
| 4 | `comment_to` | string | none | stored as `to` |
| 5 | `subtractfeefromamount` | bool | false | |
| 6 | `replaceable` | bool | wallet default | |
| 7 | `conf_target` | int | `-txconfirmtarget` (6) | blocks |
| 8 | `estimate_mode` | string | `"unset"` | `unset`, `economical`, `conservative` |
| 9 | `avoid_reuse` | bool | true | only with the `avoid_reuse` flag |
| 10 | `fee_rate` | amount | none | sat/vB |
| 11 | `verbose` | bool | false | `{txid, fee_reason}` |

**sendmany** (core:src/wallet/rpc/spend.cpp:341-435)

| # | Name | Type | Default | Unit / note |
|---|---|---|---|---|
| 1 | `dummy` | string | `""` | non-empty is `-8` "Dummy value must be set to """ |
| 2 | `amounts` | object | required | address to BTC |
| 3 | `minconf` | int | ignored | placeholder |
| 4 | `comment` | string | none | |
| 5 | `subtractfeefrom` | array | none | addresses |
| 6 | `replaceable` | bool | wallet default | |
| 7 | `conf_target` | int | `-txconfirmtarget` | blocks |
| 8 | `estimate_mode` | string | `"unset"` | |
| 9 | `fee_rate` | amount | none | sat/vB |
| 10 | `verbose` | bool | false | `{txid, fee_reason}` |

**fundrawtransaction** (core:src/wallet/rpc/spend.cpp:709-841; options parsed at 477-690): positional
`hexstring`, `options`, `iswitness`. Result `{hex, fee (BTC), changepos}`.

| Option | Type | Default | Unit / note |
|---|---|---|---|
| `add_inputs` | bool | true | |
| `include_unsafe` | bool | false | |
| `minconf` | int | 0 | negative is `-8` "Negative minconf" |
| `maxconf` | int | none | below minconf is `-8` "maxconf can't be lower than minconf: %d < %d" |
| `changeAddress` / `change_address` | string | automatic | invalid is `-5` "Change address must be a valid bitcoin address" |
| `changePosition` / `change_position` | int | random | out of range is `-8` "changePosition out of bounds" |
| `change_type` | string | `-changetype` | with a change address is `-8`; unknown is `-5` "Unknown change type '%s'" |
| `includeWatching` / `include_watching` | bool | false | ignored |
| `lockUnspents` / `lock_unspents` | bool | false | non-persistent locks |
| `fee_rate` | amount | none | sat/vB; bypasses the minimum-fee raise (`override_min_fee = true`, spend.cpp:836) |
| `feeRate` | amount | none | BTC/kvB; also bypasses it (spend.cpp:574); with `fee_rate`, `conf_target` or `estimate_mode` is `-8` |
| `subtractFeeFromOutputs` / `subtract_fee_from_outputs` | int array | `[]` | output indices before change |
| `input_weights` | array of `{txid, vout, weight}` | none | weight in WU, 165 to 400000 |
| `max_tx_weight` | int | 400000 | WU |
| `conf_target`, `estimate_mode`, `replaceable` | | as sendtoaddress | |
| `solving_data` | `{pubkeys, scripts, descriptors}` | empty | |

**send** (core:src/wallet/rpc/spend.cpp:1180-1301): positional `outputs`, `conf_target`, `estimate_mode`,
`fee_rate` (sat/vB), `options`, `version` (default 2). Result `{complete, txid?, hex?, psbt?}`. Options are the
fundrawtransaction set in snake_case plus: `add_inputs` (default false when `inputs` given, else true),
`add_to_wallet` (true), `inputs` (with optional `sequence`, `weight`), `locktime` (default: anti-fee-sniping),
`psbt` (automatic; implies `add_to_wallet = false`). The camelCase spellings `feeRate`, `changeAddress`,
`changePosition`, `lockUnspents`, `subtractFeeFromOutputs` are refused with `-8` (`PreventOutdatedOptions`,
core:src/wallet/rpc/spend.cpp:152-169). `fee_rate` does not bypass the minimum (`override_min_fee = false`,
spend.cpp:1295).

**sendall** (core:src/wallet/rpc/spend.cpp:1303-1588): positional `recipients` (addresses and `{address: amount}`
objects; at least one without amount), `conf_target`, `estimate_mode`, `fee_rate` (sat/vB), `options`. Options:
`add_to_wallet` (true), `fee_rate`, `include_watching` (ignored), `inputs`, `locktime`, `lock_unspents` (false),
`psbt`, `send_max` (false), `minconf` (0), `maxconf`, `version` (2), `conf_target`, `estimate_mode`, `replaceable`,
`solving_data`. Same outdated-option refusal as `send`.

**walletcreatefundedpsbt** (core:src/wallet/rpc/spend.cpp:1674-1817): positional `inputs`, `outputs`, `locktime`
(default 0), `options`, `bip32derivs` (true), `version` (2), `psbt_version` (2; only 0 or 2, else `-8` "The PSBT
version can only be 2 or 0"). Options are fundrawtransaction's camelCase set (`changeAddress`, `changePosition`,
`lockUnspents`, `subtractFeeFromOutputs`, `feeRate` BTC/kvB) plus `fee_rate` sat/vB, `add_inputs` (default false
when `inputs` given), `include_unsafe`, `minconf`, `maxconf`, `change_type`, `max_tx_weight`, `conf_target`,
`estimate_mode`, `replaceable`, `solving_data`. `fee_rate` bypasses the minimum (spend.cpp:1785). Result `{psbt,
fee (BTC), changepos}`.

**WT-450** MUST. Each table above: names, positions, defaults, types, units, aliases, refusals and result fields.
Verified by: `test/functional/wallet_basic.py`, `test/functional/wallet_sendmany.py`,
`test/functional/wallet_fundrawtransaction.py`, `test/functional/wallet_send.py`,
`test/functional/wallet_sendall.py`, `test/functional/rpc_psbt.py`, and the generated RPC matrix.

**WT-451** MUST. Fee instruction errors are Core's: `conf_target` with `fee_rate` is `-8` "Cannot specify both
conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an
explicit fee rate."; `estimate_mode` other than `unset` with `fee_rate` is `-8` "Cannot specify both estimate_mode
and fee_rate"; an unknown mode is `-8` `Invalid estimate_mode parameter, must be one of: "unset", "economical",
"conservative"`; `conf_target` outside `1..maximumFeeEstimationTargetBlocks()` is `-8` "Invalid conf_target, must
be between 1 and %u" (core:src/wallet/rpc/spend.cpp:218-240; core:src/common/messages.cpp:80-83;
core:src/rpc/util.cpp:379). In `send` and `sendall` (core:src/wallet/rpc/spend.cpp:46-66): `conf_target` or
`estimate_mode` both positional and in `options` is `-8` "Pass conf_target and estimate_mode either as arguments or
in the options object, but not both"; `fee_rate` in both places is `-8` "Pass the fee_rate either as an argument,
or in the options object, but not both"; a `conf_target` with the mode missing or `unset` is `-8` "Specify
estimate_mode". Verified by: `test/functional/wallet_send.py`,
`test/functional/wallet_basic.py`, `probe:max-conf-target`.

**WT-452** MUST. An explicit `fee_rate` turns replaceability on when the caller left it unset
(core:src/wallet/rpc/spend.cpp:230-231). Verified by: `test/functional/wallet_basic.py`.

**WT-453** MUST. `SendMoney` refuses external-signer and private-keys-disabled wallets with `-4`, shuffles
recipients, maps a creation failure to `-6` with Core's message, and commits (core:src/wallet/rpc/spend.cpp:171-202).
`FundTransaction` failures are `-4` with Core's message (core:src/wallet/rpc/spend.cpp:685-688). Verified by:
`test/functional/wallet_basic.py`, `test/functional/wallet_fundrawtransaction.py`.

**WT-454** MUST. `send`, `sendall` and `walletcreatefundedpsbt` build their PSBT as version 2 unless told otherwise
(core:src/wallet/rpc/spend.cpp:112, 1788-1796). Verified by: `test/functional/rpc_psbt.py`,
`probe:psbt-v2-default`.

### 4.7 sendall

**WT-460** MUST. `sendall` (core:src/wallet/rpc/spend.cpp:1377-1586): resolves the feerate first (a user feerate below
the minimum is `-8` "Fee rate (%s) is lower than the minimum fee rate setting (%s)." with the hint when the reason is
the required fee; fallback needed but disabled is `-4`); with `inputs` it refuses `send_max`, `minconf`, `maxconf`,
spent inputs and foreign inputs with Core's texts; otherwise it takes every available coin, skipping those that cannot
pay for themselves when `send_max`. It estimates the signed size, subtracts the size fee and the combined bump fee
(WT-423), refuses a fee above `-maxtxfee`, a non-positive effective value, weight above the cap, assigned amounts
above the inputs, and a negative remainder, each with Core's text; it splits the remainder equally among recipients
without amount, the remainder of the division to the first, and refuses dust outputs at the node's dust feerate. The
fee that is held to `-maxtxfee` is the size fee and the bump fee together, as `CreateTransaction` holds it. Core's
`sendall` compares the size fee alone. The two together are compared after every refusal of Core's, so that a call it
refuses has its answer, and one for which it makes a transaction above the cap has the fee error. A bump fee that
cannot be calculated is taken for nothing, as Core's `sendall` takes it (core:src/wallet/rpc/spend.cpp:1519-1520): the
size fee is then all that is paid. Verified by: `test/functional/wallet_sendall.py`, and
`sendall_counts_its_ancestors_against_the_limit` in `crates/rbw-wallet/src/tests/send_rpc.rs`.

### 4.8 Node policy the wallet depends on

| Wallet input | Core source | Taken from rbitcoin | Note |
|---|---|---|---|
| min relay feerate | mempool `min_relay_feerate`, default 100 sat/kvB (core:src/node/interfaces.cpp:756-760; core:src/policy/policy.h:36-84) | `getmempoolinfo.minrelaytxfee`, the configured value (rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:62; rbitcoin:docs/operator/operations.md:127) | not `getnetworkinfo.relayfee`, which is the constant 100 sat/kvB (rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:460) |
| incremental relay feerate | default 100 sat/kvB (core:src/node/interfaces.cpp:761-765) | `getmempoolinfo.incrementalrelayfee`, constant 100 sat/kvB (rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:23-25, 63) | |
| dust relay feerate | default 3000 sat/kvB (core:src/node/interfaces.cpp:766-770) | none: the node does not enforce dust (rbitcoin:docs/operator/operations.md:726) | WT-470 |
| mempool min feerate | `GetMinFee` (core:src/node/interfaces.cpp:751-755) | `getmempoolinfo.mempoolminfee` (rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:61) | |
| fee estimate | estimator manager (core:src/policy/fees/estimator_man.cpp:25-42) | `estimatesmartfee` (section 5) | |
| ancestor / descendant limits | 25 / 25 (core:src/policy/policy.h:76-78) | none | WT-421 |
| cluster check | `CheckPolicyLimits` (core:src/node/interfaces.cpp:733-740) | none | WT-471 |

**WT-470** MUST. The dust feerate is 3000 sat/kvB (`DUST_RELAY_TX_FEE`) unless the launcher maps `-dustrelayfee`;
dust thresholds use Core's `GetDustThreshold` (core:src/policy/policy.cpp:27-69). It applies to recipient checks,
change, `sendall` outputs and the discard feerate floor. Verified by: `test/functional/wallet_sendall.py`,
`test/functional/wallet_basic.py`.

**WT-471** MUST. `checkChainLimits` fails creation with "too many unconfirmed transactions in cluster"
(core:src/node/interfaces.cpp:733-740) when the new transaction's cluster in the node mempool would exceed the
cluster limits. rbw evaluates it against rbitcoin's live cluster caps (64 transactions, 101 kvB,
rbitcoin:docs/operator/operations.md:730) using `getmempoolcluster` of each unconfirmed parent
(rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1504-1506), under `-walletrejectlongchains` (default true,
core:src/wallet/wallet.h:105-148). Verified by: `differential`.

## 5. Fees

**WT-501** MUST. Feerate selection is `GetMinimumFeeRate` (core:src/wallet/fees.cpp:32-88):

1. Explicit feerate: used as given when `fOverrideFeeRate`; otherwise raised to the required feerate with reason
   "Minimum Required Fee".
2. Otherwise target = coin-control target or `-txconfirmtarget` (default 6); conservative = not replaceable, unless
   the mode says otherwise.
3. Estimate from the node. No estimate (feerate 0) means `-fallbackfee`, reason "Fallback fee", and an immediate
   return of 0 when the fallback is 0 (default 0, core:src/wallet/wallet.h:105-148).
4. Raised to the mempool minimum ("Mempool Min Fee"), then to the required feerate
   `max(-mintxfee, min relay)` ("Minimum Required Fee", core:src/wallet/fees.cpp:27-30).

Reason strings are Core's (core:src/common/messages.cpp:30-34) and are returned as `fee_reason` by verbose
`sendtoaddress` / `sendmany`. Verified by: `test/functional/wallet_fallbackfee.py`, `test/functional/wallet_basic.py`.

**WT-502** MUST. The node estimate is read with `estimatesmartfee <target> <mode>`, mode `conservative` or
`economical` from step 2. A result with `errors` and no `feerate` is "no estimate". rbitcoin validates the mode but
does not change the feerate by it (rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1190-1226), answers target 1
as 2 until its flow is warm (rbitcoin:docs/mempool-fee-estimation.md:16-23), and estimates 10-minute inclusion, not
Core's history (rbitcoin:docs/rpc.md:184). rbw MUST pass the mode through and MUST NOT emulate Core's estimator: the
resulting feerates are an inherited node dialect, recorded in the matrix. Verified by: `differential` (feerate
values excluded; selection logic and reasons compared).

**WT-503** MUST. `maximumFeeEstimationTargetBlocks()` is read as 1008 from rbitcoin's `estimatesmartfee` bound
(rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1126-1130). Core takes it from its estimators
(core:src/node/interfaces.cpp:746-750; core:src/policy/fees/estimator_man.cpp:105-108). Verified by:
`probe:max-conf-target`.

**WT-504** MUST. Wallet fee options and defaults (core:src/wallet/init.cpp:44-100; core:src/wallet/wallet.h:105-148):

| Option | Unit | Default | Rule |
|---|---|---|---|
| `-fallbackfee` | BTC/kvB | 0 (disabled) | 0 disables fallback |
| `-discardfee` | BTC/kvB | 0.0001 | WT-505 |
| `-mintxfee` | BTC/kvB | 0.00001 | part of the required feerate |
| `-maxtxfee` | BTC absolute | 0.1 | must be >= the min relay fee for a 1000-vbyte tx, else Core's start error (core:src/wallet/wallet.cpp:3096) |
| `-consolidatefeerate` | BTC/kvB | 0.0001 | long-term feerate for waste |
| `-maxapsfee` | BTC absolute | 0 | WT-403 |
| `-txconfirmtarget` | blocks | 6 | |
| `-spendzeroconfchange` | bool | 1 | WT-201 |
| `-walletrejectlongchains` | bool | 1 | debug-only option |
| `-walletrbf` | bool | 1 | deprecated: "-walletrbf is deprecated and will be fully removed in the next release." (core:src/wallet/wallet.cpp:3122; core:src/wallet/init.cpp:77) |
| `-avoidpartialspends` | bool | 0 | forced on for `avoid_reuse` wallets |

`-paytxfee` and `settxfee` do not exist at 32.1 (no match in `src/`). Verified by:
`test/functional/wallet_fallbackfee.py`, `test/functional/wallet_create_tx.py`,
`test/functional/wallet_deprecated_rbf.py`, `test/functional/wallet_groups.py`.

**WT-505** MUST. The discard feerate is `min(estimate at the maximum target, -discardfee)`, or `-discardfee` when
there is no estimate, then at least the dust feerate (core:src/wallet/fees.cpp:90-100). The estimate at the maximum
target is `estimatesmartfee 1008 economical` on rbitcoin. Verified by: `test/functional/wallet_create_tx.py`,
`differential`.

**WT-506** MUST NOT. rbw does not accept `-paytxfee`, `settxfee`, or any fee option Core 32.1 lacks; such a flag is
refused at start, as Core refuses an unknown option. Verified by: `probe:paytxfee-refused`.

**WT-507** MUST. Every feerate the **node** reports is capped at `-rbwmaxfeerate` (default 0.01 BTC/kvB = 1000 sat/vB;
`07-launcher.md` §2.4). The cap applies to `estimatesmartfee`, `getmempoolinfo`'s `mempoolminfee` and `minrelaytxfee`
(the relay minimum, §4), the incremental relay fee and the fee used as the `-maxtxfee` comparison floor. A node that
reports more is capped at the ceiling, the wallet logs a warning naming the option and the reported rate, and the capped
value is used. The cap does not apply to a feerate the user set explicitly (`-mintxfee`, a `fee_rate` in `send`'s
options, `settxfee`-style explicit rates), which is bounded only by `-maxtxfee`. The user's own `-minrelaytxfee` is such
a rate: when it is above the ceiling, `minrelaytxfee` and `mempoolminfee` are capped at it instead, since a wallet that
paid less would make transactions that the user's own node refuses. It raises the cap of nothing else. Rationale: the
node is trusted for chain validity, not for what the user should pay; a compromised or broken estimator must not be able
to make the wallet sign transactions that overpay. Core has no such cap; this is an rbw addition. The dust rate is not
the node's: the operator sets it, as the launcher's `-dustrelayfee` (WT-470). It is capped where it enters the discard
rate, and the dust checks use it as set; they can only refuse a transaction, never raise its fee. Verified by: a unit
test per capped source, each with a node that reports 2 BTC/kvB: `an_estimate_is_capped`,
`the_mempool_minimum_is_capped`, `the_relay_minimum_is_capped`, `the_dust_rate_is_capped` and
`the_floor_of_maxtxfee_is_capped` in `crates/rbw-wallet/src/tests/node_rates.rs`, and for the incremental relay fee
`floors_of_a_bump_are_capped` in `crates/rbw-wallet/src/tests/bump_rpc.rs`; the rates the user sets, by
`rates_the_user_set_are_not_capped` and `the_users_own_relay_minimum_is_not_capped`. Not built (2026-12-20):
`differential` fee cases with a node that reports an inflated `estimatesmartfee`.

## 6. Fee bumping

**WT-601** MUST. Preconditions, in Core's order and with Core's texts and codes (core:src/wallet/feebumper.cpp:24-58):
wallet descendants (`-8` "Transaction has descendants in the wallet"); node mempool descendants (`-8` "Transaction
has descendants in the mempool"); mined or conflicted (`-4` "Transaction has been mined, or is conflicted with a
mined transaction"); already bumped (`-4` "Cannot bump transaction %s which was already bumped by transaction %s");
for `bumpfee`, foreign inputs (`-4` "Transaction contains inputs that don't belong to this wallet"). There is no
BIP125 signalling precondition at 32.1. Unknown txid is `-5` "Invalid or non-wallet transaction id". Verified by:
`test/functional/wallet_bumpfee.py`.

**WT-602** MUST. Target feerate without a user feerate (`EstimateFeeRate`, core:src/wallet/feebumper.cpp:120-145):
old feerate (fee / vsize) + 1 sat/kvB + `max(node incremental, 5000 sat/kvB)`, at least `GetMinimumFeeRate`.
`WALLET_INCREMENTAL_RELAY_FEE` is 5000 sat/kvB (core:src/wallet/wallet.h:105-148). With a user feerate,
`CheckFeeRate` (core:src/wallet/feebumper.cpp:61-118) refuses: below the mempool minimum ("New fee rate (%s) is lower
than the minimum fee rate (%s) to get into the mempool -- "...), total fee below `old_fee + incremental x size`
("Insufficient total fee %s, must be at least %s (oldFee %s + incrementalFee %s)"), below the required fee
("Insufficient total fee (cannot be less than required fee %s)"), above `-maxtxfee` ("Specified or calculated fee
%s is too high (cannot be higher than -maxtxfee %s)"). The combined bump fee of unconfirmed inputs (WT-423) is added
first. Verified by: `test/functional/wallet_bumpfee.py`, `src/wallet/test/feebumper_tests.cpp`.

**WT-603** MUST. These checks run in rbw even though rbitcoin would admit a replacement by feerate alone
(rbitcoin:COMPAT.md:99; rbitcoin:docs/operator/operations.md:728). The node's incremental feerate is 100 sat/kvB
(rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:63). Verified by: `test/functional/wallet_bumpfee.py`.

**WT-604** MUST. The replacement (`CreateRateBumpTransaction`, core:src/wallet/feebumper.cpp:160-330) keeps every
original input, may add confirmed inputs only (`m_min_depth = 1`), reuses the detected or given change output,
turns change into a fee-subtracting recipient when there are no other recipients, and refuses `outputs` together
with `original_change_index` ("The options 'outputs' and 'original_change_index' are incompatible. ..."), a change
index out of range, and an input already spent ("%s:%u is already spent"). Creation failure is "Unable to create
transaction." plus the cause. Verified by: `test/functional/wallet_bumpfee.py`.

**WT-605** MUST. RPC surface (core:src/wallet/rpc/spend.cpp:962-1178):

| Option | Type | Default | Unit / note |
|---|---|---|---|
| `conf_target` (`confTarget` deprecated alias; both is `-8`) | int | `-txconfirmtarget` | blocks |
| `fee_rate` | amount | none | sat/vB; does not bypass the minimum |
| `replaceable` | bool | true | `0xfffffffd`, else `0xfffffffe` |
| `estimate_mode` | string | `"unset"` | |
| `outputs` | array | `[]` | empty array is `-8` "Invalid parameter, output argument cannot be an empty array" |
| `original_change_index` | int | detect | |
| `psbt_version` (psbtbumpfee only) | int | 2 | 0 or 2 |

`bumpfee` on a private-keys-disabled wallet without external signer is `-4` "bumpfee is not available with wallets
that have private keys disabled. Use psbtbumpfee instead."; signing failure is "Transaction incomplete. Try
psbtbumpfee instead." (external signer) or "Can't sign transaction."; the result is `{txid | psbt, origfee, fee,
errors}` with fees in BTC. Verified by: `test/functional/wallet_bumpfee.py`.

**WT-606** MUST. Commit of a bump stores the original's `comment`/`to` and `replaces_txid`, broadcasts per section 7,
then runs `MarkReplaced` (core:src/wallet/feebumper.cpp:352-381). Verified by: `test/functional/wallet_bumpfee.py`.

**WT-608** MUST. The value and script of every input come from the wallet's record of that output, when the
wallet has one, and else from the transaction that made the output, fetched by its txid (`find_transactions`, `04a`
section 1) and checked against it, which commits to them. They never come from the node's word. Whether an input is
*spent* comes from the node, always, because the node holds the UTXO set: the bump asks `gettxout` for every input,
and a coin the node does not have refuses with "%s:%u is already spent" (WT-604), before any fee is computed. Core
takes values from the node (`core:src/wallet/feebumper.cpp:160-330` via `Chain::findCoins`); rbw does not, because a
node that overstates an input inflates `old_fee`, the estimated rate and the replacement's fee, and one that
understates an input the wallet has no record of makes the replacement pay the understatement as fee beyond the fee it
reports and beyond -maxtxfee, which judges only the reported fee. A foreign input reaches the fee only in
`psbtbumpfee`: `bumpfee` refuses a transaction whose inputs are not all the wallet's ("Transaction contains inputs that
don't belong to this wallet", `core:src/wallet/feebumper.cpp:48-55`; `require_mine` is `!want_psbt`,
`core:src/wallet/rpc/spend.cpp:1118`), once the coins have been looked up, and so does rbw. When the node does not give
the transaction that made a foreign input (withheld, or pruned), or gives one with another txid, the bump is refused
after those checks with `-4` "Unable to create transaction. Not found pre-selected input COutPoint(%s, %u)": the
refusal Core's `CreateTransaction` gives a preselected input that is neither the wallet's nor given
(`core:src/wallet/spend.cpp:294`), which the bump makes an RPC_WALLET_ERROR (`core:src/wallet/feebumper.cpp:316-319`).
The PSBT of `psbtbumpfee` is filled from the wallet alone, as Core fills it (`core:src/wallet/rpc/spend.cpp:1154-1156`;
`CWallet::FillPSBT`, `core:src/wallet/wallet.cpp:2228-2273`): a foreign input whose transaction is not the wallet's
carries neither `witness_utxo` nor `non_witness_utxo`. Verified by:
`values_of_inputs_are_the_wallets` in `crates/rbw-wallet/src/tests/bump_rpc.rs` (the fake node reports a coin of the
wallet's with a bitcoin more and another script; `origfee`, the bump fee and the PSBT's input stay the record's),
`descendants` there (a coin the node does not have is "already spent"), `a_foreign_input_the_node_understates` there
(40,000 satoshis less with -maxtxfee at 10,000 satoshis: `origfee` is the 1,000 paid, the replacement pays the fee it
reports, under the cap, and the PSBT carries nothing for the foreign input), `a_foreign_input_the_node_overstates` there (50,000 and 5,000 satoshis more: `bumpfee`
refuses; `psbtbumpfee` gives what an honest node gets) and `a_foreign_input_whose_transaction_is_withheld` there (the
node withholds the transaction, or gives another for its txid: refused).

**WT-609** MUST. The maximum-fee check (`-maxtxfee`, `check_result`) runs before the transaction is signed; a
transaction the wallet refuses to commit is never signed. In `CreateTransaction` this changes Core's order on purpose
(the maintainer, 2026-12-21): Core signs first and compares the fee last (§4.1 step 13;
`core:src/wallet/spend.cpp:1407-1421`), so a transaction above the cap that also fails to sign, or weighs more than
`MAX_STANDARD_TX_WEIGHT`, gets "Signing transaction failed" or "Transaction too large" from Core and the fee error
here. Below the cap the order and the answers are Core's; `sendall` and the bump path compare before signing in Core
too. Verified by: `nothing_above_maxtxfee_is_signed` in
`crates/rbw-wallet/src/tests/signer.rs` (above the cap, `send`, `sendall` and `bumpfee` are refused and the external
signer is never asked; `CreateTransaction` with a signature, as `sendtoaddress` and `sendmany` call it, refuses
before it tries to sign).

**WT-610** MUST. The `mempoolminfee` the bump path compares against is the capped value of WT-507, with the user's own
`-minrelaytxfee` above the ceiling as there; the incremental relay fee from the node is capped likewise. The cap never
raises a floor: a capped floor is simply not raised by the node. Verified by: `floors_of_a_bump_are_capped` in
`crates/rbw-wallet/src/tests/bump_rpc.rs` (a node reporting an inflated `mempoolminfee` and incremental relay fee, with
and without a `fee_rate`; a minimum under the ceiling stands), `the_users_own_floor_of_a_bump_is_not_capped` there, and
`the_mempool_minimum_is_capped` in `crates/rbw-wallet/src/tests/node_rates.rs`.

## 7. Commit and broadcast

**WT-701** MUST. `CommitTransaction` (core:src/wallet/wallet.cpp:2357-2402) adds the transaction as Inactive with
`comment`, `to`, `replaces_txid` and order-form messages, marks the spent coins' parents dirty, and returns at once
when broadcasting is off. Otherwise it submits with "mempool and broadcast to all" (wallet.cpp:2398); a refusal is
logged ("Transaction cannot be broadcast immediately") and the RPC still returns the txid. Verified by:
`test/functional/wallet_basic.py`, `test/functional/wallet_resendwallettransactions.py`.

**WT-702** MUST. `SubmitTxMemoryPoolAndRelay` (core:src/wallet/wallet.cpp:2050-2091) refuses when broadcasting is
off, the transaction is abandoned, coinbase, or has non-zero depth; on node acceptance it sets InMempool. On
rbitcoin the submission is `sendrawtransaction` (04a). Verified by:
`test/functional/wallet_resendwallettransactions.py`.

**WT-703** MUST. Core passes `-maxtxfee` to the node as an absolute fee cap (core:src/wallet/wallet.cpp:2088;
core:src/node/transaction.cpp:32-140), while rbitcoin's `sendrawtransaction` takes `maxfeerate` in BTC/kvB, refuses
values >= 1 with `-8`, and treats 0 as unlimited (rbitcoin:docs/rpc.md:183). rbw therefore checks
`fee <= -maxtxfee` itself, with fee from the wallet's own prevouts or the node's coin answer (04a `findCoins`), and
fails with `TransactionError::MAX_FEE_EXCEEDED` text when over; it then submits with `maxfeerate = 0`. When an input
value is unknown it submits without `maxfeerate`, so the node's default 0.10 BTC/kvB applies. Verified by:
`test/functional/wallet_bumpfee.py` (maxtxfee case), `differential`.

**WT-704** MUST. `-walletbroadcast` (default 1) gates every submission; `-blocksonly` soft-sets it to 0
(core:src/wallet/init.cpp:72, 95-97). Verified by: `test/functional/wallet_basic.py`.

**WT-705** MUST. Rebroadcast: a scheduler tick every minute (core:src/wallet/load.cpp:173) calls
`MaybeResendWalletTxs` (core:src/wallet/wallet.cpp:2184-2191), which resubmits when broadcasting is on, the node is
ready to broadcast (not loading blocks, not IBD), and the node clock has passed `m_next_resend`
(core:src/wallet/wallet.cpp:2103-2118). The next resend is drawn uniformly from `[now + 12 h, now + 36 h]`
(core:src/wallet/wallet.cpp:2120). Resubmitted are `isUnconfirmed` transactions received at least 300 s before the
wallet's `m_best_block_time`, in insertion order (core:src/wallet/wallet.cpp:2147-2180). `m_best_block_time` is the
mockable clock at the last tip update (core:src/wallet/wallet.cpp:1646-1649). Verified by:
`test/functional/wallet_resendwallettransactions.py`.

**WT-706** MUST NOT. rbw does not submit at wallet load or after `importdescriptors` on any chain but regtest. Core
adds those transactions to its mempool *without* relaying them (`MEMPOOL_NO_BROADCAST`,
core:src/wallet/wallet.cpp:3366; core:src/wallet/rpc/backup.cpp:425; core:src/node/transaction.cpp:129-131).
rbitcoin has no submit that skips relay (`sendrawtransaction` is live accept and tracks unbroadcast,
rbitcoin:docs/rpc.md:177, 183), so submitting would announce the wallet's transactions at startup. rbw instead reads
their mempool state from the node (04a section 6) and leaves them to the WT-705 timer. On regtest it MAY submit, so
harnesses that restart nodes with `-persistmempool=0` see Core's mempool contents. Verified by:
`probe:startup-resubmit-no-relay`, `rbw-wallet` `what_a_load_sends`, `test/functional/wallet_balance.py`.

## 8. Notifications (`-walletnotify`)

**WT-801** MUST. `-walletnotify=<cmd>` runs on every `AddToWallet` call, including one that changes nothing
(core:src/wallet/wallet.cpp:1156-1198). That is: every block-connected, block-disconnected, mempool-added and
conflict-removed sync of a relevant transaction, every rescan hit, `CommitTransaction`
(core:src/wallet/wallet.cpp:2371) and `importprunedfunds` (core:src/wallet/rpc/backup.cpp:86). It does not run for
`MarkConflicted`, `AbandonTransaction`, `MarkReplaced`, or mempool removals with reasons other than `CONFLICT`,
which update records without `AddToWallet` (core:src/wallet/wallet.cpp:1003-1044, 1342-1444, 1501-1568). Verified by:
`test/functional/feature_notifications.py`, `probe:walletnotify-nochange`.

**WT-802** MUST. Substitutions (core:src/wallet/wallet.cpp:1174-1193; core:src/wallet/init.cpp:75): `%s` txid;
`%b` confirming block hash or `unconfirmed`; `%h` confirming height or `-1`; `%w` the wallet name,
shell-escaped by wrapping in single quotes and replacing each `'` with `'"'"'` (core:src/common/system.cpp:39-44);
`%w` is not substituted on Windows. The command runs through `system()` on a detached thread and a non-zero status
is only logged (core:src/common/system.cpp:47-55). Verified by: `test/functional/feature_notifications.py`.

**WT-803** MUST. In rbw the command is executed by rbw-launcher's exec broker (plan, architecture), never by
rbw-walletd. walletd sends the already-substituted command string; the broker runs it with `/bin/sh -c` semantics
matching `system()`, without waiting for completion and without ordering guarantees between commands, as Core.
Verified by: `test/functional/feature_notifications.py`.

**WT-804** MUST. Notification timing follows wallet processing, which follows the 04a sync barrier: a command for a
block-confirmed transaction is issued after the wallet has processed that block. Verified by:
`test/functional/feature_notifications.py` (waits for one file per block).

## RPC to section

| RPC | Section |
|---|---|
| `abandontransaction` | 1.5, 3.2 |
| `abortrescan` | 04a section 5 |
| `bumpfee`, `psbtbumpfee` | 6 |
| `fundrawtransaction` | 4.6 |
| `getbalance`, `getbalances` | 2 |
| `getreceivedbyaddress`, `getreceivedbylabel` | 2 |
| `gettransaction` | 3.1, 3.2 |
| `getwalletinfo` (`txcount`, `scanning`, `lastprocessedblock`) | 04a sections 3, 5 |
| `importprunedfunds`, `removeprunedfunds` | 3.2, WT-345 |
| `listaddressgroupings` | 2, 3.2 |
| `listlockunspent`, `lockunspent` | 3.2 |
| `listreceivedbyaddress`, `listreceivedbylabel` | 3.2 |
| `listsinceblock` | 3.2 |
| `listtransactions` | 3.2 |
| `listunspent` | 3.2, 4.2 |
| `rescanblockchain` | 04a section 5 |
| `send`, `sendall`, `sendmany`, `sendtoaddress` | 4, 5, 7 |
| `signrawtransactionwithwallet` | 4.2 (prevouts via `findCoins`, 04a; WT-412) |
| `simulaterawtransaction` | 3.2 |
| `walletcreatefundedpsbt` | 4.6 |
| `walletprocesspsbt` | 7 (barrier only; signing is spec 03c) |

## Facts to confirm on the 32.1 binary

| Probe | Question | Expected from source |
|---|---|---|
| `probe:getbalances-shape` | Field set of `getbalances` on a fresh wallet, with and without `avoid_reuse` | `mine.{trusted, untrusted_pending, immature, nonmempool}`, `used` only with `avoid_reuse`, `lastprocessedblock`; no `watchonly` |
| `probe:deprecatedrpc-bip125` | Is `bip125-replaceable` absent from `gettransaction` without the flag and present with it? | absent / present |
| `probe:max-conf-target` | Error text of `estimatesmartfee 1009` and of `sendtoaddress` with `conf_target=1009` on a fresh regtest node | "Invalid conf_target, must be between 1 and N"; N not read from source. Found: 1008 |
| `probe:psbt-v2-default` | Global version of a PSBT from `walletcreatefundedpsbt` and `send` with `psbt: true` | 2 |
| `probe:walletnotify-nochange` | Number of `-walletnotify` runs for one wallet tx seen in the mempool, then mined, then the same block re-announced by a no-op rescan | one per `AddToWallet`, including no-change |
| `probe:startup-resubmit-no-relay` | After restart with `-persistmempool=0`, is a wallet tx back in the node mempool, and is it sent to a connected peer before the resend timer? | in mempool; not relayed |
| `probe:paytxfee-refused` | Start with `-paytxfee=0.0001`: refused, ignored, or warned? | not determined from source. Found: refused |

## Unverified

- (Closed: `maximumFeeEstimationTargetBlocks()` is 1008 on a fresh node, `probe:max-conf-target`, and `-paytxfee` is
  refused at the start, `probe:paytxfee-refused`.)
- Field order of `WalletTxToJSON` for every combination of optional fields; WT-301 states the code path, the order is
  left to `differential`.
- Whether rbitcoin's `getmempoolentry.descendantcount` counts the entry itself; WT-601 uses
  `getmempooldescendants` (an exclusive walk, rbitcoin:docs/rpc.md:192) to avoid relying on it.
- Exact rbitcoin `getmempoolcluster` request shape for an arbitrary txid (WT-471 cites only its result fields).
- The behaviour of `-walletnotify` for a re-delivered block after a node restart (WT-801).
