# 04 Chain sync: following a stock rbitcoin node

Core's wallet lives inside the node: it is called synchronously for every block and every mempool change, and its
RPCs can wait until the wallet has caught up with validation. `04a-core-wallet-chain-contract.md` states that
contract item by item. This document says how the wallet meets each item from the outside, over the node's
JSON-RPC, and where it cannot be exact, what the stated bound is.

This is the main technical risk of the project. A wallet that is one block or one mempool transaction behind when
it answers looks correct in a demo and fails every test that mines and then reads a balance.

## 1. What the node offers (pinned facts)

| Need | Node surface | Source |
|---|---|---|
| Tip, headers | `getbestblockhash`, `getblockcount` (both "wait for the in-flight tip-accept job (not the rest of a catch-up burst)"), `getblockheader` (a stored header off the active chain returns `confirmations: -1`), `getblockhash` | `rbitcoin:docs/rpc.md:167-168` |
| Block bodies | `getblock` verbosity 0-3; at `pruneheight` and below verbosity 0 and 2 answer `-1` `Block not available (pruned data)` | `rbitcoin:docs/rpc.md:168` |
| Tip wake-up | `waitfornewblock`, `waitforblock`, `waitforblockheight`; while waiting they hold neither a work-queue slot nor a disk permit | `rbitcoin:docs/rpc.md:64`, `:203` |
| Historical filters | `getblockfilter` `basic`, only with `--block-filter-index`; a sealed height is served, an unsealed best-chain gap is refused with "still in the process of being indexed" | `rbitcoin:docs/rpc.md:63`, `:197` |
| Index state | `getindexinfo` lists `basic block filter index` with `synced` and `best_block_height` when the flag is on; the scripthash index is not listed | `rbitcoin:docs/rpc.md:199` |
| Mempool listing | `getrawmempool false true`: txids plus `mempool_sequence`, "from one read of the pool"; the sequence starts at 1 at node start and advances on every add and removal; `-10` for a nonempty pool before maintenance | `rbitcoin:docs/rpc.md:177` |
| Mempool spends | `gettxspendingprevout`: the live mempool spender of each outpoint | `rbitcoin:docs/rpc.md:195` |
| Mempool removals | Esplora `GET /mempool/removed`: sequence, txid, Core's removal reason, replacement txid | `rbitcoin:docs/rpc.md:177`, `rbitcoin:docs/operator/interfaces.md:235-262` |
| Transactions | `getrawtransaction` by txid with no txindex flag (mempool and confirmed); pruned heights answer Core's no-txindex `-5` | `rbitcoin:docs/rpc.md:179` |
| Coins | `gettxout` with the mempool overlay | `rbitcoin:docs/rpc.md:198` |
| Broadcast | `sendrawtransaction`; refused while the node is in IBD or its tip is not ready ("relay disabled") | `rbitcoin:docs/rpc.md:183` |
| Reorg tools (tests) | `invalidateblock`, `reconsiderblock`, `generate*`, `setmocktime` (regtest) | `rbitcoin:docs/rpc.md:187`, `:204`, `:206` |
| Side branches | "Side tips are not kept across a restart" | `rbitcoin:docs/rpc.md:200` |
| Capacity | 16 in-flight RPCs by default (`--rpc-work-queue`), HTTP 503 `Work queue depth exceeded` when full; one POST is one slot, and a JSON-RPC array is still one slot; 256 connections per listener | `rbitcoin:docs/rpc.md:64`, `:80-89` |
| Availability | RPC "binds before a catch-up that may wait for peers ...; otherwise it binds after catch-up and the scripthash materialize". Until then clients get connection refused. No `-28` exists in the node's RPC crate (searched at the pin) | `rbitcoin:docs/operator/operations.md:547-560`, `rbitcoin:crates/rbitcoin-node/src/run.rs:1507-1510` |
| Health | `/healthz`, `/readyz`, `/progress` on `--health-listen`, in every phase | `rbitcoin:docs/operator/operations.md:545-660` |

What the node does not offer, and this design therefore replaces: push notification of blocks or transactions
(no ZMQ, `rbitcoin:docs/wallets.md:233-242`), `syncwithvalidationinterfacequeue`, a cheap "has the mempool
changed" signal (the sequence number only arrives together with the whole txid list), `scantxoutset` and any UTXO
set (`rbitcoin:docs/rpc.md:217`).

## 2. Capabilities

The follower discovers what the node can do when it attaches and again after every node restart.

| Capability | Detected by | Enables |
|---|---|---|
| `BASE` | `getblockchaininfo` answers | everything in this document's baseline |
| `FILTERS` | `getindexinfo` shows `basic block filter index`, done or not: Core asks no more (`core:src/node/interfaces.cpp:588-591`), and a block without a filter is read (CS-042, rule 2) | filter-driven historical rescans (§5) |
| `ESPLORA` | an Esplora address is configured and `/blocks/tip/hash` answers | removal reasons (§6.4) |
| `SHINDEX` | Electrum or Esplora is configured and a scripthash query does not answer "scripthash index disabled" | the optional accelerators (§6.6, §5.5) |
| `HEALTH` | a health address is configured | warmup text (§8) |

- **CS-001** The baseline (tip following, rescans without filters, mempool tracking, the barrier) MUST work with
  `BASE` alone. No capability beyond `BASE` may be required for correctness. Verified by: the Core functional
  tranche run against a node started with no index flags.
- **CS-002** At attach the follower MUST compare the node's genesis hash (`getblockhash 0`) and `chain` with the
  network of every wallet it loads, and refuse a wallet of another network with Core's cross-chain error
  (`04a` startup-attach section; `05` application id). Verified by: Core `wallet_crosschain.py`.
- **CS-003** `getblockchaininfo.pruned` and `pruneheight` MUST be re-read whenever a block fetch fails with the
  pruned error, never cached across it. The node says `Block not available (pruned data)` of a block of its active
  chain only. Of any other block whose body it does not have it says `Block not available (not fully downloaded)`
  (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1329-1348`), a block that left the active chain and whose body
  it pruned among them.

## 2a. Where the follower runs

There is one wallet process per loaded wallet, and none of them has network access (`00` §9, `06` §3). The node
is followed once, by one process, for all of them.

- **CS-005** One `rbw-chain` process holds the only node link used for chain following. It keeps the header
  chain it has walked, a bounded cache of block bodies and filters, and the mempool's txid set with the
  transactions it has fetched. It holds no wallet data: no descriptor, script, key, label or balance.
- **CS-006** A wallet process asks `rbw-chain`, over a socketpair set up by the launcher, for all it needs: the tip
  and headers back to the fork point, block bodies, the mempool's list and its transactions, and the rest of CS-086.
  Nothing is sent unasked. A wallet process that has nothing to do waits for a tip (CS-086), which costs the node
  nothing: all of them wait for the one follower.
- **CS-007** Matching against a wallet's scripts happens only in that wallet's process. A wallet process asks for every
  new mempool transaction and for every new block but those from before the wallet's birth (CS-033), so `rbw-chain`
  does not learn which mattered. It learns only what is asked about: outpoints, txids and block ranges, with the first
  block that is read about when the wallet was made, and in a rescan with filters (CS-042) the blocks whose filter
  matched. It MUST NOT log them.
- **CS-008** The barrier (§7) is made by the wallet's process with the questions of CS-086. `rbw-chain` answers those of
  several wallets about the same block from its cache (CS-005).

Everywhere below, "the follower" is `rbw-chain` for what is fetched from the node and the wallet's own process
for what is applied to the wallet.

As built at step S21 of `docs/m0-plan.md`, `rbw-chain` is a process of the launcher's (`07` LA-218) that follows the
node's tip with the walk of §4.2, reports tips and warnings to the launcher for its notify hooks (`07` LA-124), keeps a
64 MiB cache of raw blocks in memory, and answers the questions of `rbw-util` (CS-085). Step W4 of `docs/m1-plan.md`
added those of the wallet processes (CS-086). The header chain it has walked (CS-005) is a table by height from the
genesis block on, as far as somebody asked, of each block's hash and greatest time. It is read in batches of hashes and
raw headers, and a header is taken in only when its bytes name the table's last block as its parent, so each block in it
has its true ancestors below it; the last 2016 are found by hash. A wallet process asks the way to the node's best block
as that block's ancestors from its own last block on, and `rbw-chain` answers from the table: the wallets of a barrier
cost the node one walk, and a block that several of them ask for at once is read once. Blocks that are older than the
wallet it passes over on the table's word, without reading them (CS-033). What the table says of a block
is true of it after the block has left the active chain: its ancestors and its greatest time never change. Filters
are not built yet, and neither are a cache of the mempool's transactions and a batch of the barriers of several
wallets: each wallet asks the node for the best block and the mempool's list itself.

## 3. State

Per loaded wallet:

- **Live cursor**: hash and height of the last block the wallet has fully processed.
- **Recent chain**: for the last `RECENT` processed blocks (default 2016), hash, parent hash and height. It lets a
  reorg be resolved without asking the node about blocks it may have forgotten.
- **Per wallet transaction**: Core's state (`03b`): the confirming block hash, height and index, or the conflicting
  block hash and height, or in-mempool, inactive, abandoned.
- **Mempool view**: the set of txids last seen, the `mempool_sequence` it was read at, and the wallet's own
  unconfirmed transactions.
- **Rescan cursor**: only while a rescan runs (§5).

- **CS-010** The best-block record written to the wallet file is Core's locator of the live cursor
  (`05-wallet-file-format.md`). It MUST NOT be advanced past a block unless every descriptor of the wallet was
  scanned up to that block, over its range as it was at scan time. Core trusts the record and will not rescan
  below it.
- **CS-012** A rescan that starts below the live cursor (an `importdescriptors` with an old timestamp,
  `rescanblockchain`) would leave that record ahead of what was scanned for the new descriptor: after a crash,
  Core, trusting the record, would never scan the import's history. Core itself has this gap (its import rescan
  does not save progress, `core:src/wallet/wallet.cpp:1857-1877`). We close it for `importdescriptors`: before
  the import is stored, the record is lowered to the block before the rescan's start block, it follows the
  rescan cursor while the rescan runs (about once a minute, as the scan of a load does), and it returns to the
  live cursor only when the rescan completes. A lower record costs a later opener a longer scan and can never
  hide a transaction. After `abortrescan`, and when the call answers that the rescan failed, the record returns
  to the live cursor, which is the state Core leaves and the caller knows of. `rescanblockchain` stores nothing
  and says itself when it was cut short, so it does not lower the record.
  As built (`rbw-wallet` `State::leave_unread`): while blocks of an import are unread, every write of the record
  writes the lowered one, so that a new block does not raise it. That lasts beyond the call when the call failed
  because the node went away. Then a later rescan without a stop height that begins at or below the first unread
  block ends it, and so does the next load. With a node that has pruned, the record is not lowered: the start
  block can be gone by the next load, which then refuses the wallet (`04a` section 4), and the call that is cut
  short names `rescanblockchain` instead.
  Verified by: `rbw-wallet` `an_import_that_the_end_of_the_process_cuts_short`,
  `an_import_that_is_cut_short_with_a_node_that_prunes`, `an_import_that_the_node_cuts_short`,
  `an_import_whose_end_the_caller_knows`; `roundtrip` (kill `rbw-walletd` mid-rescan, open the wallet in Core,
  compare with a clean Core rescan); `differential` of the record after a completed rescan.
- **CS-011** The recent chain and mempool view are rebuildable. They live outside `wallet.dat` and MUST be safe to
  delete.

## 4. Following the tip

### 4.1 Wake-ups

The follower re-examines the tip when any of these happens:

1. `waitforblockheight(cursor.height + 1, timeout)` returns. It costs the node no work-queue slot while it waits. The
   timeout is never 0: Core waits without limit then (`core:src/rpc/blockchain.cpp:460`, `:492-499`) and the node
   returns at once. The node waits at most 120 s whatever it is asked
   (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1698-1701`; `rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:20`).
2. A short timer fires (default 2 s). This is what catches a reorg to a same-height or lower tip, which the
   height wait cannot see.
3. The barrier runs (§7).
4. The edge reports that a proxied call on the rewrite list returned (`generate*`, `invalidateblock`,
   `reconsiderblock`, `submitblock`).

`waitfornewblock` is not used yet. Since 0.10.1 it takes Core's `current_tip`
(`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1787-1810`), so it returns on every change of the tip, a reorg to the
same height among them, and one call could do the work of the first two rows. Up to 0.10.0 it took a timeout alone, and a
block that arrived between two calls was missed. Measured at the pin (§11): across a reorg to the same height
`waitforblockheight` answers only when its time is up, and `waitfornewblock` at once.

### 4.2 The walk

```
best = getbestblockhash
if best == cursor.hash: done
walk: h = best
      until h is in the recent chain (the fork point):
          hdr = getblockheader(h); remember (h, hdr.previousblockhash, hdr.height); h = hdr.previousblockhash
disconnect every block of the recent chain above the fork point, newest first
connect the remembered blocks, oldest first
```

The node makes a `getblockheader` reply of the block's own record and one look at the active chain around it
(`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:436-468`, `:1091-1120`). Up to 0.9.99 it put the reply together from
several reads without a lock, and during a reorg its members could be of two blocks. That is not taken on trust: the
follower MUST rebuild the header's 80 bytes from the reply and hash them, take the header only if that is the hash it
asked for, and start the walk again otherwise. Height, confirmations and chain work are not in those bytes: that a
height is one more than the parent's is checked on every step.

- **CS-020** Blocks are connected strictly in chain order, one at a time, each in one atomic wallet-file batch
  that includes every transaction change it causes. Verified by: `kill -9` during a 1,000-block catch-up, then
  reload and compare with a clean rescan.
- **CS-021** Before a block is processed, its `previousblockhash` MUST equal the hash of the block processed just
  before it. On a mismatch the walk restarts from `getbestblockhash`. Heights are never trusted alone.
- **CS-022** **Every block connected at the tip is fetched in full** (`getblock <hash> 0`) and every transaction in
  it is examined, but for blocks from before the wallet's birth (CS-033). BIP158 filters MUST NOT be used to skip a
  tip block. Reason: a block can confirm a transaction
  that double-spends an input the wallet does not own of a transaction that pays the wallet. No wallet script
  appears in that block, so a filter test says "skip", and the wallet would never mark its incoming payment as
  conflicted. Core examines every transaction of every connected block for exactly this (`04a` block-connected
  item; `03b` conflicts). Verified by: Core `wallet_conflicts.py`, `wallet_txn_doublespend.py`,
  `wallet_abandonconflict.py`.
- **CS-023** Disconnecting a block needs no block body. Every wallet transaction confirmed in that block becomes
  inactive, and the block's coinbase becomes inactive **and abandoned**, as Core sets it
  (`core:src/wallet/wallet.cpp:1610-1614`; `04a` CC-203). For every wallet transaction recorded as conflicted by
  that block, the conflict is lifted; the set is found from the conflicting block hash stored with each such
  transaction. The mempool reconcile that follows (§6) then decides which of them are in the mempool. This is the
  outside equivalent of Core's block-disconnected handling and MUST produce the same states. Verified by:
  Core `wallet_reorgsrestore.py`, `wallet_listsinceblock.py`, `wallet_orphanedreward.py`; `differential` reorg
  scripts that compare `gettransaction` field by field, `abandoned` included.
- **CS-024** If the walk leaves the recent chain without finding the fork point (a reorg deeper than `RECENT`, or
  a first attach), the fork point is found from the wallet's locator: the first locator entry for which
  `getblockheader` answers with `confirmations >= 0`. A hash the node does not know (it forgets side branches
  across a restart) is treated as "not on the active chain", never as an error.
- **CS-025** After a restart of either side, the follower MUST re-verify in one batched call that the confirming
  block of every confirmed wallet transaction newer than the fork point is still on the active chain.
- **CS-026** `listsinceblock` must report transactions removed by a reorg (`removed`), for a block hash the node
  may no longer know. The follower therefore keeps a reorg journal: for each disconnected block within `RECENT`,
  its hash, height and the wallet transactions it held. Verified by: Core `wallet_listsinceblock.py`.
- **CS-027** Every block the follower fetches is verified, as is every block a rescan or `gettxoutproof` reads
  (`rbw-chainlink` `RawBlock::checked`, in `rbw-chain` and again in the process that asked). It is Core's
  `CheckBlock` and `CheckWitnessMalleation` as far as they need no chain:
  1. the header bytes hash to the hash they were asked for;
  2. the transactions parse as Core's serialization with nothing left over;
  3. there is at least one, the first is a coinbase and no other is (`bad-blk-length`, `bad-cb-missing`,
     `bad-cb-multiple`; `core:src/validation.cpp:3954-3963`);
  4. the merkle root of their txids equals the merkle root in the header, and no level of the tree pairs a hash
     with an equal one (`bad-txnmrklroot`, `bad-txns-duplicate`; `CheckMerkleRoot`,
     `core:src/validation.cpp:3845-3870`; `ComputeMerkleRoot`, `core:src/consensus/merkle.cpp:51-73`). Without the
     second half, CVE-2012-2459: `[a, b, c]` and `[a, b, c, c]` have one root, so a node could show a transaction
     twice, at a second position, in a block that hashes as the real one;
  5. when any transaction has a witness, the coinbase commits to the witnesses as BIP141 has it: an output of the
     commitment's shape, the last one counting (`GetWitnessCommitmentIndex`,
     `core:src/consensus/validation.h:153-172`); a coinbase witness of exactly one reserved value of 32 bytes; and
     the commitment equal to the hash of that value and the merkle root of the wtxids, the coinbase's taken as zeros
     (`unexpected-witness`, `bad-witness-nonce-size`, `bad-witness-merkle-match`; `core:src/validation.cpp:3872-3924`;
     `BlockWitnessMerkleRoot`, `core:src/consensus/merkle.cpp:86-95`). The txids, and so the header, do not cover
     the witnesses; without this a node could change any witness.

  A block that fails any of them is rejected; the pass ends and the wallet's state is untouched. Whether segwit is
  active is not looked at: Core asks rule 5 of every block from segwit on and asks a block before it to have no
  witness (`core:src/validation.cpp:4169-4179`), but the height is not known where a block is checked, and a block
  before segwit can have an output of the commitment's shape and no reserved value. So rule 5 is what Core asks of a
  block with a witness, at every height, and two blocks are taken that Core refuses: one from segwit on with a
  commitment and no witness anywhere (`bad-witness-nonce-size`), which is what a node makes by taking every witness
  out of a block, the reserved value too, so that the wallet keeps its transactions without witnesses; and one
  before segwit with witnesses and a commitment to them (`unexpected-witness`). Core's other checks are not made:
  `CheckTransaction`, sizes, signature operations, and every rule that needs the chain. This makes a block agree with
  its own header; it does not make the chain valid. A node that does the work of one header at the floor of CS-028
  can still hand the wallet a block of its own making: about 2^32 double-SHA256 hashes on mainnet, a moment for one
  mining machine. The wallet trusts its node for the chain (`06` §12 item 16). Verified by: `rbw-chainlink`
  `block::tests`: `a_block_is_its_header_and_something` (rules 1, 2 and a wrong root),
  `a_block_of_no_transactions_is_refused`, `a_block_that_does_not_begin_with_its_coinbase_is_refused`,
  `a_second_coinbase_is_refused` (rule 3), `a_repeated_last_transaction_is_refused`,
  `a_repeated_pair_above_the_leaves_is_refused` (rule 4), `an_altered_witness_is_refused` (with a block of
  testnet3), `witnesses_without_a_commitment_are_refused`, `a_commitment_is_to_one_reserved_value`,
  `the_last_commitment_is_the_one` (rule 5), and `blocks_with_and_without_witnesses_are_taken` (testnet3 blocks
  before and after segwit, and the commitment without witnesses); `filter::tests::blockfilters_json` (the ten
  testnet3 blocks of Core's BIP158 vectors); `probe:block-merkle`.
- **CS-028** Every header the follower accepts must satisfy its own `nBits`: the compact target decodes to a
  256-bit value (no sign bit, no overflow), and the hash is not above it. On mainnet, testnet3 and testnet4 the
  target must also be no easier than genesis's (`0x1d00ffff`); on signet, no easier than `0x1e0377ae`; regtest has
  no floor. The wallet does not re-validate the difficulty adjustment schedule or the chain's work; the floor
  only refuses a header with a target easier than the chain's genesis, which costs nothing to make. Verified by:
  `rbw-chainlink` `a_header_easier_than_the_floor_is_refused` (`0x2100ffff` and `0x207fffff` against the mainnet
  and signet floors, and a target with the sign bit). Of blocks that are passed over it is the last one's header
  (CS-033).
- **CS-032** The walk of §4.2 is bounded: it stops with `Unsettled` ("a rescan is required") after
  `RECENT + BLOCKS_AT_ONCE` steps, and the tip height the node reports is not trusted to stretch it. A node that
  reports a height of 2 × 10⁹ cannot make the follower compute two billion headers. `Unsettled` is retried by the
  follower at a slower cadence (30 s), and is surfaced to the caller of `block_until_synced_to_current_chain`
  as an error with code `-4`, not as a hang (`04a` CC-307). The steps count from the wallet's height, not from
  the tip: when the tip is more than `BLOCKS_AT_ONCE` above the wallet's block, the walk starts at the node's
  block at the wallet's height and the blocks above are connected on the way up afterwards. Counted from the
  tip, a wallet more than `RECENT` blocks behind whose last block left the chain stayed `Unsettled` for good
  (until 2026-12-20). A nearer tip is walked from, so that the step reaches it in Core's order (`04a` CC-205).
  Verified by: `a_wallet_far_behind_on_a_block_that_left_the_chain`.
- **CS-033** Blocks from before the wallet's birth are not examined, as in Core
  (`core:src/wallet/wallet.cpp:1582-1584`): those whose chain has only times earlier than `2 * TIMESTAMP_WINDOW`
  before it. They are not read either. `rbw-chain` says the greatest time of each block on the way (CS-005), and the
  wallet is told the last one of a run of them, up to 993 at a time. In a node's first download these are most blocks
  or all of them, for every wallet. The birth is asked for again under the wallet's lock when it is told: if an older
  key came in meanwhile, the blocks are read.
  - The last six blocks up to the node's best one are read whatever their age, because what is in them can still be on
    the mempool's list; only one whose body the node has pruned is passed over there too. The last six that one answer
    names are left for the next question, since the answer can end shortly before the best block. While the node is in
    its initial download it takes no transactions, and nothing is read, so that a run then has up to 999 blocks.
  - The header of the block where the wallet comes to stand is asked for and its work checked (CS-028). The next block
    that is read must name it as its parent (CS-021). Where `rbw-chain` names no ancestors, a pruned block is passed
    over alone, and only when its header names the wallet's last block as its parent.
  - The first skip is logged with height and hash, and the end of the skipping with the number of blocks, so that a
    silent gap is visible in `debug.log`.

  Verified by: `rbw-walletd` `follow` tests `blocks_from_before_the_birth_are_not_read`, `old_blocks_at_the_tip`,
  `old_blocks_when_an_answer_ends_shortly_before_the_tip`, `a_birth_that_moves_back_meanwhile`,
  `old_blocks_without_work`, `an_old_block_that_is_pruned_and_on_another_chain`; `rbw-wallet`
  `blocks_that_nobody_read`.

### 4.3 Pruned nodes

With `--prune-seqsigwit` the node keeps full bodies for its last 288 blocks alone; `getblock` verbosity 0 fails at
`pruneheight` and below (`rbitcoin:docs/rpc.md:168`; `rbitcoin:crates/rbitcoin-query/src/lib.rs:1623-1663`). The
number is the last height that was dropped, where Core's is the first that is left (`04a` CC-105).

- **CS-029** **What memory has, the file has, or the wallet's process ends.** This holds for the transactions that a
  block, a payment or `abandontransaction` changes:
  1. Between the first change and the last nothing is asked of the node. Whoever starts the change has what it needs,
     which is the block with its height, its time and the greatest time among its ancestors.
  2. A write that fails there, for example on a full disk, ends the process, and so does anything else that stops a
     block half way. The file stands at that block's parent or at an older one, and the next `loadwallet` reads the
     chain from there (`07` LA-206). The call that met the failure answers with the reason.
  3. A payment that could not be written is not sent, by that process or by a later one.
  This is stricter than Core, which does not look at the result of most of these writes
  (`core:src/wallet/wallet.cpp:1133-1151`, `:1402-1444`). A node that does not answer is no such failure: once a block
  is read the wallet takes it whole, and one that leaves the chain is left whole; the record of the best block waits for
  the next one (CS-070). It also does when that record alone cannot be written: the file then stands at an older block,
  which costs the next load some reading and nothing else.
  Verified by: `rbw-wallet` `tests/unwritten.rs`.

- **CS-030** If opening a wallet or a rescan needs a block that was dropped, the wallet MUST fail exactly as Core does
  on a pruned node: the same error text at load, the same RPC errors for `rescanblockchain` and `importdescriptors`
  with an old timestamp (`04a` startup-attach and rescan sections quote them). It MUST NOT substitute partial
  data from another interface: Core stores the full transaction, and the pruned node cannot supply it. The node's
  text for a pruned block that is not on the active chain is another (CS-003).
  Verified by: `differential` against a pruned Core; a lab with `--prune-seqsigwit`.
- **CS-031** The documentation states the consequences plainly. On a pruned node the wallet must not stay offline
  longer than the node's body window, and historical rescans are impossible. **A wallet that is loaded can be overtaken
  too.** Core hands every block to its wallets and waits for them (`core:src/validation.cpp:3323-3329`). This node does
  not know of its clients: it connects blocks as fast as it can and drops what is 288 blocks deep. A wallet that has
  to read blocks from the chain's past, because its birth lies there, can fall behind in the node's first download, and
  the next block it needs is gone. A wallet that is younger than the blocks needs none of them (CS-033).
  - A wallet that was overtaken stays at its last block. Every call that has to see the node's tip fails with code `-4`
    and a text that names the block (`04a` CC-307); what needs no chain goes on: `backupwallet`, `listdescriptors`,
    `unloadwallet`. Closed and opened again it is refused with Core's text (CS-030).
  - Only a node that has all blocks helps. What the node would have to offer is `11` U33.

  Verified by: `rbw-walletd` `a_wallet_that_pruning_overtook` (the follower's test and the engine's),
  `an_old_block_that_is_pruned`, `a_reorganization_below_what_is_pruned`, `a_young_wallet_on_a_pruned_node`.

## 5. Rescans

A rescan covers `[start, stop]` on the active chain as of the moment it starts. It runs on its own cursor, beside
the live cursor, so the wallet keeps following the tip and keeps answering `getwalletinfo` while it runs.

- **CS-040** Start block selection (from a height, or from a timestamp for `importdescriptors` and wallet birth)
  MUST match Core's, including its time window (`04a` rescan section). Verified by: Core
  `wallet_transactiontime_rescan.py`, `wallet_importdescriptors.py`; `differential` (same wallet, same chain,
  compare the reported `start_height`).
- **CS-041** Without `FILTERS`, every block of the range is fetched and examined, as Core does without a filter
  index.
- **CS-042** With `FILTERS`, the rescan requests filters in JSON-RPC batches (one batch is one node work-queue
  slot) and fetches a block only when its filter matches the wallet's script set, as Core's fast rescan does.
  Three rules keep it equal to a full scan:
  1. When processing block N tops up a keypool, every filter already fetched for a block after N is tested
     against the grown script set before that block is skipped. A filter is tested when the rescan comes to its
     block, not when it is fetched, so there is nothing to test twice. Blocks before N are not revisited, which is
     also Core's behaviour.
  2. A height whose filter the node refuses as unsealed is fetched in full.
  3. A matching filter only selects the block; the block is then processed exactly as in §4.
  4. The match set also holds the scripts of the outputs spent by every wallet transaction that is not confirmed
     (fetched once per transaction). BIP158 filters include the scripts a block spends, so a block that
     double-spends an input the wallet does not own still matches. Core's own fast rescan does not do this and
     can leave such a transaction inactive where a full scan marks it conflicted; we follow the full scan.
     As built (`rbw-wallet` `wallet/scan.rs`, `spent_scripts`): the scripts are taken once, when the scan starts,
     since a transaction the wallet takes in later is in a block of the scan or comes from the mempool, which holds
     nothing the active chain spends again. An output whose transaction the wallet has is read from its record; for
     the others the node is asked once, in one request, for the transactions that made them (`find_transactions`,
     `getrawtransaction`, `04a` section 1), and an answer that is not the transaction asked for is not taken. Empty
     scripts are left out, as BIP158 leaves them out of every filter. A node cannot give another script for such an
     output, since the script is part of the transaction the txid names. It can keep the transaction back, or have
     pruned it: the block that spends the output again is then not matched, and the transaction stays inactive as
     with Core's fast rescan, the same cost as a filter that lies. Verified by: `rbw-wallet`
     `an_output_that_is_not_ours_spent_again` (a transaction that is not confirmed spends an output that is not the
     wallet's, alone and beside a coin of the wallet's; a block the wallet has not seen spends that output again and
     pays and spends nothing of the wallet's: after the rescan the transaction is conflicted by that block, with
     filters and without).
  5. A filter that does not match is not proof that the block holds nothing of the wallet's: the node that made
     the block made the filter, and it can omit the wallet's scripts. The wallet therefore keeps the list of
     blocks skipped on a filter's word, and at the end of the scan fetches a sample of them in full and checks
     them with its own eyes: all of them when there are at most 16, else 16 drawn with the process's strong
     randomness, so that the node cannot know which of its filters will be checked. A skipped block is judged by
     the scripts its filter was asked about: a transaction paying one of them, or spending an output that pays
     one, fails the scan (`ScanStatus::Failure`, `last_failed_block` set) and the wallet says
     so. A wallet that is never told this is one that silently lost a payment. A scan that saves its progress (that
     of a load, and that of an import, CS-012) MUST NOT save it past a block that it could not read, and checks a
     sample of the blocks skipped since the last time before it does. When a filter is found to lie, the record
     goes back to where the scan found it: the next load reads those blocks again and fails again, instead of
     beginning behind the hidden payment (`rbw-wallet` `progress_is_not_saved_past_a_lie`). The spot check catches
     a node that lies systematically; a node that lies in at most the sample rate can still pass, which is why the log
     line says how many blocks were skipped, and why a paranoid run disables the filter index on the node and
     rescans without it. Until 2026-12-20 the sample was evenly spaced, so the node chose which blocks were
     checked, and a block was judged by the scripts of the scan's end: a block that paid an address past the
     keypool, which a later block of the same scan made the keypool reach, failed an honest scan. Verified by:
     `rbw-wallet` `filters_that_hide_a_payment` (a node whose filters leave out the wallet's script: the scan
     fails on the spot check instead of reporting success) and `a_block_passed_before_the_keypool_reached_it`
     (the honest case passes, with filters and without). As built, the scripts a skipped block is judged by are
     those of the wallet's managers; the spent outputs' scripts of rule 4 are asked about but not judged.
     **Open (2026-12-20):** whether they should be. Judging them is sound: a block that spends one of those
     outputs, or pays one of those scripts, has a filter that holds the script, so a skipped one proves that the
     filter lied. But such a lie hides a conflict, not a payment, and the check would fail the scan, and with it
     the load of the wallet, for it.
  Verified by: Core `wallet_fast_rescan.py` (it runs with a tiny keypool, so rule 1 is exercised constantly);
  `differential`: filter rescan and full rescan of the same wallet must write identical records.
- **CS-043** Blocks are identified by hash and checked for parent linkage, as in CS-021. If the chain changes
  under a running rescan, the rescan ends the way Core's does (`04a`), reporting the last block it completed.
- **CS-044** A rescan is owned by the wallet, not by the HTTP request that started it. It MUST continue when the
  client disconnects or times out (joinmarket-ng starts `rescanblockchain` with a 2-second client timeout and then
  polls). `abortrescan` stops it. `getwalletinfo.scanning` reports duration and progress. While it runs, the RPCs
  Core refuses answer `-4` with Core's text (`04a`). Verified by: Core `wallet_importdescriptors.py`,
  `wallet_rescan_unconfirmed.py`; the JM-NG lab.
- **CS-045** A rescan yields to the barrier: it never holds the node connection reserved for barrier calls
  (§9), and it pauses between batches when a barrier is waiting. At `rbw-chain` it is the limit in front of a
  question that tells them apart (CS-085): what a rescan asks has none.
- **CS-046** `scanblocks` and `scantxoutset` (T2) reuse this machinery. `scanblocks` requires `FILTERS` and
  answers Core's "index not enabled" error without it. `scantxoutset` has no UTXO set to go through, since the node
  keeps none: up to a height of 50,000 it MUST read the chain's blocks instead, and above that it uses `SHINDEX`
  (address history is the node's scripthash index) and answers a clear error without it. Core's functional tests
  and the harnesses that use Core's wallet as a faucet scan chains of a few hundred blocks.
  As built (`docs/m0-plan.md` step S21, decision D5), for the first of the two:
  - `rbw-util` takes the tip once and reads each block by the hash its child names, down to height 1. An output that no
    transaction read before it spends is unspent. The answer is therefore that of one chain, whatever the node's tip
    does meanwhile. The block above the first one MUST name the first block of the node's chain; a tip at the wrong
    height is found out so.
  - Counted and looked at are the outputs Core keeps: not those that begin with `OP_RETURN` or are longer than 10,000
    bytes (`core:src/coins.cpp:82`), nor the coinbase of the first block (`core:src/validation.cpp:2336-2342`). The two
    mainnet coinbases that a later one overwrote (BIP30) lie above the bound.
  - `progress` is the share of the blocks read; Core's is that of the key space (`core:src/rpc/blockchain.cpp:2270-2274`).
    `abort` takes effect at the next block, where Core looks at it once in 8192 coins (`:2263-2268`).
  - Above the bound: -1 `The chain has <n> blocks. The node keeps no set of unspent outputs, and at most 50000 blocks
    are scanned for them`, until the `SHINDEX` path is built.
  Verified by: `rbw-util`'s tests (what `rpc_scantxoutset.py` asks, over a chain in a list); `rpc_scantxoutset.py`
  itself also asks `gettxoutsetinfo`, which nothing here answers.
- **CS-048** `scanblocks` and `getdescriptoractivity` as built (`docs/m0-plan.md` step S37):
  - Core has what a block's transactions spend on disk (undo data). Nothing that the node says of it can be checked, so
    `rbw-util` asks for the transactions that made the outputs, by txid, 20 at a time, and takes those that the block
    itself has from the block. One that the node does not give ends the call with Core's
    `Can't read undo data from disk`: no event is left out in silence.
  - A filter that the node does not have yet (it has none of the newest blocks for a while) MUST NOT count as a filter
    that does not match: the block is read instead, and what it spends. Core passes such blocks over.
  - `scanblocks` goes over the active chain by height, 50 filters at a time. During a reorg the blocks it names can be of
    two branches; each is a block that the node had on its active chain when it was asked. A chain that gets shorter
    than the height it is at ends the call with `Block not found`. `abort` takes effect at the next 50, where Core looks
    at it once in 10,000 (`core:src/rpc/blockchain.cpp:2699`).
  - `include_mempool` reads the whole mempool, 100 transactions at a time, as Core does from its memory. The order is that
    of the node's list. What leaves the mempool meanwhile is not told of.
  Verified by: `rbw-util`'s tests (what `rpc_getdescriptoractivity.py` and `rpc_scanblocks.py` ask, over a chain in a
  list).
- **CS-047** A call that runs in `rbw-util` while the launcher stops MUST NOT hold the stop up: the edge tells
  `rbw-util` of it at the point where Core runs `InterruptRPC` (`rbw_worker::Client::interrupt`), and a running scan
  ends with Core's -9 `Shutting down` (`core:src/rpc/server.cpp:683-686`). The end of the pair says the same.
  Verified by: the unit tests of `rbw-worker`, `rbw-edge-core` and `rbw-util`.

## 6. The mempool

Core's wallet is told about every transaction entering and leaving the mempool. From outside there are four
sources, used together.

### 6.1 Own submissions (exact)

- **CS-050** A transaction the wallet creates is committed to the wallet file first and then submitted, as Core
  does (`03b` commit and broadcast). A transaction a client submits through the front (`sendrawtransaction`,
  `submitpackage`) is handed, through `rbw-chain`, to every loaded wallet's process after the node accepts it and before the client receives
  the reply. The edge gives each process the txids of the node's answer, in a call of its own that no client can make
  (`rbw_sent`), and the process fetches what is in the mempool of them. Verified by: Core `wallet_basic.py`,
  `wallet_balance.py` (they read wallet state immediately after `sendrawtransaction`); the unit tests of `rbw-walletd`
  (`a_payment_that_a_client_sent_into_a_large_mempool`) and of the edge
  (`every_wallet_sees_what_a_call_does_to_the_node`).

### 6.2 Spends of the wallet's coins (exact, cheap)

- **CS-051** One `gettxspendingprevout` call over the wallet's unspent outputs and the inputs of its unconfirmed
  transactions finds every mempool transaction that spends a wallet coin or conflicts with a wallet transaction,
  whoever submitted it. Each spender not yet known is fetched (`getrawtransaction`) and processed. This runs at
  every barrier; in exact mode (CS-053) the list of the whole pool answers it. Three things belong to it. The
  outputs of the wallet's unconfirmed TRUC transactions are asked about too, also those that are not the wallet's,
  because such a transaction can have one child (`core:src/wallet/wallet.cpp:1550-1566`). The wallet's own unconfirmed
  transactions are asked for (`getmempoolentry`), which shows one that left the pool and one that came back. And what
  was found can have children that spend coins the wallet did not know of: the question is asked again until nothing
  new comes. Verified by: Core `wallet_conflicts.py`; the unit tests of `rbw-walletd`
  (`a_spend_of_the_wallets_coin_in_a_large_mempool`, `a_block_while_a_large_mempool_is_asked`) and of `rbw-wallet`
  (`what_is_watched`); a lab where a second wallet with the same descriptors spends.

### 6.3 Incoming payments from others (exact when small, bounded when large)

A payment to the wallet submitted by someone else can only be found by looking at new mempool transactions.

- **CS-052** `getrawmempool false true` is diffed against the last seen txid set; unseen transactions are fetched
  in batches and examined (outputs against the script set, inputs against wallet coins). The stored
  `mempool_sequence` is kept together with a marker of the node run it came from (the node's start time, derived
  from `uptime`). Only when both are unchanged may the diff be skipped: the sequence restarts at 1 with every node
  start and transactions loaded from disk take no number (`rbitcoin:docs/rpc.md:177`), so an equal value after a
  restart proves nothing. Any reconnect, or a changed marker, forces a full diff.
- **CS-053** Two modes, chosen by the pool size the node last reported:
  - **exact** (pool at or below `MEMPOOL_EXACT_MAX`, default 5000 transactions, §11): the diff runs at
    every barrier. Wallet answers reflect the mempool as of the barrier.
  - **bounded** (larger pools): the diff runs on a timer (`MEMPOOL_POLL`, default 2 s) and not at the barrier.
    Wallet answers reflect every block, every own submission and every spend of wallet coins exactly, and third
    parties' unconfirmed payments at most `MEMPOOL_POLL` plus fetch time late. The diff runs at a barrier all the same
    after a reorg (CS-057), after the node was away, and for `syncwithvalidationinterfacequeue` (CS-062). The timer's
    diff holds up no barrier: it reads the list and what is new on it while calls are answered, and what concerns the
    wallet is then processed as a client's submission is (CS-050). Reading the list takes at most a twentieth of the
    time: `MEMPOOL_POLL` is stretched when one reading takes longer than 100 ms.
  The mode in force is visible (an `rbw_` status method and a log line). Verified by: Core functional tranche in
  exact mode (test pools are tiny); a scale lab in bounded mode measuring the lag.
- **CS-054** The first reconcile after attach examines the whole pool. It is a background task with a request
  budget (§9); until it completes, the wallet reports itself as still loading that part (visible in the status
  method) and third-party unconfirmed payments may be missing. With `SHINDEX` it is replaced by a per-script
  mempool query, which costs the wallet's script count, not the pool's size.

### 6.4 Removals

- **CS-055** A wallet transaction that was in the mempool and is absent from a new listing, and is not confirmed,
  becomes inactive. Its conflicts and replacements are derived as Core derives them from its own records (`03b`).
  With `ESPLORA`, `/mempool/removed` supplies the reason and the replacing txid and MUST be preferred, because it
  distinguishes replacement from eviction and expiry.
- **CS-059** What a block has settled is not taken back from the node's mempool. A transaction that is on its list, or
  that it shows by name, changes nothing in the wallet while a block of the chain holds it, or holds a transaction of
  the wallet that spends the same coin. Core's mempool has no such transaction. The node's can have one: it is cleaned of
  what the blocks have only once the node has caught up (`rbitcoin:crates/rbitcoin-net/src/tx_relay.rs:6413-6425`), and
  with `blocks_only` never (`rbitcoin:crates/rbitcoin-node/src/run.rs:2136-2138`), so it lists it until it expires.
  Verified by: the unit test of `rbw-wallet` (`a_confirmed_payment_that_the_mempool_still_lists`).
- **CS-056** The wallet rebroadcasts its own unconfirmed transactions on Core's schedule (`03b`). The node's
  mempool rules differ from Core's (it replaces by feerate without BIP125 signalling,
  `rbitcoin:docs/operator/operations.md:721-736`); the wallet applies Core's rules to what it creates and treats
  the node's verdict on what others send as fact.

### 6.5 After a reorg

- **CS-057** After disconnecting blocks (CS-023) the follower runs a full mempool reconcile before the barrier
  completes: transactions of the disconnected blocks may or may not have returned to the pool.

### 6.6 Optional accelerators

- **CS-058** With `SHINDEX`, an Electrum connection subscribed to the wallet's scripts MAY be used as a wake-up
  for §6.3, so bounded mode converges sooner. It is never the barrier: its notifications are not ordered against
  RPC replies. One connection holds at most `--electrum-max-subs` subscriptions, default 10000
  (`rbitcoin:docs/wallets.md:38-40`); a default wallet with a 1000-key lookahead on eight descriptors is near
  that limit, so the subscription set is the scripts near each descriptor's next index, not the whole lookahead.

## 7. The barrier

Core's wallet RPCs that read chain-dependent state first wait until the wallet has processed the node's current
tip (`04a` synchronisation section names the function and the RPCs that call it).

- **CS-060** For exactly the RPCs Core guards this way, the wallet's process MUST, through `rbw-chain` (§2a),
  before computing the answer:
  1. read `getbestblockhash`;
  2. if it differs from the live cursor, follow the tip to it (§4);
  3. reconcile the mempool: §6.1 is already applied, §6.2 always, §6.3 in exact mode;
  4. read `getbestblockhash` again; if it moved, return to step 2. A transaction that is absent from the mempool
     listing may have been mined a moment ago, so no wallet transaction is downgraded for being absent (CS-055)
     until this second read confirms the tip the listing was taken at. The loop is bounded by the barrier
     deadline (CS-064). While the node is in its initial download it takes no transactions and can go on faster
     than the wallet: there the barrier ends once the wallet has the block that was the best one in step 1.
  Verified by: the Core functional tranche (nearly every test mines and then reads); the fault-injection proxy.
- **CS-061** For proxied calls on the rewrite list that change what the wallet should see (`sendrawtransaction`,
  `submitpackage`, `generate`, `generatetoaddress`, `generatetodescriptor`, `generateblock`, `submitblock`,
  `invalidateblock`, `reconsiderblock`), the edge MUST hold the node's reply until `rbw-chain` reports that every loaded wallet's process
  has processed the effect, then forward the reply unchanged. A client may therefore assume, as with Core, that a
  wallet call made after the reply sees it. The wait has a bound: the edge asks all wallets before it waits for the
  first, and waits 45 seconds for all of them together, which is more than a wallet takes to say that it is behind
  (CS-064). A wallet that has not answered by then has stopped or hangs. The reply goes to the client as the node
  gave it, the edge writes one warning to the log, and it does not wait for that wallet again before it has answered
  what it owes. `syncwithvalidationinterfacequeue` (CS-062) answers `-1` `A wallet did not answer in time` instead
  of its `null`. Verified by: the tests of `rbw-edge-core` (a wallet that does not answer, one that takes nothing).
- **CS-062** `syncwithvalidationinterfacequeue` (hidden, used by Core's tests) is answered by the front: tip
  follow plus a full mempool reconcile for every loaded wallet, then `null`.
- **CS-063** Any `lastprocessedblock` a response carries MUST be the live cursor the rest of that response was
  computed from.
- **CS-064** The barrier has a deadline. If the node does not answer, the RPC fails with the error `01` assigns
  (`-28` while the node is not serving, HTTP 503 under overload). It never blocks without limit and never
  answers from stale state silently.
  - The deadline is 30 seconds for all that one call does to bring the wallet up to the node, the wait for another
    pass before its own included. Past it the call answers `-28` with how far they are: `The wallet is catching up with
    the node: it is at block X of Y`. Behind a pass that has gone on for 30 seconds already a call waits one second.
  - Any other question of a wallet process has 30 seconds of its own, since it may be asked with the wallet's lock
    held, which `walletlock` needs too. The same holds for what the follower's thread asks while it tells the wallet
    something.
  - What takes as long as it takes has no limit: `rescanblockchain`, `importdescriptors`, a wallet that is made,
    loaded or restored, and the follower's thread. `unloadwallet` and the end of the process call off what the
    follower asks, and the end of the process what the others ask.
  - `rbw-util` holds nothing that others wait for, and its questions have no limit.

  Verified by: the tests of `rbw-walletd` (`a_call_does_not_wait_without_end`, `a_call_behind_a_long_pass`,
  `a_question_without_an_answer_does_not_hold_a_stop`, `which_questions_have_a_limit`), of `rbw-chainlink` and of
  `rbw-chain`.
- **CS-065** In conformance mode the node is started with `RBITCOIN_RPC_WAIT_TIP_IDLE=1`, so `getblockcount` and
  `getbestblockhash` wait for the whole accept lane, not only the job in flight
  (`rbitcoin:docs/core-functional.md`, "Runner"; `rbitcoin:docs/env-knobs.md`). The product never sets it.

## 8. When the node is not serving

| Node state | Seen as | Wallet behaviour |
|---|---|---|
| Starting, catching up, indexing | connection refused on RPC; `/readyz` 503 with a reason | wallet RPCs that need the chain answer `-28` with the phase text from `/progress` when `HEALTH` is available; RPCs that need no chain (for example `listwallets`, `getwalletinfo` without sync, `walletlock`) answer |
| Serving, in IBD | `initialblockdownload: true`; `sendrawtransaction` refused | the wallet follows the tip; a created transaction is committed and rebroadcast later, as Core does when broadcast fails |
| Mempool not ready | `getrawmempool` answers `-10` | mempool reconcile is skipped and retried; the barrier still applies §4 |
| Overloaded | HTTP 503 | retried with backoff inside the barrier deadline |
| Gone | connection errors | the follower backs off and re-attaches; on return it re-runs §2 and CS-025 |

- **CS-070** Node unavailability never corrupts or rolls back wallet state, and never prevents `unloadwallet`,
  `backupwallet`, `walletlock` or shutdown. `backupwallet` waits for the barrier while the node answers
  (`04a` CC-301). When it does not, or cannot give what the wallet lacks, the call copies the file as it is: the
  copy has the best block that was written last, which the wallet's log names, and its next load reads on from
  there. Verified by: `rbw-wallet` `a_backup_while_the_node_is_away`.
- **CS-071** "The node answers RPC" does not mean "the node is caught up": a catch-up that is waiting for peers
  binds RPC early (`rbitcoin:crates/rbitcoin-node/src/run.rs:1159-1163`). Readiness is decided as `04a` CC-402
  states it (`blocks == headers` and not in IBD, or an operator-confirmed stand-alone chain such as regtest).
- **CS-072** While the node is not serving, `createwallet`, `loadwallet` and `restorewallet` answer `-28`
  `Waiting for the node` (`01` TR-071) before the wallet process makes or opens a file. Core answers its warmup
  before a call runs, so a client that tries again on any error finds nothing in its way. corepc's `bitcoind`
  crate does that: it calls `createwallet`, then `loadwallet`, for ten seconds after the cookie appears.
  Before this rule, the refused call left the new wallet's database behind, and every retry met `Database
  already exists`. A node that stops serving between the check and the attach can still leave the file, as a
  Core `CreateNew` that fails does (`core:src/wallet/wallet.cpp:429-434`). Verified by: `rbw-walletd`
  `a_wallet_is_not_made_while_the_node_does_not_serve`; the Rust harness lab (`09` §10).

## 9. Living inside the node's limits

- **CS-080** `rbw-chain` keeps at most `NODE_INFLIGHT` requests in flight against the node (default 4 of the
  node's 16 slots) across all wallets, and one of its own node connections is reserved for barrier calls, which
  rescans and the background mempool load may not use. This reserves nothing inside the node: its queue is
  shared with every other client. When the node answers HTTP 503 `Work queue depth exceeded`, a barrier call is
  retried with backoff until the barrier deadline and then fails as CS-064 says; a rescan batch is retried
  without limit and without holding anything the barrier needs.
- **CS-081** Bulk reads (filters, headers, mempool transactions) use JSON-RPC batches, since a batch occupies one
  slot. Batch size is bounded so that a request stays far below the node's 32 MiB body limit
  (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:20-21`) and a reply stays small enough to parse without holding
  the connection for long.
- **CS-082** The follower reaches the node over its unix socket when co-located (no credential, and a connection
  cap separate from TCP clients); TCP with the Bearer token otherwise (`01-transport.md`, node link).
- **CS-083** No descriptor, key or address of a wallet ever reaches the node: wallet processes do not talk to
  the node at all, and `rbw-chain`'s calls carry block hashes, heights, txids, outpoints, fee targets and the
  transactions to send. Outpoints are a disclosure, stated as such: the calls of §6.2
  and Core's coin lookups hand the node the wallet's unspent outpoints, and a node that logs RPC calls with their
  parameters (`--api-log`) thereby records which coins the wallet holds (`06` SE-001). In managed mode the launcher
  never enables that log. The optional `SHINDEX` accelerators additionally send script hashes of wallet scripts;
  they are off unless the operator turns them on with that stated.
- **CS-085** The questions of a process without a network (`rbw-util` since step S21; a wallet process for what it asks
  rather than is sent, CS-006) are a closed list: the best block's hash; the hash at a height; a header by
  hash; a block by hash; a transaction by txid; the block a transaction is in; up to 1000 unspent outputs
  (`gettxout`, with or without the mempool); the mempool's list with its sequence; up to 100 transactions by txid; whether
  the node makes basic filters; the filters of up to 50 blocks, of one and of those after it. They are in `rbw-chainlink`, with the bytes of each operand and answer. A
  question's answer is of the moment it was given, and two answers can be of two chains: an asker that needs them to fit
  checks that they do. What `rbw-chain` passes on it has hashed: a header, a block's header and a transaction are those
  asked for, or the question fails. No question is answered before the node on the link is known to be of the
  launcher's network (CS-002), nor after it went away until that is known again. A failure is one of a closed list
  (not serving, overloaded, interrupted, too late, block unknown, pruned or not available), or words that hold no text
  of the node, no hash, txid, outpoint or height (`06` SE-015). Four questions of one asker are answered at once.
  In front of a question's operands stands by when it has to end (CS-064), as a time of the machine's monotonic
  clock, or that it has no limit. One with a limit is a barrier call at the node (CS-080), and ends by then also when
  it waits for what another asker reads; one without is a bulk call. A question that is past its limit when
  `rbw-chain` comes to it MUST NOT be begun, so that no transaction is sent for a call that has failed already. A limit
  more than a minute away, which no asker of this build gives, counts as none.
  Verified by: the tests of `rbw-chainlink` (frames cut at every byte, operands and answers that are too long, an
  answer that is not of the question, a question that is too late) and of `rbw-chain`.
- **CS-086** A wallet process may ask what `rbw-util` may (CS-085), and beyond it, from a closed list that no other
  process has: how far the node is (its heights, its initial block download, its prune height); the greatest time
  among a block and its ancestors, and the first block of the active chain with at least a time and a height (`04a`
  CC-103); the ancestors of a block from a height on, up to 1000, each with that greatest time, which `rbw-chain`
  answers from the chain it has walked (CS-005); up to 1000 mempool entries; a mempool
  cluster; the mempool's spenders of up to 1000 outputs; the node's policy values; a fee estimate; to have a transaction
  sent; and to wait until the tip is another than one it names. The wait is a hint to look and no answer. What is
  sent to the node is never sent twice (`01` TR-103). The node's reason for a refusal is passed on, which is what
  `sendrawtransaction` answers, in printable characters and at most 500 of them: Core's wallet shows it to the caller. The
  rest of CS-085 holds. Verified by: the tests of `rbw-chainlink` (another process that asks them is told that they are
  no questions) and of `rbw-chain`.
- **CS-084** `generatetodescriptor`, and `generateblock` with a descriptor output, arrive from clients with a
  descriptor. The front turns it into the single output script exactly as Core's mining RPC does (parse, refuse
  multipath and ranged descriptors with Core's errors, expand at index 0, pick the script by Core's rule for
  `combo`; `core:src/rpc/mining.cpp:215-248`) and forwards the call with that script as `raw(<hex>)`, which the
  node accepts for `generatetodescriptor` (`rbitcoin:docs/rpc.md:187`) and, as "descriptor first, then address",
  for `generateblock` (`rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:404-406`). The descriptor itself never reaches
  the node (`01` TR-081). The script does: the node has to build the block. `rbw-util` does the conversion
  (`crates/rbw-util/src/mining.rs`), as `01` TR-081 says. Verified by: Core `rpc_generate.py`; `probe:node-api-log-clean`;
  the tests of `rbw-util`.

## 10. Clock

- **CS-090** The wallet's clock is the node's clock for everything Core takes from mockable time (`04a` clock
  section). When a `setmocktime` or `mockscheduler` call passes through the edge (regtest only on this node),
  every wallet process applies the same value before the reply is forwarded.

## 11. What is exact and what is bounded

| Property | Guarantee |
|---|---|
| Confirmed state at the time of an RPC | exact (barrier) |
| The wallet's own submissions | exact |
| Spends of wallet coins and conflicts with wallet transactions in the mempool | exact (barrier) |
| Third parties' unconfirmed payments, small pool | exact (barrier) |
| Third parties' unconfirmed payments, large pool | within `MEMPOOL_POLL` plus fetch time |
| Reason a transaction left the mempool | exact with `ESPLORA`, inferred otherwise |
| First mempool view after attach | background; flagged until complete |

The defaults are set from measurements of the node at the pin (`09-conformance.md` CF-071), made on regtest by
`conformance/oracles/scale.py`. The numbers are in `conformance/data/measurements/`. They are of one guest with 12
processors: what is taken from them is how a cost grows, not a bound.

| Default | Value | What was measured |
|---|---|---|
| `MEMPOOL_EXACT_MAX` | 5000 transactions | `getrawmempool false true` takes the node 5.9 ms at 10,000 transactions, 31 ms at 50,000 and 117 ms at 150,000, for 67 bytes each. With what the wallet does with the list it is 22, 106 and 422 ms (`syncwithvalidationinterfacequeue`, which always reads it). In exact mode every call pays that: by the line through these, some 11 ms at 5000, beside 1 to 2 ms for the call itself |
| `MEMPOOL_POLL` | 2 s, or 20 times the reading if that is longer | from the same numbers: at 150,000 transactions the list is read about every 8 s |
| `NODE_INFLIGHT` | 4 | transactions, 100 a request: 98,000 a second with one request at the node, 186,000 with 4, 161,000 with 8. Filters, 50 a request: 63,000, 115,000 and 110,000. More than 4 gain nothing, and the best block's hash, asked for beside them, then takes 1.2 to 3.1 ms at the median and not 0.6 to 0.7 |
| Outputs a question | 1000 | `gettxspendingprevout` takes 4 µs for each: 4 ms for 1000, 44 ms for 10,000, whatever the size of the mempool |
| Transactions a question | 100 | 84,000 a second at 25 a request and 186,000 at 100, with 4 at the node. At 400 the runs say nothing certain (105,000 to 271,000). The limit is the length of the answer: 100 transactions of at most 400,000 bytes |
| Filters a question | 50 | 39,000 a second at 10 a request, 115,000 at 50, 155,000 at 200, with 4 at the node. These are filters of nearly empty blocks. What those of full blocks cost is measured with the rescans of M2 |
| Mempool entries a question | 1000 | not measured by itself: the link's largest batch, as for outputs |

What a wallet costs then, at 10,000, 50,000 and 150,000 transactions in the mempool (medians): a call that reads the
balance 1.8, 1.8 and 2.3 ms, with Core 0.3 to 0.4 ms; a transaction that a client sends 4.0, 5.3 and 10.4 ms, without a
wallet 2.0, 3.8 and 8.8 ms; loading a wallet 0.3, 1.5 and 5.1 s, with Core 0.03, 0.2 and 0.7 s. One payment that a peer
sent was seen after 1.8, 1.7 and 6.9 s.

Two answers besides: after `generatetoaddress` returned, `getbestblockhash` gave the new tip for each of 100 blocks, with
and without the node's test knob; and the wait across a reorg to the same height is in §4.1.

Upstream changes that would turn "bounded" into "exact" are listed in `11-open-questions.md`.
