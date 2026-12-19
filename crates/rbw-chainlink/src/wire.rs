//! The bytes of the operands and of the answers.

use crate::block::{Coin, RawTransaction};
use crate::filter::BasicFilter;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::header::{HEADER_SIZE, Header};
use crate::tx::txid_of;
use crate::wallet::{
    Ancestor, BlockFilter, Broadcast, ChainState, FeeEstimate, Mempool, MempoolEntry, Policy,
    REASON_MAX,
};

/// What is left of some bytes. `None` ends the reading.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn i64(&mut self) -> Option<i64> {
        self.array().map(i64::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    pub(crate) fn i32(&mut self) -> Option<i32> {
        self.array().map(i32::from_be_bytes)
    }

    pub(crate) fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Bytes with their length in front.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()?;
        self.take(usize::try_from(len).ok()?)
    }

    pub(crate) fn option<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<Option<T>> {
        if self.flag()? {
            read(self).map(Some)
        } else {
            Some(None)
        }
    }

    /// Values with their number in front. Nothing is reserved for a number that has nothing behind it.
    fn list<T>(&mut self, mut read: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let count = self.u32()?;
        let mut values = Vec::new();
        for _ in 0..count {
            values.push(read(self)?);
        }
        Some(values)
    }

    pub(crate) fn txids(&mut self) -> Option<Vec<Txid>> {
        self.list(Self::txid)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    /// The value, if nothing is left behind it.
    pub(crate) fn end<T>(self, value: T) -> Option<T> {
        self.0.is_empty().then_some(value)
    }

    pub(crate) fn block_hash(&mut self) -> Option<BlockHash> {
        self.array().map(BlockHash::from_bytes)
    }

    pub(crate) fn txid(&mut self) -> Option<Txid> {
        self.array().map(Txid::from_bytes)
    }

    pub(crate) fn out_point(&mut self) -> Option<OutPoint> {
        Some(OutPoint {
            txid: self.txid()?,
            vout: self.u32()?,
        })
    }

    pub(crate) fn header(&mut self) -> Option<Header> {
        Some(Header {
            hash: self.block_hash()?,
            prev: self.option(Self::block_hash)?,
            height: self.option(Self::u32)?,
            confirmations: self.i64()?,
            time: self.u32()?,
            median_time: self.i64()?,
            chain_work: self.array()?,
            tx_count: self.u32()?,
            bytes: self.array::<HEADER_SIZE>()?,
        })
    }

    pub(crate) fn coin(&mut self) -> Option<Coin> {
        Some(Coin {
            value: self.i64()?,
            coinbase: self.flag()?,
            confirmations: self.u32()?,
            best_block: self.block_hash()?,
            value_text: std::str::from_utf8(self.bytes()?).ok()?.to_owned(),
            script: self.bytes()?.to_vec(),
        })
    }

    /// A transaction, whichever it is.
    pub(crate) fn transaction(&mut self) -> Option<RawTransaction> {
        let bytes = self.bytes()?.to_vec();
        let txid = txid_of(&bytes)?;
        RawTransaction::checked(bytes, &txid)
    }

    pub(crate) fn chain_state(&mut self) -> Option<ChainState> {
        Some(ChainState {
            blocks: self.u32()?,
            headers: self.u32()?,
            initial_download: self.flag()?,
            pruned: self.flag()?,
            prune_height: self.option(Self::u32)?,
        })
    }

    pub(crate) fn mempool(&mut self) -> Option<Mempool> {
        Some(Mempool {
            sequence: self.u64()?,
            txids: self.txids()?,
        })
    }

    pub(crate) fn mempool_entry(&mut self) -> Option<MempoolEntry> {
        Some(MempoolEntry {
            size: self.u64()?,
            fee: self.i64()?,
            modified_fee: self.i64()?,
            ancestor_count: self.u64()?,
            ancestor_size: self.u64()?,
            ancestor_fees: self.i64()?,
            descendant_count: self.u64()?,
            descendant_size: self.u64()?,
            descendant_fees: self.i64()?,
            time: self.i64()?,
            replaceable: self.flag()?,
            depends: self.txids()?,
            spent_by: self.txids()?,
        })
    }

    pub(crate) fn policy(&mut self) -> Option<Policy> {
        Some(Policy {
            mempool_min_fee: self.i64()?,
            min_relay_fee: self.i64()?,
            incremental_relay_fee: self.i64()?,
            cluster_count: self.u64()?,
            cluster_size: self.u64()?,
        })
    }

    pub(crate) fn filters(&mut self) -> Option<Vec<BlockFilter>> {
        self.list(|reader| {
            let block = reader.block_hash()?;
            let filter =
                reader.option(|reader| BasicFilter::checked(reader.bytes()?.to_vec(), &block))?;
            Some(BlockFilter { block, filter })
        })
    }

    pub(crate) fn ancestors(&mut self) -> Option<Vec<Ancestor>> {
        self.list(|reader| {
            Some(Ancestor {
                hash: reader.block_hash()?,
                max_time: reader.i64()?,
            })
        })
    }

    pub(crate) fn fee_estimate(&mut self) -> Option<FeeEstimate> {
        Some(FeeEstimate {
            rate: self.option(Self::i64)?,
            blocks: self.u32()?,
        })
    }

    pub(crate) fn broadcast(&mut self) -> Option<Broadcast> {
        if self.flag()? {
            return Some(Broadcast::Accepted);
        }
        let code = self.i32()?;
        let reason = std::str::from_utf8(self.bytes()?).ok()?;
        (reason.len() <= REASON_MAX && reason.bytes().all(|c| (b' '..=b'~').contains(&c))).then(
            || Broadcast::Refused {
                code,
                reason: reason.to_owned(),
            },
        )
    }
}

/// An option: its presence, and what `put` adds for the value.
pub(crate) fn put_option<T>(
    out: &mut Vec<u8>,
    value: Option<&T>,
    put: impl FnOnce(&mut Vec<u8>, &T),
) {
    out.push(u8::from(value.is_some()));
    if let Some(value) = value {
        put(out, value);
    }
}

/// Bytes with their length in front. What is put here is far below the length of a frame.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn put_hash(out: &mut Vec<u8>, hash: &BlockHash) {
    out.extend_from_slice(hash.as_bytes());
}

pub(crate) fn put_txid(out: &mut Vec<u8>, txid: &Txid) {
    out.extend_from_slice(txid.as_bytes());
}

pub(crate) fn put_i64(out: &mut Vec<u8>, number: &i64) {
    out.extend_from_slice(&number.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, number: &u32) {
    out.extend_from_slice(&number.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, number: u64) {
    out.extend_from_slice(&number.to_be_bytes());
}

pub(crate) fn put_txids(out: &mut Vec<u8>, txids: &[Txid]) {
    // A cluster and a mempool have far fewer than 2^32.
    put_u32(out, &u32::try_from(txids.len()).unwrap_or(u32::MAX));
    for txid in txids {
        put_txid(out, txid);
    }
}

pub(crate) fn put_transaction(out: &mut Vec<u8>, transaction: &RawTransaction) {
    put_bytes(out, transaction.bytes());
}

pub(crate) fn put_chain_state(out: &mut Vec<u8>, state: &ChainState) {
    put_u32(out, &state.blocks);
    put_u32(out, &state.headers);
    out.push(u8::from(state.initial_download));
    out.push(u8::from(state.pruned));
    put_option(out, state.prune_height.as_ref(), put_u32);
}

pub(crate) fn put_mempool(out: &mut Vec<u8>, mempool: &Mempool) {
    put_u64(out, mempool.sequence);
    put_txids(out, &mempool.txids);
}

pub(crate) fn put_mempool_entry(out: &mut Vec<u8>, entry: &MempoolEntry) {
    put_u64(out, entry.size);
    put_i64(out, &entry.fee);
    put_i64(out, &entry.modified_fee);
    put_u64(out, entry.ancestor_count);
    put_u64(out, entry.ancestor_size);
    put_i64(out, &entry.ancestor_fees);
    put_u64(out, entry.descendant_count);
    put_u64(out, entry.descendant_size);
    put_i64(out, &entry.descendant_fees);
    put_i64(out, &entry.time);
    out.push(u8::from(entry.replaceable));
    put_txids(out, &entry.depends);
    put_txids(out, &entry.spent_by);
}

pub(crate) fn put_policy(out: &mut Vec<u8>, policy: &Policy) {
    put_i64(out, &policy.mempool_min_fee);
    put_i64(out, &policy.min_relay_fee);
    put_i64(out, &policy.incremental_relay_fee);
    put_u64(out, policy.cluster_count);
    put_u64(out, policy.cluster_size);
}

pub(crate) fn put_filters(out: &mut Vec<u8>, filters: &[BlockFilter]) {
    put_u32(out, &u32::try_from(filters.len()).unwrap_or(u32::MAX));
    for row in filters {
        put_hash(out, &row.block);
        put_option(out, row.filter.as_ref(), |out, filter| {
            put_bytes(out, filter.bytes());
        });
    }
}

pub(crate) fn put_ancestors(out: &mut Vec<u8>, ancestors: &[Ancestor]) {
    // At most `ANCESTORS_MAX`.
    put_u32(out, &u32::try_from(ancestors.len()).unwrap_or(u32::MAX));
    for ancestor in ancestors {
        put_hash(out, &ancestor.hash);
        put_i64(out, &ancestor.max_time);
    }
}

pub(crate) fn put_fee_estimate(out: &mut Vec<u8>, estimate: &FeeEstimate) {
    put_option(out, estimate.rate.as_ref(), put_i64);
    put_u32(out, &estimate.blocks);
}

pub(crate) fn put_broadcast(out: &mut Vec<u8>, broadcast: &Broadcast) {
    match broadcast {
        Broadcast::Accepted => out.push(1),
        Broadcast::Refused { code, reason } => {
            out.push(0);
            out.extend_from_slice(&code.to_be_bytes());
            let reason: String = reason
                .chars()
                .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
                .take(REASON_MAX)
                .collect();
            put_bytes(out, reason.as_bytes());
        }
    }
}

pub(crate) fn put_out_point(out: &mut Vec<u8>, output: &OutPoint) {
    out.extend_from_slice(output.txid.as_bytes());
    out.extend_from_slice(&output.vout.to_be_bytes());
}

pub(crate) fn put_header(out: &mut Vec<u8>, header: &Header) {
    put_hash(out, &header.hash);
    put_option(out, header.prev.as_ref(), put_hash);
    put_option(out, header.height.as_ref(), |out, height| {
        out.extend_from_slice(&height.to_be_bytes());
    });
    out.extend_from_slice(&header.confirmations.to_be_bytes());
    out.extend_from_slice(&header.time.to_be_bytes());
    out.extend_from_slice(&header.median_time.to_be_bytes());
    out.extend_from_slice(&header.chain_work);
    out.extend_from_slice(&header.tx_count.to_be_bytes());
    out.extend_from_slice(&header.bytes);
}

pub(crate) fn put_coin(out: &mut Vec<u8>, coin: &Coin) {
    out.extend_from_slice(&coin.value.to_be_bytes());
    out.push(u8::from(coin.coinbase));
    out.extend_from_slice(&coin.confirmations.to_be_bytes());
    put_hash(out, &coin.best_block);
    put_bytes(out, coin.value_text.as_bytes());
    put_bytes(out, &coin.script);
}
