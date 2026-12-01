//! The bytes of the operands and of the answers.

use crate::block::Coin;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::header::{HEADER_SIZE, Header};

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
