//! Core's serialization: `CompactSize` and the readers and writers of `core:src/serialize.h` and `core:src/streams.h`.

use std::fmt;

/// `MAX_SIZE` (`core:src/serialize.h:35`): the largest `CompactSize` that is accepted as a length.
pub const MAX_SIZE: u64 = 0x0200_0000;

/// Something serialized bytes are written to.
pub trait Sink {
    /// Appends the bytes.
    fn put(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Counts bytes: Core's `SizeComputer`, for `GetSerializeSize`.
#[derive(Debug, Default)]
pub struct SizeCounter(pub usize);

impl Sink for SizeCounter {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

/// `WriteCompactSize` (`core:src/serialize.h:301-324`).
pub fn write_compact_size(sink: &mut impl Sink, size: u64) {
    if let Ok(byte) = u8::try_from(size)
        && byte < 253
    {
        sink.put(&[byte]);
    } else if let Ok(short) = u16::try_from(size) {
        sink.put(&[253]);
        sink.put(&short.to_le_bytes());
    } else if let Ok(word) = u32::try_from(size) {
        sink.put(&[254]);
        sink.put(&word.to_le_bytes());
    } else {
        sink.put(&[255]);
        sink.put(&size.to_le_bytes());
    }
}

/// The length of a slice as the number `WriteCompactSize` takes.
pub(crate) fn write_length(sink: &mut impl Sink, len: usize) {
    // A `usize` is at most 64 bits on every platform Rust has; the fallback is never reached.
    write_compact_size(sink, u64::try_from(len).unwrap_or(u64::MAX));
}

/// A byte vector: its length and its bytes (`core:src/serialize.h:898-902`).
pub fn write_bytes(sink: &mut impl Sink, bytes: &[u8]) {
    write_length(sink, bytes.len());
    sink.put(bytes);
}

/// Why bytes could not be deserialized. `Display` is the text of Core's exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeserializeError {
    /// A read past the end (`core:src/streams.h:112`).
    EndOfData,
    /// A `CompactSize` in a longer form than needed (`core:src/serialize.h:344-357`).
    NonCanonicalCompactSize,
    /// A `CompactSize` above [`MAX_SIZE`] (`core:src/serialize.h:360`).
    SizeTooLarge,
    /// The witness flag with no witness (`core:src/primitives/transaction.h:231`).
    SuperfluousWitness,
    /// A transaction flag other than the witness flag (`core:src/primitives/transaction.h:236`).
    UnknownOptionalData,
}

impl fmt::Display for DeserializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EndOfData => "SpanReader::read(): end of data",
            Self::NonCanonicalCompactSize => "non-canonical ReadCompactSize()",
            Self::SizeTooLarge => "ReadCompactSize(): size too large",
            Self::SuperfluousWitness => "Superfluous witness record",
            Self::UnknownOptionalData => "Unknown transaction optional data",
        })
    }
}

impl std::error::Error for DeserializeError {}

/// Core's `SpanReader` (`core:src/streams.h:82-125`).
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader at the start of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// `empty` (`core:src/streams.h:102`): whether everything has been read.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.data.len()
    }

    /// The next `len` bytes.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], DeserializeError> {
        let (head, tail) = self
            .data
            .split_at_checked(len)
            .ok_or(DeserializeError::EndOfData)?;
        self.data = tail;
        Ok(head)
    }

    /// The next `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DeserializeError> {
        let (head, tail) = self
            .data
            .split_first_chunk::<N>()
            .ok_or(DeserializeError::EndOfData)?;
        self.data = tail;
        Ok(*head)
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8, DeserializeError> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// Four bytes, little-endian.
    pub fn u32(&mut self) -> Result<u32, DeserializeError> {
        self.array().map(u32::from_le_bytes)
    }

    /// Eight bytes, little-endian, signed.
    pub fn i64(&mut self) -> Result<i64, DeserializeError> {
        self.array().map(i64::from_le_bytes)
    }

    /// `ReadCompactSize` with its range check (`core:src/serialize.h:332-363`).
    pub fn compact_size(&mut self) -> Result<u64, DeserializeError> {
        let (size, smallest) = match self.u8()? {
            253 => (u64::from(u16::from_le_bytes(self.array()?)), 253),
            254 => (u64::from(u32::from_le_bytes(self.array()?)), 0x1_0000),
            255 => (u64::from_le_bytes(self.array()?), 0x1_0000_0000),
            byte => (u64::from(byte), 0),
        };
        if size < smallest {
            return Err(DeserializeError::NonCanonicalCompactSize);
        }
        if size > MAX_SIZE {
            return Err(DeserializeError::SizeTooLarge);
        }
        Ok(size)
    }

    /// A length and that many bytes (`core:src/serialize.h:875-891`, `:918-934`). Core reads them in blocks of 5 MB so
    /// that a length alone allocates little; here they are copied only when all of them are there.
    pub fn bytes(&mut self) -> Result<Vec<u8>, DeserializeError> {
        let len = self.compact_size()?;
        // At most `MAX_SIZE`, which fits.
        let len = usize::try_from(len).map_err(|_| DeserializeError::SizeTooLarge)?;
        Ok(self.take(len)?.to_vec())
    }

    /// `VectorFormatter::Unser` (`core:src/serialize.h:679-697`): a count and that many elements. Nothing is allocated
    /// for elements that are not there.
    pub fn vector<T>(
        &mut self,
        mut element: impl FnMut(&mut Self) -> Result<T, DeserializeError>,
    ) -> Result<Vec<T>, DeserializeError> {
        let count = self.compact_size()?;
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(element(self)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compact(size: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_compact_size(&mut out, size);
        out
    }

    #[test]
    fn compact_size_round_trips_at_every_boundary() {
        for (size, len) in [
            (0, 1),
            (1, 1),
            (252, 1),
            (253, 3),
            (254, 3),
            (255, 3),
            (0xffff, 3),
            (0x1_0000, 5),
            (MAX_SIZE, 5),
        ] {
            let bytes = compact(size);
            assert_eq!(bytes.len(), len);
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.compact_size(), Ok(size));
            assert!(reader.is_empty());
        }
        assert_eq!(compact(0xffff_ffff).len(), 5);
        assert_eq!(compact(0x1_0000_0000).len(), 9);
        assert_eq!(compact(u64::MAX).len(), 9);
    }

    #[test]
    fn compact_size_refusals() {
        let read = |bytes: &[u8]| Reader::new(bytes).compact_size();
        for bytes in [
            &[253, 252, 0][..],
            &[254, 0xff, 0xff, 0, 0],
            &[255, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
        ] {
            assert_eq!(read(bytes), Err(DeserializeError::NonCanonicalCompactSize));
        }
        for size in [MAX_SIZE + 1, 0xffff_ffff, u64::MAX] {
            assert_eq!(read(&compact(size)), Err(DeserializeError::SizeTooLarge));
        }
        for bytes in [&[][..], &[253], &[253, 1], &[254, 0, 0, 1], &[255, 0]] {
            assert_eq!(read(bytes), Err(DeserializeError::EndOfData));
        }
    }

    #[test]
    fn vectors_and_bytes_stop_at_the_end() {
        assert_eq!(Reader::new(&[2, 7, 8]).bytes(), Ok(vec![7, 8]));
        assert_eq!(
            Reader::new(&[3, 7, 8]).bytes(),
            Err(DeserializeError::EndOfData)
        );
        // A count of 32 million with nothing behind it.
        let mut claim = compact(MAX_SIZE);
        claim.push(1);
        assert_eq!(
            Reader::new(&claim).vector(Reader::u32),
            Err(DeserializeError::EndOfData)
        );
        let mut empty = Reader::new(&[]);
        assert_eq!(empty.take(0), Ok(&[][..]));
        assert_eq!(empty.remaining(), 0);
        assert_eq!(empty.u8(), Err(DeserializeError::EndOfData));
    }
}
