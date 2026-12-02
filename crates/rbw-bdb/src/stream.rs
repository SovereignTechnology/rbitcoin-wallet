//! A position in the file's bytes that moves as `AutoFile` does (`core:src/streams.cpp:33-93`): a seek can go past the end, and
//! a read or an ignore that would pass it fails.

use crate::BdbError;

/// The file's byte order against the one Core reads in. `Other` is a big-endian file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    Same,
    Other,
}

impl Order {
    pub(crate) fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Same => u16::from_le_bytes(bytes),
            Self::Other => u16::from_be_bytes(bytes),
        }
    }

    pub(crate) fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Same => u32::from_le_bytes(bytes),
            Self::Other => u32::from_be_bytes(bytes),
        }
    }
}

pub(crate) struct Stream<'a> {
    file: &'a [u8],
    pos: u64,
}

impl<'a> Stream<'a> {
    pub(crate) fn new(file: &'a [u8]) -> Self {
        Self { file, pos: 0 }
    }

    /// `AutoFile::size`.
    pub(crate) fn size(&self) -> u64 {
        u64::try_from(self.file.len()).unwrap_or(u64::MAX)
    }

    /// `fseek` with `SEEK_SET`.
    pub(crate) fn seek_to(&mut self, pos: u64) {
        self.pos = pos;
    }

    /// `fseek` with `SEEK_CUR` and a negative offset. Core only goes back over what it has just read.
    pub(crate) fn seek_back(&mut self, by: u64) {
        self.pos = self.pos.saturating_sub(by);
    }

    /// Where `len` bytes from here end, if they are in the file.
    fn end(&self, len: u64) -> Option<u64> {
        self.pos.checked_add(len).filter(|end| *end <= self.size())
    }

    /// `AutoFile::read`: moves over `len` bytes and gives where they begin.
    pub(crate) fn skip_read(&mut self, len: u64) -> Result<u64, BdbError> {
        let at = self.pos;
        if len == 0 {
            return Ok(at);
        }
        self.pos = self.end(len).ok_or(BdbError::READ_END)?;
        Ok(at)
    }

    /// `AutoFile::ignore`.
    pub(crate) fn ignore(&mut self, len: u64) -> Result<(), BdbError> {
        if len == 0 {
            return Ok(());
        }
        self.pos = self.end(len).ok_or(BdbError::IGNORE_END)?;
        Ok(())
    }

    /// `AutoFile::read` of a fixed number of bytes.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], BdbError> {
        let at = self.skip_read(u64::try_from(N).unwrap_or(u64::MAX))?;
        let bytes = self.slice(at, N)?;
        <[u8; N]>::try_from(bytes).map_err(|_| BdbError::READ_END)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, BdbError> {
        let [byte] = self.array::<1>()?;
        Ok(byte)
    }

    pub(crate) fn u16(&mut self, order: Order) -> Result<u16, BdbError> {
        Ok(order.u16(self.array()?))
    }

    pub(crate) fn u32(&mut self, order: Order) -> Result<u32, BdbError> {
        Ok(order.u32(self.array()?))
    }

    /// The bytes at `at`, which an earlier read went over.
    pub(crate) fn array_at<const N: usize>(&self, at: u64) -> Result<[u8; N], BdbError> {
        <[u8; N]>::try_from(self.slice(at, N)?).map_err(|_| BdbError::READ_END)
    }

    /// Bytes that an earlier read went over.
    pub(crate) fn slice(&self, at: u64, len: usize) -> Result<&'a [u8], BdbError> {
        let start = usize::try_from(at).map_err(|_| BdbError::READ_END)?;
        let stop = start.checked_add(len).ok_or(BdbError::READ_END)?;
        self.file.get(start..stop).ok_or(BdbError::READ_END)
    }
}
