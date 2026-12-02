//! A legacy wallet file, read: `BerkeleyRODatabase` (`core:src/wallet/migrate.cpp:529-724`). It serves `migratewallet` alone, and
//! has no SQLite in it.
//!
//! [`parse`] goes over the bytes of the whole file, which the caller reads ([`read_from`] does it for a reader). Nothing here
//! opens or writes a file. The checks are Core's, in Core's order, and an error is the text that `MakeBerkeleyRODatabase` gives
//! its caller (`core:src/wallet/migrate.cpp:795-807`). A read past the end gives what `AutoFile` throws
//! (`core:src/streams.cpp:74-90`) as libstdc++ prints an `std::ios_base::failure`: the text, `": "`, and `"iostream error"`.
//!
//! # Bounds
//!
//! Core reads a hostile file in time and memory that grow faster than the file, and one loop of overflow pages never ends.
//! Here the work is bounded by the size of the file, through four rules that no file of Berkeley DB breaks. Each comes after
//! Core's checks of the same page, and has a text of its own:
//!
//! * Every index and record of a page of the tree lies inside the page ([`BdbError::RECORD_OUTSIDE_PAGE`]). Core reads on
//!   into the pages that follow.
//! * So does the data of an overflow page ([`BdbError::OVERFLOW_OUTSIDE_PAGE`]).
//! * No more overflow pages are read than the file has pages ([`BdbError::OVERFLOW_LOOP`]). Every overflow item belongs to
//!   one record.
//! * The records hold no more bytes than the file ([`BdbError::TOO_MUCH_DATA`]).
//!
//! A page of the tree that two records point to is read once. Core reads it again, which gives no record and no error
//! that the first read did not, except when the level differs, which is checked here as Core checks it.
//!
//! # Secrets
//!
//! A value can be a private key or an encrypted one (`spec/06` SE-001): values are wiped when dropped, and [`Records`] shows
//! nothing in `Debug`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;

use zeroize::Zeroizing;

mod stream;
#[cfg(test)]
mod tests;
#[cfg(any(test, feature = "writer"))]
pub mod writer;

use stream::{Order, Stream};

/// The magic in the byte order Core reads in, and in the other one (`core:src/wallet/migrate.cpp:21-22`).
const BTREE_MAGIC: u32 = 0x0005_3162;
const BTREE_MAGIC_OE: u32 = 0x6231_0500;

/// The name of the one subdatabase (`core:src/wallet/migrate.cpp:25`).
const SUBDATABASE_NAME: &[u8] = b"main";

/// Page types (`core:src/wallet/migrate.cpp:27-47`).
const BTREE_INTERNAL: u8 = 3;
const BTREE_LEAF: u8 = 5;
const OVERFLOW_DATA: u8 = 7;
const BTREE_META: u8 = 9;

/// Record types (`core:src/wallet/migrate.cpp:49-54`).
const KEYDATA: u8 = 1;
const OVERFLOW_RECORD: u8 = 3;
const DELETE_FLAG: u8 = 0x80;

/// The only flag of the metadata (`core:src/wallet/migrate.cpp:56-70`).
const SUBDB: u32 = 0x20;

/// Sizes (`core:src/wallet/migrate.cpp:215`, `:271`, `:304`, `:336`).
const RECORD_HEADER_SIZE: u64 = 3;
const INTERNAL_FIXED_SIZE: u64 = 9;
const OVERFLOW_RECORD_SIZE: u64 = 9;
const PAGE_HEADER_SIZE: u64 = 26;

/// Why a file is not read. The text is Core's, or one of ours where the module's documentation says so; none has data of the
/// file in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BdbError(&'static str);

impl BdbError {
    /// `AutoFile::read` past the end.
    pub const READ_END: Self = Self("AutoFile::read: end of file: iostream error");
    /// `AutoFile::read` failed otherwise.
    pub const READ_FAILED: Self = Self("AutoFile::read: fread failed: iostream error");
    /// `AutoFile::ignore` past the end.
    pub const IGNORE_END: Self = Self("AutoFile::ignore: end of file: iostream error");
    /// The file does not open (`core:src/wallet/migrate.cpp:535`).
    pub const OPEN: Self = Self("BerkeleyRODatabase: Failed to open database file");
    /// `core:src/wallet/migrate.cpp:176`.
    pub const META_PAGE_NUMBER: Self = Self("Meta page number mismatch");
    /// `core:src/wallet/migrate.cpp:181`.
    pub const NOT_BDB: Self = Self("Not a BDB file");
    /// `core:src/wallet/migrate.cpp:186`.
    pub const VERSION: Self = Self("Unsupported BDB data file version number");
    /// `core:src/wallet/migrate.cpp:191`.
    pub const PAGE_SIZE: Self = Self("Bad page size");
    /// `core:src/wallet/migrate.cpp:196`.
    pub const META_TYPE: Self = Self("Unexpected page type, should be 9 (BTree Metadata)");
    /// `core:src/wallet/migrate.cpp:201`.
    pub const FLAGS: Self = Self("Unexpected database flags, should only be 0x20 (subdatabases)");
    /// `core:src/wallet/migrate.cpp:370`.
    pub const PAGE_NUMBER: Self = Self("Page number mismatch");
    /// `core:src/wallet/migrate.cpp:373`.
    pub const LEVEL: Self = Self("Bad btree level");
    /// `core:src/wallet/migrate.cpp:410`.
    pub const DATA_POSITION: Self = Self("Data record position not in page");
    /// `core:src/wallet/migrate.cpp:435`.
    pub const RECORD_TYPE: Self = Self("Unknown record type in records page");
    /// `core:src/wallet/migrate.cpp:500`.
    pub const INTERNAL_POSITION: Self = Self("Internal record position not in page");
    /// `core:src/wallet/migrate.cpp:510`.
    pub const INTERNAL_TYPE: Self = Self("Unknown record type in internal page");
    /// `core:src/wallet/migrate.cpp:560`.
    pub const LAST_PAGE: Self = Self("Last page number could not fit in file");
    /// `core:src/wallet/migrate.cpp:565`, `:633`.
    pub const ENCRYPTED: Self = Self("BDB builtin encryption is not supported");
    /// `core:src/wallet/migrate.cpp:582`.
    pub const LSN: Self = Self(
        "LSNs are not reset, this database is not completely flushed. Please reopen then close the database with a version that has BDB support",
    );
    /// `core:src/wallet/migrate.cpp:591`.
    pub const OUTER_ROOT_TYPE: Self = Self("Unexpected outer database root page type");
    /// `core:src/wallet/migrate.cpp:594`.
    pub const OUTER_ROOT_ENTRIES: Self =
        Self("Unexpected number of entries in outer database root page");
    /// `core:src/wallet/migrate.cpp:601`.
    pub const SUBDATABASE_NAME: Self = Self("Subdatabase has an unexpected name");
    /// `core:src/wallet/migrate.cpp:605`.
    pub const SUBDATABASE_PAGE_LENGTH: Self = Self("Subdatabase page number has unexpected length");
    /// `core:src/wallet/migrate.cpp:614`.
    pub const SUBDATABASE_PAGE: Self = Self("Page number is greater than database last page");
    /// `core:src/wallet/migrate.cpp:623`.
    pub const INNER_PAGE_SIZE: Self = Self("Unexpected page size");
    /// `core:src/wallet/migrate.cpp:627`.
    pub const INNER_LAST_PAGE: Self =
        Self("Subdatabase last page is greater than database last page");
    /// `core:src/wallet/migrate.cpp:658`.
    pub const TREE_LEVEL: Self = Self("BTree page has an unexpected level");
    /// `core:src/wallet/migrate.cpp:672`.
    pub const LEAF_LEVEL: Self = Self("BTree Leaf page is not at level 1");
    /// `core:src/wallet/migrate.cpp:678`.
    pub const ODD_RECORDS: Self = Self("Records page has odd number of records");
    /// `core:src/wallet/migrate.cpp:691`.
    pub const OVERFLOW_LENGTH: Self = Self("Overflow record has an impossible length");
    /// `core:src/wallet/migrate.cpp:698`.
    pub const OVERFLOW_TYPE: Self = Self("Bad overflow record page type");
    /// `core:src/wallet/migrate.cpp:704`.
    pub const OVERFLOW_SIZE: Self = Self("Overflow record data is larger than stated size");
    /// `core:src/wallet/migrate.cpp:721`.
    pub const PAGE_TYPE: Self = Self("Unexpected page type");
    /// Ours: an index or a record of a page of the tree lies outside the page.
    pub const RECORD_OUTSIDE_PAGE: Self = Self("BTree page has a record outside the page");
    /// Ours: the data of an overflow page lies outside the page.
    pub const OVERFLOW_OUTSIDE_PAGE: Self = Self("Overflow page has data outside the page");
    /// Ours: more overflow pages are read than the file has.
    pub const OVERFLOW_LOOP: Self = Self("Overflow records read more pages than the database has");
    /// Ours: the records hold more bytes than the file.
    pub const TOO_MUCH_DATA: Self = Self("Records are larger than the database file");

    /// The text.
    pub fn text(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for BdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BdbError {}

/// The records of the subdatabase, by their keys in byte order: `m_records`. Of two records with the same key the first counts,
/// as with `std::map::emplace`.
#[derive(Default)]
pub struct Records(BTreeMap<Vec<u8>, Zeroizing<Vec<u8>>>);

impl fmt::Debug for Records {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Records(<redacted>)")
    }
}

impl Records {
    /// Records from pairs, the first of a key counting. For tests that need no file.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> Self {
        let mut records = Self::default();
        for (key, value) in pairs {
            records.insert(key, Zeroizing::new(value));
        }
        records
    }

    fn insert(&mut self, key: Vec<u8>, value: Zeroizing<Vec<u8>>) {
        self.0.entry(key).or_insert(value);
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `BerkeleyROBatch::ReadKey` (`core:src/wallet/migrate.cpp:754-765`).
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.0.get(key).map(|value| value.as_slice())
    }

    /// `BerkeleyROBatch::HasKey` (`core:src/wallet/migrate.cpp:767-771`).
    pub fn contains(&self, key: &[u8]) -> bool {
        self.0.contains_key(key)
    }

    /// The records whose keys begin with `prefix`, in order: `BerkeleyROCursor` (`core:src/wallet/migrate.cpp:773-788`).
    pub fn with_prefix<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        self.0
            .range::<[u8], _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            ))
            .take_while(move |(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.as_slice(), value.as_slice()))
    }

    /// Every record, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.0
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice()))
    }
}

/// Reads all of `reader`, which holds a file, and parses it. A failed read is [`BdbError::READ_FAILED`].
pub fn read_from(reader: &mut impl Read) -> Result<Records, BdbError> {
    let mut file = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut file)
        .map_err(|_| BdbError::READ_FAILED)?;
    parse(&file)
}

/// `BerkeleyRODatabase::Open` (`core:src/wallet/migrate.cpp:529-724`) over the bytes of a file.
pub fn parse(file: &[u8]) -> Result<Records, BdbError> {
    let mut stream = Stream::new(file);

    let outer = Meta::read(&mut stream, 0)?;
    let page_size = outer.page_size;
    let size = stream.size();
    // `uint32_t((size / page_size) - 1)`: a file smaller than a page gives the largest number.
    let pages = size / u64::from(page_size);
    let expected_last_page =
        u32::try_from(pages.wrapping_sub(1) & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    if outer.last_page != expected_last_page {
        return Err(BdbError::LAST_PAGE);
    }
    if outer.encrypt_algo != 0 {
        return Err(BdbError::ENCRYPTED);
    }
    // Ends: a page past the end of the file fails to read.
    for page in 0..=u64::from(outer.last_page) {
        stream.seek_to(page.saturating_mul(u64::from(page_size)));
        let lsn_file = stream.u32(outer.order)?;
        let lsn_offset = stream.u32(outer.order)?;
        if lsn_file != 0 || lsn_offset != 1 {
            return Err(BdbError::LSN);
        }
    }

    let mut reader = Reader {
        stream,
        page_size,
        order: outer.order,
        file_pages: u64::from(outer.last_page).saturating_add(1),
        max_data_size: u64::from(outer.last_page).saturating_mul(u64::from(page_size)),
        overflow_reads: 0,
        data: 0,
        records: Records::default(),
    };

    reader.seek_to_page(outer.root);
    let header = reader.page_header(outer.root)?;
    if header.page_type != BTREE_LEAF {
        return Err(BdbError::OUTER_ROOT_TYPE);
    }
    if header.entries != 2 {
        return Err(BdbError::OUTER_ROOT_ENTRIES);
    }
    let items = reader.records_page(&header)?.items;
    let Some(Item::Data { at, len, .. }) = items.first().copied() else {
        return Err(BdbError::SUBDATABASE_NAME);
    };
    if reader.stream.slice(at, usize::from(len))? != SUBDATABASE_NAME {
        return Err(BdbError::SUBDATABASE_NAME);
    }
    let Some(Item::Data { at, len: 4, .. }) = items.get(1).copied() else {
        return Err(BdbError::SUBDATABASE_PAGE_LENGTH);
    };
    let main_page = u32::from_be_bytes(reader.stream.array_at::<4>(at)?);
    if main_page > outer.last_page {
        return Err(BdbError::SUBDATABASE_PAGE);
    }

    reader.seek_to_page(main_page);
    let inner = Meta::read(&mut reader.stream, main_page)?;
    if inner.page_size != page_size {
        return Err(BdbError::INNER_PAGE_SIZE);
    }
    if inner.last_page > outer.last_page {
        return Err(BdbError::INNER_LAST_PAGE);
    }
    if inner.encrypt_algo != 0 {
        return Err(BdbError::ENCRYPTED);
    }
    // The tree and its overflow pages are in the subdatabase's byte order.
    reader.order = inner.order;

    reader.seek_to_page(inner.root);
    let root = reader.page_header(inner.root)?;
    reader.tree(inner.root, root.level)?;
    Ok(reader.records)
}

/// The fields of `MetaPage` that are used (`core:src/wallet/migrate.cpp:73-204`).
struct Meta {
    order: Order,
    page_size: u32,
    encrypt_algo: u8,
    last_page: u32,
    root: u32,
}

impl Meta {
    /// `MetaPage::Unserialize`: 512 bytes from where the stream is.
    fn read(stream: &mut Stream<'_>, expected_page: u32) -> Result<Self, BdbError> {
        // lsn_file, lsn_offset
        stream.array::<8>()?;
        let page_num = stream.array::<4>()?;
        let magic = stream.array::<4>()?;
        let version = stream.array::<4>()?;
        let page_size = stream.array::<4>()?;
        let encrypt_algo = stream.u8()?;
        let page_type = stream.u8()?;
        // metaflags, unused1, free_list
        stream.array::<6>()?;
        let last_page = stream.array::<4>()?;
        // partitions, key_count, record_count
        stream.array::<12>()?;
        let flags = stream.array::<4>()?;
        // uid, unused2, minkey, re_len, re_pad
        stream.array::<36>()?;
        let root = stream.array::<4>()?;
        // unused3, crypto_magic, trash, iv, chksum
        stream.array::<420>()?;

        let order = if u32::from_le_bytes(magic) == BTREE_MAGIC_OE {
            Order::Other
        } else {
            Order::Same
        };
        if order.u32(page_num) != expected_page {
            return Err(BdbError::META_PAGE_NUMBER);
        }
        if order.u32(magic) != BTREE_MAGIC {
            return Err(BdbError::NOT_BDB);
        }
        if order.u32(version) != 9 {
            return Err(BdbError::VERSION);
        }
        let page_size = order.u32(page_size);
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(BdbError::PAGE_SIZE);
        }
        if page_type != BTREE_META {
            return Err(BdbError::META_TYPE);
        }
        if order.u32(flags) != SUBDB {
            return Err(BdbError::FLAGS);
        }
        Ok(Self {
            order,
            page_size,
            encrypt_algo,
            last_page: order.u32(last_page),
            root: order.u32(root),
        })
    }
}

/// The fields of `PageHeader` that are used (`core:src/wallet/migrate.cpp:322-376`).
struct PageHeader {
    next_page: u32,
    entries: u16,
    hf_offset: u16,
    level: u8,
    page_type: u8,
}

/// A record of a leaf page: where its data is, or the overflow item it points to (`core:src/wallet/migrate.cpp:238-319`).
#[derive(Clone, Copy)]
enum Item {
    Data {
        at: u64,
        len: u16,
        deleted: bool,
    },
    Overflow {
        page: u32,
        item_len: u32,
        deleted: bool,
    },
}

/// A record's header and where it is.
struct RecordAt {
    record_type: u8,
    deleted: bool,
    len: u16,
    /// From the start of the page.
    index: u64,
    /// How far the stream is past the index.
    to_jump: u64,
}

/// A parsed page of the tree, with the furthest byte from its start that an index or a record uses.
struct Parsed<T> {
    items: Vec<T>,
    reach: u64,
}

/// A record of an internal page: the page it points to (`core:src/wallet/migrate.cpp:257-287`).
#[derive(Clone, Copy)]
struct Child {
    page: u32,
    deleted: bool,
}

struct Reader<'a> {
    stream: Stream<'a>,
    page_size: u32,
    order: Order,
    /// Pages in the file, as the outer metadata says.
    file_pages: u64,
    /// `max_data_size`.
    max_data_size: u64,
    overflow_reads: u64,
    /// Bytes of the records read so far.
    data: u64,
    records: Records,
}

impl Reader<'_> {
    /// `SeekToPage` (`core:src/wallet/migrate.cpp:523-527`).
    fn seek_to_page(&mut self, page: u32) {
        self.stream
            .seek_to(u64::from(page).saturating_mul(u64::from(self.page_size)));
    }

    /// `PageHeader::Unserialize`.
    fn page_header(&mut self, expected_page: u32) -> Result<PageHeader, BdbError> {
        let order = self.order;
        // lsn_file, lsn_offset
        self.stream.array::<8>()?;
        let page_num = self.stream.u32(order)?;
        let _prev_page = self.stream.u32(order)?;
        let next_page = self.stream.u32(order)?;
        let entries = self.stream.u16(order)?;
        let hf_offset = self.stream.u16(order)?;
        let level = self.stream.u8()?;
        let page_type = self.stream.u8()?;
        if page_num != expected_page {
            return Err(BdbError::PAGE_NUMBER);
        }
        if (page_type != OVERFLOW_DATA && level < 1) || (page_type == OVERFLOW_DATA && level != 0) {
            return Err(BdbError::LEVEL);
        }
        Ok(PageHeader {
            next_page,
            entries,
            hf_offset,
            level,
            page_type,
        })
    }

    /// The next index and the header of its record, as `RecordsPage` and `InternalPage` read them (`RecordHeader`,
    /// `core:src/wallet/migrate.cpp:207-235`). `pos` is where the stream is from the start of the page.
    fn record_header(&mut self, pos: u64, position_error: BdbError) -> Result<RecordAt, BdbError> {
        let index = u64::from(self.stream.u16(self.order)?);
        let Some(to_jump) = index.checked_sub(pos) else {
            return Err(position_error);
        };
        self.stream.ignore(to_jump)?;
        let len = self.stream.u16(self.order)?;
        let raw_type = self.stream.u8()?;
        Ok(RecordAt {
            record_type: raw_type & !DELETE_FLAG,
            deleted: raw_type & DELETE_FLAG != 0,
            len,
            index,
            to_jump: to_jump.saturating_add(RECORD_HEADER_SIZE),
        })
    }

    /// `RecordsPage::Unserialize` (`core:src/wallet/migrate.cpp:379-442`), the stream just after the header. Data is passed over and
    /// read later.
    fn records_page(&mut self, header: &PageHeader) -> Result<Parsed<Item>, BdbError> {
        let mut parsed = Parsed {
            items: Vec::with_capacity(usize::from(header.entries)),
            reach: index_end(header.entries),
        };
        let mut pos = PAGE_HEADER_SIZE;
        for _ in 0..header.entries {
            pos = pos.saturating_add(2);
            let RecordAt {
                record_type,
                deleted,
                len,
                index,
                mut to_jump,
            } = self.record_header(pos, BdbError::DATA_POSITION)?;
            let size = match record_type {
                KEYDATA => {
                    let at = self.stream.skip_read(u64::from(len))?;
                    parsed.items.push(Item::Data { at, len, deleted });
                    u64::from(len)
                }
                OVERFLOW_RECORD => {
                    let _unused = self.stream.u8()?;
                    let page = self.stream.u32(self.order)?;
                    let item_len = self.stream.u32(self.order)?;
                    parsed.items.push(Item::Overflow {
                        page,
                        item_len,
                        deleted,
                    });
                    OVERFLOW_RECORD_SIZE
                }
                _ => return Err(BdbError::RECORD_TYPE),
            };
            to_jump = to_jump.saturating_add(size);
            parsed.reach = parsed.reach.max(
                index
                    .saturating_add(RECORD_HEADER_SIZE)
                    .saturating_add(size),
            );
            self.stream.seek_back(to_jump);
        }
        Ok(parsed)
    }

    /// `InternalPage::Unserialize` (`core:src/wallet/migrate.cpp:469-521`), the stream just after the header.
    fn internal_page(&mut self, header: &PageHeader) -> Result<Parsed<Child>, BdbError> {
        let mut parsed = Parsed {
            items: Vec::with_capacity(usize::from(header.entries)),
            reach: index_end(header.entries),
        };
        let mut pos = PAGE_HEADER_SIZE;
        for _ in 0..header.entries {
            pos = pos.saturating_add(2);
            let RecordAt {
                record_type,
                deleted,
                len,
                index,
                mut to_jump,
            } = self.record_header(pos, BdbError::INTERNAL_POSITION)?;
            if record_type != KEYDATA {
                return Err(BdbError::INTERNAL_TYPE);
            }
            let _unused = self.stream.u8()?;
            let page = self.stream.u32(self.order)?;
            let _records = self.stream.u32(self.order)?;
            self.stream.skip_read(u64::from(len))?;
            parsed.items.push(Child { page, deleted });
            let size = INTERNAL_FIXED_SIZE.saturating_add(u64::from(len));
            to_jump = to_jump.saturating_add(size);
            parsed.reach = parsed.reach.max(
                index
                    .saturating_add(RECORD_HEADER_SIZE)
                    .saturating_add(size),
            );
            self.stream.seek_back(to_jump);
        }
        Ok(parsed)
    }

    /// Ours: what a page of the tree uses lies inside it.
    fn inside<T>(&self, parsed: &Parsed<T>) -> Result<(), BdbError> {
        if parsed.reach > u64::from(self.page_size) {
            return Err(BdbError::RECORD_OUTSIDE_PAGE);
        }
        Ok(())
    }

    /// Ours: `len` more bytes of records.
    fn charge(&mut self, len: u64) -> Result<(), BdbError> {
        self.data = self.data.saturating_add(len);
        if self.data > self.stream.size() {
            return Err(BdbError::TOO_MUCH_DATA);
        }
        Ok(())
    }

    /// The walk through the tree (`core:src/wallet/migrate.cpp:643-723`).
    fn tree(&mut self, root: u32, root_level: u8) -> Result<(), BdbError> {
        let mut pages = vec![(root, root_level)];
        let mut seen: BTreeMap<u32, u8> = BTreeMap::new();
        while let Some((page, expected_level)) = pages.pop() {
            if let Some(level) = seen.get(&page) {
                // Core reads the page again, and stops here or finds nothing new.
                if *level != expected_level {
                    return Err(BdbError::TREE_LEVEL);
                }
                continue;
            }
            self.seek_to_page(page);
            let header = self.page_header(page)?;
            if header.level != expected_level {
                return Err(BdbError::TREE_LEVEL);
            }
            seen.insert(page, header.level);
            match header.page_type {
                BTREE_INTERNAL => {
                    let parsed = self.internal_page(&header)?;
                    self.inside(&parsed)?;
                    // A page of the tree is at level 1 or more.
                    let child_level = header.level.saturating_sub(1);
                    pages.extend(
                        parsed
                            .items
                            .iter()
                            .filter(|child| !child.deleted)
                            .map(|child| (child.page, child_level)),
                    );
                }
                BTREE_LEAF => {
                    if header.level != 1 {
                        return Err(BdbError::LEAF_LEVEL);
                    }
                    let parsed = self.records_page(&header)?;
                    if parsed.items.len() % 2 != 0 {
                        return Err(BdbError::ODD_RECORDS);
                    }
                    self.inside(&parsed)?;
                    self.leaf(&parsed.items)?;
                }
                _ => return Err(BdbError::PAGE_TYPE),
            }
        }
        Ok(())
    }

    /// The records of a leaf page into the map (`core:src/wallet/migrate.cpp:674-716`). A deleted record is left out and the next
    /// one takes its place, key or value, as in Core.
    fn leaf(&mut self, items: &[Item]) -> Result<(), BdbError> {
        let mut is_key = true;
        let mut key = Zeroizing::new(Vec::new());
        for item in items {
            let data = match *item {
                Item::Data { deleted: true, .. } | Item::Overflow { deleted: true, .. } => continue,
                Item::Data { at, len, .. } => {
                    self.charge(u64::from(len))?;
                    Zeroizing::new(self.stream.slice(at, usize::from(len))?.to_vec())
                }
                Item::Overflow { page, item_len, .. } => self.overflow(page, item_len)?,
            };
            if is_key {
                key = data;
            } else {
                self.records.insert(std::mem::take(&mut *key), data);
            }
            is_key = !is_key;
        }
        Ok(())
    }

    /// The data of an overflow record (`core:src/wallet/migrate.cpp:688-709`).
    fn overflow(&mut self, first_page: u32, item_len: u32) -> Result<Zeroizing<Vec<u8>>, BdbError> {
        if u64::from(item_len) > self.max_data_size {
            return Err(BdbError::OVERFLOW_LENGTH);
        }
        let mut parts: Vec<(u64, u16)> = Vec::new();
        let mut size: u64 = 0;
        let mut next_page = first_page;
        while next_page != 0 {
            self.overflow_reads = self.overflow_reads.saturating_add(1);
            if self.overflow_reads > self.file_pages {
                return Err(BdbError::OVERFLOW_LOOP);
            }
            self.seek_to_page(next_page);
            let header = self.page_header(next_page)?;
            if header.page_type != OVERFLOW_DATA {
                return Err(BdbError::OVERFLOW_TYPE);
            }
            let at = self.stream.skip_read(u64::from(header.hf_offset))?;
            size = size.saturating_add(u64::from(header.hf_offset));
            if size > u64::from(item_len) {
                return Err(BdbError::OVERFLOW_SIZE);
            }
            if PAGE_HEADER_SIZE.saturating_add(u64::from(header.hf_offset))
                > u64::from(self.page_size)
            {
                return Err(BdbError::OVERFLOW_OUTSIDE_PAGE);
            }
            parts.push((at, header.hf_offset));
            next_page = header.next_page;
        }
        self.charge(size)?;
        let mut data = Zeroizing::new(Vec::with_capacity(
            usize::try_from(size).map_err(|_| BdbError::TOO_MUCH_DATA)?,
        ));
        for (at, len) in parts {
            data.extend_from_slice(self.stream.slice(at, usize::from(len))?);
        }
        Ok(data)
    }
}

/// Where the index of a page with `entries` records ends.
fn index_end(entries: u16) -> u64 {
    PAGE_HEADER_SIZE.saturating_add(u64::from(entries).saturating_mul(2))
}
