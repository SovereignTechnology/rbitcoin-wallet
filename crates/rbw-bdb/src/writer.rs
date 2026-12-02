//! Files laid out as Berkeley DB 4.8 lays out a wallet, built in memory for tests (feature `writer`): whole files that Core's
//! reader takes, and single pages to break. Nothing here writes a file.
//!
//! A page is the bytes of [`Layout::page_size`]. What does not fit is left out, so that a test sees it in the parse.

use std::collections::BTreeMap;

/// How a file is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// A power of two from 512 to 65536.
    pub page_size: u32,
    /// The byte order of a machine that is not Core's.
    pub big_endian: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            page_size: 4096,
            big_endian: false,
        }
    }
}

impl Layout {
    fn size(self) -> usize {
        usize::try_from(self.page_size).unwrap_or(usize::MAX)
    }

    fn page(self) -> Vec<u8> {
        vec![0; self.size()]
    }

    /// Writes `value` in the file's byte order at `at`.
    pub fn put_u16(self, page: &mut [u8], at: usize, value: u16) {
        let bytes = if self.big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        put(page, at, &bytes);
    }

    /// Writes `value` in the file's byte order at `at`.
    pub fn put_u32(self, page: &mut [u8], at: usize, value: u32) {
        let bytes = if self.big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        put(page, at, &bytes);
    }
}

/// Copies `bytes` to `at`, as far as there is room.
pub fn put(page: &mut [u8], at: usize, bytes: &[u8]) {
    for (offset, byte) in bytes.iter().enumerate() {
        if let Some(slot) = at.checked_add(offset).and_then(|i| page.get_mut(i)) {
            *slot = *byte;
        }
    }
}

/// The fields of a metadata page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// File and offset.
    pub lsn: (u32, u32),
    /// The page's number.
    pub page_num: u32,
    /// `0x00053162`.
    pub magic: u32,
    /// 9.
    pub version: u32,
    /// The page size it states.
    pub page_size: u32,
    /// 0.
    pub encrypt_algo: u8,
    /// 9.
    pub page_type: u8,
    /// The last page's number.
    pub last_page: u32,
    /// `0x20`.
    pub flags: u32,
    /// The root page.
    pub root: u32,
}

impl Meta {
    /// A metadata page as Berkeley DB writes it.
    pub fn new(page_num: u32, page_size: u32, last_page: u32, root: u32) -> Self {
        Self {
            lsn: (0, 1),
            page_num,
            magic: 0x0005_3162,
            version: 9,
            page_size,
            encrypt_algo: 0,
            page_type: 9,
            last_page,
            flags: 0x20,
            root,
        }
    }

    /// The page.
    pub fn page(&self, layout: Layout) -> Vec<u8> {
        let mut page = layout.page();
        layout.put_u32(&mut page, 0, self.lsn.0);
        layout.put_u32(&mut page, 4, self.lsn.1);
        layout.put_u32(&mut page, 8, self.page_num);
        layout.put_u32(&mut page, 12, self.magic);
        layout.put_u32(&mut page, 16, self.version);
        layout.put_u32(&mut page, 20, self.page_size);
        put(&mut page, 24, &[self.encrypt_algo, self.page_type]);
        layout.put_u32(&mut page, 32, self.last_page);
        layout.put_u32(&mut page, 48, self.flags);
        layout.put_u32(&mut page, 88, self.root);
        page
    }
}

/// The fields of the header of a page that is not metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// File and offset.
    pub lsn: (u32, u32),
    /// The page's number.
    pub page_num: u32,
    /// The page before, or 0.
    pub prev_page: u32,
    /// The page after, or 0.
    pub next_page: u32,
    /// The number of records. `None` counts them.
    pub entries: Option<u16>,
    /// The lowest record, or an overflow page's length. `None` works it out.
    pub hf_offset: Option<u16>,
    /// 1 for a leaf, 0 for overflow.
    pub level: u8,
    /// 3 internal, 5 leaf, 7 overflow.
    pub page_type: u8,
}

impl Header {
    /// A leaf page's header.
    pub fn leaf(page_num: u32) -> Self {
        Self::new(page_num, 1, 5)
    }

    /// An internal page's header.
    pub fn internal(page_num: u32, level: u8) -> Self {
        Self::new(page_num, level, 3)
    }

    /// An overflow page's header.
    pub fn overflow(page_num: u32, next_page: u32) -> Self {
        Self {
            next_page,
            ..Self::new(page_num, 0, 7)
        }
    }

    fn new(page_num: u32, level: u8, page_type: u8) -> Self {
        Self {
            lsn: (0, 1),
            page_num,
            prev_page: 0,
            next_page: 0,
            entries: None,
            hf_offset: None,
            level,
            page_type,
        }
    }

    fn write(&self, layout: Layout, page: &mut [u8], entries: u16, hf_offset: u16) {
        layout.put_u32(page, 0, self.lsn.0);
        layout.put_u32(page, 4, self.lsn.1);
        layout.put_u32(page, 8, self.page_num);
        layout.put_u32(page, 12, self.prev_page);
        layout.put_u32(page, 16, self.next_page);
        layout.put_u16(page, 20, self.entries.unwrap_or(entries));
        layout.put_u16(page, 22, self.hf_offset.unwrap_or(hf_offset));
        put(page, 24, &[self.level, self.page_type]);
    }
}

/// A record of a leaf page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// Data in the page.
    Data {
        /// The data.
        bytes: Vec<u8>,
        /// Marked deleted.
        deleted: bool,
    },
    /// Data in overflow pages.
    Overflow {
        /// The first overflow page.
        page: u32,
        /// The length it states.
        len: u32,
        /// Marked deleted.
        deleted: bool,
    },
    /// Any header and bytes after it.
    Raw {
        /// The type byte, with the deleted flag.
        record_type: u8,
        /// The length it states.
        len: u16,
        /// What follows the header.
        bytes: Vec<u8>,
    },
}

impl Item {
    /// Data that is not deleted.
    pub fn data(bytes: &[u8]) -> Self {
        Self::Data {
            bytes: bytes.to_vec(),
            deleted: false,
        }
    }

    fn encode(&self, layout: Layout) -> Vec<u8> {
        let mut out = vec![0; 3];
        match self {
            Self::Data { bytes, deleted } => {
                layout.put_u16(&mut out, 0, u16::try_from(bytes.len()).unwrap_or(u16::MAX));
                put(&mut out, 2, &[1 | flag(*deleted)]);
                out.extend_from_slice(bytes);
            }
            Self::Overflow { page, len, deleted } => {
                put(&mut out, 2, &[3 | flag(*deleted)]);
                out.resize(12, 0);
                layout.put_u32(&mut out, 4, *page);
                layout.put_u32(&mut out, 8, *len);
            }
            Self::Raw {
                record_type,
                len,
                bytes,
            } => {
                layout.put_u16(&mut out, 0, *len);
                put(&mut out, 2, &[*record_type]);
                out.extend_from_slice(bytes);
            }
        }
        out
    }
}

fn flag(deleted: bool) -> u8 {
    if deleted { 0x80 } else { 0 }
}

fn align4(len: usize) -> usize {
    len.saturating_add(3) & !3
}

/// Places records from the end of the page down, the indexes after the header, and writes the header.
fn place(layout: Layout, header: &Header, records: &[Vec<u8>]) -> Vec<u8> {
    let mut page = layout.page();
    let mut top = page.len();
    for (i, record) in records.iter().enumerate() {
        top = top.saturating_sub(align4(record.len()));
        put(&mut page, top, record);
        let slot = i.saturating_mul(2).saturating_add(26);
        layout.put_u16(&mut page, slot, u16::try_from(top).unwrap_or(u16::MAX));
    }
    let entries = u16::try_from(records.len()).unwrap_or(u16::MAX);
    header.write(
        layout,
        &mut page,
        entries,
        u16::try_from(top).unwrap_or(u16::MAX),
    );
    page
}

/// A leaf page.
pub fn leaf_page(layout: Layout, header: &Header, items: &[Item]) -> Vec<u8> {
    let records: Vec<Vec<u8>> = items.iter().map(|item| item.encode(layout)).collect();
    place(layout, header, &records)
}

/// An internal page whose records point to `children`, each with whether it is deleted. The keys are empty: Core does not
/// read them.
pub fn internal_page(layout: Layout, header: &Header, children: &[(u32, bool)]) -> Vec<u8> {
    let records: Vec<Vec<u8>> = children
        .iter()
        .map(|(page, deleted)| {
            let mut record = vec![0; 12];
            put(&mut record, 2, &[1 | flag(*deleted)]);
            layout.put_u32(&mut record, 4, *page);
            record
        })
        .collect();
    place(layout, header, &records)
}

/// An overflow page holding `data`.
pub fn overflow_page(layout: Layout, header: &Header, data: &[u8]) -> Vec<u8> {
    let mut page = layout.page();
    put(&mut page, 26, data);
    header.write(
        layout,
        &mut page,
        1,
        u16::try_from(data.len()).unwrap_or(u16::MAX),
    );
    page
}

/// What goes into a leaf: data that fits, or data for overflow pages.
enum Planned {
    Inline(Vec<u8>),
    Big(Vec<u8>),
}

impl Planned {
    fn cost(&self) -> usize {
        match self {
            Self::Inline(bytes) => align4(bytes.len().saturating_add(3)),
            Self::Big(_) => 12,
        }
    }
}

/// A whole file holding `records`, which Core's reader gives back as they are. Page 0 is the outer metadata, 1 the outer root,
/// 2 the subdatabase's metadata; leaves follow, then overflow pages, then internal pages up to the root.
pub fn write(records: &BTreeMap<Vec<u8>, Vec<u8>>, layout: Layout) -> Vec<u8> {
    let usable = layout.size().saturating_sub(26);
    let threshold = usable / 4;
    let plan = |bytes: &[u8]| {
        if bytes.len().saturating_add(3) > threshold {
            Planned::Big(bytes.to_vec())
        } else {
            Planned::Inline(bytes.to_vec())
        }
    };
    let mut leaves: Vec<Vec<Planned>> = vec![Vec::new()];
    let mut used = 0usize;
    for (key, value) in records {
        let (key, value) = (plan(key), plan(value));
        let cost = key.cost().saturating_add(value.cost()).saturating_add(4);
        if used.saturating_add(cost) > usable && leaves.last().is_some_and(|leaf| !leaf.is_empty())
        {
            leaves.push(Vec::new());
            used = 0;
        }
        if let Some(leaf) = leaves.last_mut() {
            leaf.push(key);
            leaf.push(value);
        }
        used = used.saturating_add(cost);
    }

    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let first_leaf = 3u32;
    let mut next = first_leaf.saturating_add(count(leaves.len()));
    let mut pages: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let chunk = usable.max(1);
    for (i, leaf) in leaves.iter().enumerate() {
        let page_num = first_leaf.saturating_add(count(i));
        let mut items = Vec::new();
        for planned in leaf {
            match planned {
                Planned::Inline(bytes) => items.push(Item::data(bytes)),
                Planned::Big(bytes) => {
                    let parts: Vec<&[u8]> = bytes.chunks(chunk).collect();
                    let first = next;
                    for (j, part) in parts.iter().enumerate() {
                        let this = next;
                        next = next.saturating_add(1);
                        let after = if j.saturating_add(1) == parts.len() {
                            0
                        } else {
                            next
                        };
                        let mut header = Header::overflow(this, after);
                        header.prev_page = if j == 0 { 0 } else { this.saturating_sub(1) };
                        pages.insert(this, overflow_page(layout, &header, part));
                    }
                    items.push(Item::Overflow {
                        page: first,
                        len: count(bytes.len()),
                        deleted: false,
                    });
                }
            }
        }
        let mut header = Header::leaf(page_num);
        header.prev_page = if i == 0 {
            0
        } else {
            page_num.saturating_sub(1)
        };
        header.next_page = if i.saturating_add(1) == leaves.len() {
            0
        } else {
            page_num.saturating_add(1)
        };
        pages.insert(page_num, leaf_page(layout, &header, &items));
    }

    let fan_out = (usable / 14).max(2);
    let mut level_pages: Vec<u32> = (0..leaves.len())
        .map(|i| first_leaf.saturating_add(count(i)))
        .collect();
    let mut level = 2u8;
    while level_pages.len() > 1 {
        let mut above = Vec::new();
        for group in level_pages.chunks(fan_out) {
            let page_num = next;
            next = next.saturating_add(1);
            let children: Vec<(u32, bool)> = group.iter().map(|page| (*page, false)).collect();
            pages.insert(
                page_num,
                internal_page(layout, &Header::internal(page_num, level), &children),
            );
            above.push(page_num);
        }
        level_pages = above;
        level = level.saturating_add(1);
    }
    let root = level_pages.first().copied().unwrap_or(first_leaf);

    let last_page = next.saturating_sub(1);
    pages.insert(0, Meta::new(0, layout.page_size, last_page, 1).page(layout));
    pages.insert(
        1,
        leaf_page(
            layout,
            &Header::leaf(1),
            &[Item::data(b"main"), Item::data(&2u32.to_be_bytes())],
        ),
    );
    pages.insert(
        2,
        Meta::new(2, layout.page_size, last_page, root).page(layout),
    );
    pages.into_values().flatten().collect()
}
