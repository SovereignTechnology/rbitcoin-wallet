//! Files built byte by byte: what Core reads, each of Core's refusals, and hostile files.

use std::collections::BTreeMap;

use crate::writer::{Header, Item, Layout, Meta, internal_page, leaf_page, overflow_page, write};
use crate::{BdbError, Records, parse};

const LITTLE: Layout = Layout {
    page_size: 4096,
    big_endian: false,
};
const BIG: Layout = Layout {
    page_size: 4096,
    big_endian: true,
};

/// A file as pages: 0 outer metadata, 1 outer root, 2 the subdatabase's metadata, 3 a leaf, 4 an overflow page.
struct Pages {
    layout: Layout,
    pages: Vec<Vec<u8>>,
}

fn base_items() -> Vec<Item> {
    vec![
        Item::data(b"k1"),
        Item::data(b"v1"),
        Item::data(b"k2"),
        Item::Overflow {
            page: 4,
            len: 10,
            deleted: false,
        },
    ]
}

fn expected() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (b"k1".to_vec(), b"v1".to_vec()),
        (b"k2".to_vec(), b"0123456789".to_vec()),
    ]
}

fn pairs(records: &Records) -> Vec<(Vec<u8>, Vec<u8>)> {
    records
        .iter()
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect()
}

fn outer_root(layout: Layout, items: &[Item]) -> Vec<u8> {
    leaf_page(layout, &Header::leaf(1), items)
}

fn main_items() -> Vec<Item> {
    vec![Item::data(b"main"), Item::data(&2u32.to_be_bytes())]
}

impl Pages {
    fn base(layout: Layout) -> Self {
        let size = layout.page_size;
        Self {
            layout,
            pages: vec![
                Meta::new(0, size, 4, 1).page(layout),
                outer_root(layout, &main_items()),
                Meta::new(2, size, 4, 3).page(layout),
                leaf_page(layout, &Header::leaf(3), &base_items()),
                overflow_page(layout, &Header::overflow(4, 0), b"0123456789"),
            ],
        }
    }

    fn last_page(&self) -> u32 {
        u32::try_from(self.pages.len() - 1).unwrap()
    }

    /// Adds a page and states the new last page in both metadata pages.
    fn push(&mut self, page: Vec<u8>) {
        self.pages.push(page);
        let (size, last) = (self.layout.page_size, self.last_page());
        self.pages[0] = Meta::new(0, size, last, 1).page(self.layout);
        self.pages[2] = Meta::new(2, size, last, 3).page(self.layout);
    }

    fn inner(&mut self, meta: &Meta) {
        self.pages[2] = meta.page(self.layout);
    }

    fn outer(&mut self, meta: &Meta) {
        self.pages[0] = meta.page(self.layout);
    }

    fn inner_meta(&self) -> Meta {
        Meta::new(2, self.layout.page_size, self.last_page(), 3)
    }

    fn outer_meta(&self) -> Meta {
        Meta::new(0, self.layout.page_size, self.last_page(), 1)
    }

    fn bytes(&self) -> Vec<u8> {
        self.pages.concat()
    }

    fn parse(&self) -> Result<Records, BdbError> {
        parse(&self.bytes())
    }

    fn error(&self) -> BdbError {
        self.parse().map(|_| ()).unwrap_err()
    }
}

#[test]
fn base_file_reads_in_both_byte_orders_and_every_page_size() {
    for big_endian in [false, true] {
        for page_size in [512, 4096, 65536] {
            let pages = Pages::base(Layout {
                page_size,
                big_endian,
            });
            assert_eq!(
                pairs(&pages.parse().unwrap()),
                expected(),
                "{page_size} {big_endian}"
            );
        }
    }
}

#[test]
fn records_answer_as_core_batches_do() {
    let records = Pages::base(LITTLE).parse().unwrap();
    assert_eq!(records.len(), 2);
    assert!(!records.is_empty());
    assert_eq!(records.get(b"k1"), Some(&b"v1"[..]));
    assert_eq!(records.get(b"k"), None);
    assert!(records.contains(b"k2"));
    let found: Vec<&[u8]> = records.with_prefix(b"k").map(|(k, _)| k).collect();
    assert_eq!(found, vec![&b"k1"[..], &b"k2"[..]]);
    assert_eq!(records.with_prefix(b"k2").count(), 1);
    assert_eq!(records.with_prefix(b"x").count(), 0);
    assert_eq!(format!("{records:?}"), "Records(<redacted>)");
}

#[test]
fn from_pairs_keeps_the_first_of_a_key() {
    let records = Records::from_pairs([
        (b"a".to_vec(), b"1".to_vec()),
        (b"a".to_vec(), b"2".to_vec()),
    ]);
    assert_eq!(records.get(b"a"), Some(&b"1"[..]));
}

/// A deterministic spread of records: small ones, and some that need overflow pages.
fn many(count: usize, big_every: usize, big_len: usize) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut records = BTreeMap::new();
    for i in 0..count {
        let key = format!("key{i:05}").into_bytes();
        let len = if big_every != 0 && i % big_every == 0 {
            big_len
        } else {
            20 + i % 13
        };
        let value: Vec<u8> = (0..len)
            .map(|j| u8::try_from((i * 31 + j * 7) % 251).unwrap())
            .collect();
        records.insert(key, value);
    }
    records
}

#[test]
fn the_writer_gives_files_that_read_back_whole() {
    for big_endian in [false, true] {
        for page_size in [512, 4096] {
            let layout = Layout {
                page_size,
                big_endian,
            };
            for records in [BTreeMap::new(), many(1, 0, 0), many(600, 37, 3 * 4096 + 5)] {
                let file = write(&records, layout);
                let read = parse(&file).unwrap();
                let read: BTreeMap<Vec<u8>, Vec<u8>> = pairs(&read).into_iter().collect();
                assert_eq!(read, records, "{page_size} {big_endian}");
            }
        }
    }
}

#[test]
fn a_file_of_512_byte_pages_has_internal_pages_on_more_than_one_level() {
    let records = many(600, 0, 0);
    let file = write(
        &records,
        Layout {
            page_size: 512,
            big_endian: false,
        },
    );
    // The root, per the subdatabase's metadata, is an internal page above another level of internal pages.
    let root = u32::from_le_bytes(file[512 * 2 + 88..512 * 2 + 92].try_into().unwrap());
    let root_page = &file[usize::try_from(root).unwrap() * 512..];
    assert_eq!(root_page[25], 3);
    assert!(root_page[24] >= 3);
    assert_eq!(parse(&file).unwrap().len(), 600);
}

#[test]
fn trailing_bytes_less_than_a_page_are_allowed() {
    let mut file = Pages::base(LITTLE).bytes();
    file.extend_from_slice(&[0xab; 100]);
    assert_eq!(pairs(&parse(&file).unwrap()), expected());
}

#[test]
fn a_short_file_ends_in_a_read() {
    let file = Pages::base(LITTLE).bytes();
    for len in [0, 1, 12, 511] {
        assert_eq!(
            parse(&file[..len]).map(|_| ()).unwrap_err(),
            BdbError::READ_END
        );
    }
}

type Change = fn(&mut Meta);

fn case(change: Change, error: BdbError) -> (Change, BdbError) {
    (change, error)
}

#[test]
fn metadata_checks_come_in_cores_order() {
    let cases = [
        case(|m| m.page_num = 1, BdbError::META_PAGE_NUMBER),
        case(|m| m.magic = 0x1234_5678, BdbError::NOT_BDB),
        case(|m| m.version = 8, BdbError::VERSION),
        case(|m| m.page_size = 256, BdbError::PAGE_SIZE),
        case(|m| m.page_size = 1000, BdbError::PAGE_SIZE),
        case(|m| m.page_size = 131_072, BdbError::PAGE_SIZE),
        case(|m| m.page_type = 8, BdbError::META_TYPE),
        case(|m| m.flags = 0, BdbError::FLAGS),
        case(|m| m.flags = 0x21, BdbError::FLAGS),
        case(|m| m.last_page = 5, BdbError::LAST_PAGE),
        case(|m| m.encrypt_algo = 1, BdbError::ENCRYPTED),
        case(|m| m.lsn = (0, 2), BdbError::LSN),
        // Two faults: the first check wins.
        case(
            |m| {
                m.page_num = 1;
                m.magic = 0;
            },
            BdbError::META_PAGE_NUMBER,
        ),
        case(
            |m| {
                m.version = 8;
                m.page_type = 1;
            },
            BdbError::VERSION,
        ),
    ];
    for layout in [LITTLE, BIG] {
        for (change, error) in &cases {
            let mut pages = Pages::base(layout);
            let mut meta = pages.outer_meta();
            change(&mut meta);
            pages.outer(&meta);
            assert_eq!(pages.error(), *error, "outer {error}");
        }
    }
}

#[test]
fn the_subdatabases_metadata_is_checked_too() {
    let cases = [
        case(|m| m.page_num = 3, BdbError::META_PAGE_NUMBER),
        case(|m| m.magic = 0, BdbError::NOT_BDB),
        case(|m| m.version = 10, BdbError::VERSION),
        case(|m| m.page_size = 3000, BdbError::PAGE_SIZE),
        case(|m| m.page_type = 5, BdbError::META_TYPE),
        case(|m| m.flags = 1, BdbError::FLAGS),
        case(|m| m.page_size = 8192, BdbError::INNER_PAGE_SIZE),
        case(|m| m.last_page = 5, BdbError::INNER_LAST_PAGE),
        case(|m| m.encrypt_algo = 2, BdbError::ENCRYPTED),
    ];
    for (change, error) in &cases {
        let mut pages = Pages::base(LITTLE);
        let mut meta = pages.inner_meta();
        change(&mut meta);
        pages.inner(&meta);
        assert_eq!(pages.error(), *error, "inner {error}");
    }
    // Berkeley DB does not keep the subdatabase's last page up to date; Core does not look at it but against the file's.
    let mut pages = Pages::base(LITTLE);
    let mut meta = pages.inner_meta();
    meta.last_page = 0;
    pages.inner(&meta);
    assert_eq!(pairs(&pages.parse().unwrap()), expected());
}

#[test]
fn a_file_smaller_than_its_page_size_fails_at_the_second_page() {
    // `uint32_t((size / page_size) - 1)` is the largest number when the file is smaller than a page.
    let mut file = Meta::new(0, 4096, u32::MAX, 1).page(Layout {
        page_size: 512,
        big_endian: false,
    });
    file[20..24].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(parse(&file).map(|_| ()).unwrap_err(), BdbError::READ_END);
}

#[test]
fn every_page_needs_a_reset_lsn() {
    for page in 1..5 {
        for lsn in [(0, 0), (1, 1), (0, 2)] {
            let mut pages = Pages::base(BIG);
            let mut bytes = pages.pages[page].clone();
            BIG.put_u32(&mut bytes, 0, lsn.0);
            BIG.put_u32(&mut bytes, 4, lsn.1);
            pages.pages[page] = bytes;
            assert_eq!(pages.error(), BdbError::LSN, "page {page}");
        }
    }
}

#[test]
fn the_outer_root_names_the_subdatabase() {
    let layout = LITTLE;
    let check = |header: Header, items: &[Item], error: BdbError| {
        let mut pages = Pages::base(layout);
        pages.pages[1] = leaf_page(layout, &header, items);
        assert_eq!(pages.error(), error);
    };
    check(
        Header::internal(1, 1),
        &main_items(),
        BdbError::OUTER_ROOT_TYPE,
    );
    let mut three = main_items();
    three.push(Item::data(b"x"));
    check(Header::leaf(1), &three, BdbError::OUTER_ROOT_ENTRIES);
    check(
        Header::leaf(1),
        &main_items()[..1],
        BdbError::OUTER_ROOT_ENTRIES,
    );
    check(
        Header::leaf(1),
        &[Item::data(b"mainx"), Item::data(&2u32.to_be_bytes())],
        BdbError::SUBDATABASE_NAME,
    );
    check(
        Header::leaf(1),
        &[
            Item::Overflow {
                page: 4,
                len: 4,
                deleted: false,
            },
            Item::data(&2u32.to_be_bytes()),
        ],
        BdbError::SUBDATABASE_NAME,
    );
    check(
        Header::leaf(1),
        &[Item::data(b"main"), Item::data(&[0, 0, 2])],
        BdbError::SUBDATABASE_PAGE_LENGTH,
    );
    check(
        Header::leaf(1),
        &[
            Item::data(b"main"),
            Item::Overflow {
                page: 4,
                len: 4,
                deleted: false,
            },
        ],
        BdbError::SUBDATABASE_PAGE_LENGTH,
    );
    check(
        Header::leaf(1),
        &[Item::data(b"main"), Item::data(&5u32.to_be_bytes())],
        BdbError::SUBDATABASE_PAGE,
    );
    let mut wrong = Header::leaf(1);
    wrong.page_num = 2;
    check(wrong, &main_items(), BdbError::PAGE_NUMBER);
    // Core does not look at the deleted flag here.
    let mut pages = Pages::base(layout);
    pages.pages[1] = leaf_page(
        layout,
        &Header::leaf(1),
        &[
            Item::Data {
                bytes: b"main".to_vec(),
                deleted: true,
            },
            Item::data(&2u32.to_be_bytes()),
        ],
    );
    assert_eq!(pairs(&pages.parse().unwrap()), expected());
}

#[test]
fn page_headers_are_checked() {
    let layout = LITTLE;
    let mut pages = Pages::base(layout);
    let mut header = Header::leaf(3);
    header.page_num = 7;
    pages.pages[3] = leaf_page(layout, &header, &base_items());
    assert_eq!(pages.error(), BdbError::PAGE_NUMBER);

    let mut pages = Pages::base(layout);
    let mut header = Header::leaf(3);
    header.level = 0;
    pages.pages[3] = leaf_page(layout, &header, &base_items());
    assert_eq!(pages.error(), BdbError::LEVEL);

    let mut pages = Pages::base(layout);
    let mut header = Header::overflow(4, 0);
    header.level = 1;
    pages.pages[4] = overflow_page(layout, &header, b"0123456789");
    assert_eq!(pages.error(), BdbError::LEVEL);
}

#[test]
fn the_tree_is_walked_by_level() {
    let layout = LITTLE;
    // An internal root at level 2 over the leaf.
    let mut pages = Pages::base(layout);
    pages.push(internal_page(
        layout,
        &Header::internal(5, 2),
        &[(3, false), (9, true)],
    ));
    let mut meta = pages.inner_meta();
    meta.root = 5;
    pages.inner(&meta);
    assert_eq!(pairs(&pages.parse().unwrap()), expected());

    // A child at a level that is not one below its parent.
    let mut pages = Pages::base(layout);
    pages.push(internal_page(
        layout,
        &Header::internal(5, 3),
        &[(3, false)],
    ));
    let mut meta = pages.inner_meta();
    meta.root = 5;
    pages.inner(&meta);
    assert_eq!(pages.error(), BdbError::TREE_LEVEL);

    // A page that points to itself.
    let mut pages = Pages::base(layout);
    pages.push(internal_page(
        layout,
        &Header::internal(5, 2),
        &[(3, false), (5, false)],
    ));
    let mut meta = pages.inner_meta();
    meta.root = 5;
    pages.inner(&meta);
    assert_eq!(pages.error(), BdbError::TREE_LEVEL);

    // Two records to the same leaf: Core reads it twice, to the same records.
    let mut pages = Pages::base(layout);
    pages.push(internal_page(
        layout,
        &Header::internal(5, 2),
        &[(3, false), (3, false)],
    ));
    let mut meta = pages.inner_meta();
    meta.root = 5;
    pages.inner(&meta);
    assert_eq!(pairs(&pages.parse().unwrap()), expected());

    // The same leaf reached at two levels: refused when it is reached the second time, as in Core.
    let mut pages = Pages::base(layout);
    pages.push(internal_page(
        layout,
        &Header::internal(5, 2),
        &[(3, false)],
    ));
    pages.push(internal_page(
        layout,
        &Header::internal(6, 3),
        &[(3, false), (5, false)],
    ));
    let mut meta = pages.inner_meta();
    meta.root = 6;
    pages.inner(&meta);
    assert_eq!(pages.error(), BdbError::TREE_LEVEL);

    // A leaf as root above level 1.
    let mut pages = Pages::base(layout);
    let mut header = Header::leaf(3);
    header.level = 2;
    pages.pages[3] = leaf_page(layout, &header, &base_items());
    assert_eq!(pages.error(), BdbError::LEAF_LEVEL);

    // An overflow page or a page of another type in the tree.
    let mut pages = Pages::base(layout);
    let mut meta = pages.inner_meta();
    meta.root = 4;
    pages.inner(&meta);
    assert_eq!(pages.error(), BdbError::PAGE_TYPE);
    let mut pages = Pages::base(layout);
    let mut header = Header::leaf(3);
    header.page_type = 13;
    pages.pages[3] = leaf_page(layout, &header, &base_items());
    assert_eq!(pages.error(), BdbError::PAGE_TYPE);

    // A root past the end of the file.
    let mut pages = Pages::base(layout);
    let mut meta = pages.inner_meta();
    meta.root = 9;
    pages.inner(&meta);
    assert_eq!(pages.error(), BdbError::READ_END);
}

#[test]
fn leaf_records_are_paired_as_core_pairs_them() {
    let layout = BIG;
    let leaf = |items: &[Item]| {
        let mut pages = Pages::base(layout);
        pages.pages[3] = leaf_page(layout, &Header::leaf(3), items);
        pages.parse()
    };
    let deleted = |bytes: &[u8]| Item::Data {
        bytes: bytes.to_vec(),
        deleted: true,
    };
    assert_eq!(
        leaf(&base_items()[..3]).map(|_| ()).unwrap_err(),
        BdbError::ODD_RECORDS
    );
    // A deleted key: the value becomes the key, as in Core.
    let records = leaf(&[
        deleted(b"k1"),
        Item::data(b"v1"),
        Item::data(b"k2"),
        Item::data(b"v2"),
    ])
    .unwrap();
    assert_eq!(pairs(&records), vec![(b"v1".to_vec(), b"k2".to_vec())]);
    // A deleted pair.
    let records = leaf(&[
        deleted(b"k1"),
        deleted(b"v1"),
        Item::data(b"k2"),
        Item::data(b"v2"),
    ])
    .unwrap();
    assert_eq!(pairs(&records), vec![(b"k2".to_vec(), b"v2".to_vec())]);
    // A deleted overflow record is not followed.
    let records = leaf(&[
        Item::data(b"k"),
        Item::Overflow {
            page: 3,
            len: 99,
            deleted: true,
        },
        Item::data(b"v"),
        Item::data(b"w"),
    ])
    .unwrap();
    assert_eq!(pairs(&records), vec![(b"k".to_vec(), b"v".to_vec())]);
    // Of two records with one key the first counts.
    let records = leaf(&[
        Item::data(b"k"),
        Item::data(b"a"),
        Item::data(b"k"),
        Item::data(b"b"),
    ])
    .unwrap();
    assert_eq!(pairs(&records), vec![(b"k".to_vec(), b"a".to_vec())]);
    // Empty keys and values.
    let records = leaf(&[Item::data(b""), Item::data(b"")]).unwrap();
    assert_eq!(pairs(&records), vec![(Vec::new(), Vec::new())]);
}

#[test]
fn record_positions_and_types_are_checked() {
    let layout = LITTLE;
    let with = |items: &[Item], change: &dyn Fn(&mut Vec<u8>)| {
        let mut pages = Pages::base(layout);
        let mut page = leaf_page(layout, &Header::leaf(3), items);
        change(&mut page);
        pages.pages[3] = page;
        pages.error()
    };
    // An index that points into the index.
    assert_eq!(
        with(&base_items(), &|page| layout.put_u16(page, 26, 27)),
        BdbError::DATA_POSITION
    );
    assert_eq!(
        with(&base_items(), &|page| layout.put_u16(page, 28, 29)),
        BdbError::DATA_POSITION
    );
    for record_type in [0, 2, 4, 0x82, 0xff] {
        let items = [
            Item::Raw {
                record_type,
                len: 1,
                bytes: vec![0],
            },
            Item::data(b"v"),
        ];
        assert_eq!(
            with(&items, &|_| {}),
            BdbError::RECORD_TYPE,
            "{record_type}"
        );
    }
    // Internal pages.
    let internal = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut pages = Pages::base(layout);
        let mut page = internal_page(layout, &Header::internal(5, 2), &[(3, false)]);
        change(&mut page);
        pages.push(page);
        let mut meta = pages.inner_meta();
        meta.root = 5;
        pages.inner(&meta);
        pages.error()
    };
    assert_eq!(
        internal(&|page| layout.put_u16(page, 26, 10)),
        BdbError::INTERNAL_POSITION
    );
    assert_eq!(
        internal(&|page| page[4096 - 12 + 2] = 3),
        BdbError::INTERNAL_TYPE
    );
    assert_eq!(
        internal(&|page| page[4096 - 12 + 2] = 0x83),
        BdbError::INTERNAL_TYPE
    );
}

#[test]
fn overflow_records_are_checked() {
    let layout = LITTLE;
    let with = |item: Item, overflow: Option<Vec<u8>>| {
        let mut pages = Pages::base(layout);
        pages.pages[3] = leaf_page(layout, &Header::leaf(3), &[Item::data(b"k"), item]);
        if let Some(page) = overflow {
            pages.pages[4] = page;
        }
        pages.parse()
    };
    let to = |page: u32, len: u32| Item::Overflow {
        page,
        len,
        deleted: false,
    };
    // The largest length is the file's pages but one.
    assert_eq!(
        with(to(4, 4 * 4096 + 1), None).map(|_| ()).unwrap_err(),
        BdbError::OVERFLOW_LENGTH
    );
    assert!(with(to(4, 4 * 4096), None).is_ok());
    assert_eq!(
        with(to(3, 10), None).map(|_| ()).unwrap_err(),
        BdbError::OVERFLOW_TYPE
    );
    assert_eq!(
        with(to(4, 9), None).map(|_| ()).unwrap_err(),
        BdbError::OVERFLOW_SIZE
    );
    // Less data than stated is taken as it is.
    let records = with(to(4, 20), None).unwrap();
    assert_eq!(records.get(b"k"), Some(&b"0123456789"[..]));
    // A chain that comes back: with data it outgrows the length, without it is ours.
    let back = overflow_page(layout, &Header::overflow(4, 4), b"0123456789");
    assert_eq!(
        with(to(4, 15), Some(back)).map(|_| ()).unwrap_err(),
        BdbError::OVERFLOW_SIZE
    );
    let empty_loop = overflow_page(layout, &Header::overflow(4, 4), b"");
    assert_eq!(
        with(to(4, 15), Some(empty_loop)).map(|_| ()).unwrap_err(),
        BdbError::OVERFLOW_LOOP
    );
    // Page 0 ends a chain; a chain past the end of the file fails to read.
    let mut past = Header::overflow(4, 9);
    past.hf_offset = Some(10);
    let past = overflow_page(layout, &past, b"0123456789");
    assert_eq!(
        with(to(4, 15), Some(past)).map(|_| ()).unwrap_err(),
        BdbError::READ_END
    );
}

#[test]
fn overflow_chains_of_more_pages_read_whole() {
    for big_endian in [false, true] {
        let layout = Layout {
            page_size: 512,
            big_endian,
        };
        let mut pages = Pages::base(layout);
        let part = |i: u8| vec![i; 486];
        pages.pages[4] = overflow_page(layout, &Header::overflow(4, 5), &part(1));
        pages.push(overflow_page(layout, &Header::overflow(5, 6), &part(2)));
        pages.push(overflow_page(
            layout,
            &Header::overflow(6, 0),
            &part(3)[..7],
        ));
        pages.pages[3] = leaf_page(
            layout,
            &Header::leaf(3),
            &[
                Item::data(b"k"),
                Item::Overflow {
                    page: 4,
                    len: 486 * 2 + 7,
                    deleted: false,
                },
            ],
        );
        let records = pages.parse().unwrap();
        let mut want = part(1);
        want.extend(part(2));
        want.extend(&part(3)[..7]);
        assert_eq!(records.get(b"k"), Some(&want[..]));
    }
}

#[test]
fn our_bounds_refuse_what_berkeley_db_never_writes() {
    let layout = LITTLE;
    // A record that runs into the next page: Core reads on.
    let mut pages = Pages::base(layout);
    let mut page = leaf_page(
        layout,
        &Header::leaf(3),
        &[Item::data(b"k"), Item::data(b"v")],
    );
    layout.put_u16(&mut page, 28, 4090);
    layout.put_u16(&mut page, 4090, 100);
    page[4092] = 1;
    pages.pages[3] = page;
    assert_eq!(pages.error(), BdbError::RECORD_OUTSIDE_PAGE);

    // An internal page whose record runs past the page.
    let mut pages = Pages::base(layout);
    let mut page = internal_page(layout, &Header::internal(5, 2), &[(3, false)]);
    layout.put_u16(&mut page, 4096 - 12, 8);
    pages.push(page);
    pages.push(leaf_page(layout, &Header::leaf(6), &[]));
    let mut meta = pages.inner_meta();
    meta.root = 5;
    pages.inner(&meta);
    assert_eq!(pages.error(), BdbError::RECORD_OUTSIDE_PAGE);

    // Overflow data longer than the page, read from the next one.
    let mut pages = Pages::base(layout);
    let mut header = Header::overflow(4, 0);
    header.hf_offset = Some(5000);
    pages.pages[4] = overflow_page(layout, &header, b"");
    pages.push(leaf_page(layout, &Header::leaf(5), &[]));
    pages.pages[3] = leaf_page(
        layout,
        &Header::leaf(3),
        &[
            Item::data(b"k"),
            Item::Overflow {
                page: 4,
                len: 5000,
                deleted: false,
            },
        ],
    );
    assert_eq!(pages.error(), BdbError::OVERFLOW_OUTSIDE_PAGE);

    // One overflow item for many records: more pages read than the file has.
    let mut pages = Pages::base(layout);
    let mut items = Vec::new();
    for i in 0..6u8 {
        items.push(Item::data(&[i]));
        items.push(Item::Overflow {
            page: 4,
            len: 10,
            deleted: false,
        });
    }
    pages.pages[3] = leaf_page(layout, &Header::leaf(3), &items);
    assert_eq!(pages.error(), BdbError::OVERFLOW_LOOP);

    // One big record for many values: more data than the file.
    let mut pages = Pages::base(layout);
    let mut items = vec![Item::data(b"k0"), Item::data(&[7; 3000])];
    for i in 1..8u8 {
        items.push(Item::data(&[b'k', i]));
        items.push(Item::data(b"x"));
    }
    let mut page = leaf_page(layout, &Header::leaf(3), &items);
    let big = u16::from_le_bytes([page[28], page[29]]);
    for pair in 1..8 {
        layout.put_u16(&mut page, 26 + (pair * 2 + 1) * 2, big);
    }
    pages.pages[3] = page;
    assert_eq!(pages.error(), BdbError::TOO_MUCH_DATA);
}

#[test]
fn truncation_anywhere_gives_an_error_or_the_same_records() {
    let layout = Layout {
        page_size: 512,
        big_endian: false,
    };
    let records = many(40, 7, 1000);
    let file = write(&records, layout);
    for len in 0..file.len() {
        let mut cut = file[..len].to_vec();
        assert!(parse(&cut).is_err(), "{len}");
        // The same, with the outer metadata stating the pages that are left.
        if len >= 512 {
            let last = u32::try_from(len / 512).unwrap().wrapping_sub(1);
            cut[32..36].copy_from_slice(&last.to_le_bytes());
            if let Ok(read) = parse(&cut) {
                let read: BTreeMap<Vec<u8>, Vec<u8>> = pairs(&read).into_iter().collect();
                assert_eq!(read, records, "{len}");
            }
        }
    }
}

#[test]
fn no_change_of_one_byte_panics() {
    for layout in [
        Layout {
            page_size: 512,
            big_endian: false,
        },
        Layout {
            page_size: 512,
            big_endian: true,
        },
    ] {
        let mut pages = Pages::base(layout);
        pages.push(internal_page(
            layout,
            &Header::internal(5, 2),
            &[(3, false)],
        ));
        let mut meta = pages.inner_meta();
        meta.root = 5;
        pages.inner(&meta);
        let file = pages.bytes();
        assert_eq!(pairs(&parse(&file).unwrap()), expected());
        for at in 0..file.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut changed = file.clone();
                changed[at] ^= mask;
                let _ = parse(&changed);
            }
        }
    }
}
