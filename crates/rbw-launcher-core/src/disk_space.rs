//! The free space where the chain is kept (`spec/07-launcher.md` LA-056): Core's looks at it, for the directories that
//! the node's files are in.
//!
//! Core looks when it starts, every five minutes while it runs, and each time before it writes blocks or its chain
//! state (`core:src/init.cpp:1538-1548`, `:2034-2060`; `core:src/flatfile.cpp:70`; `core:src/validation.cpp:2775`). The
//! node never looks, and a disk that is full ends it or leaves it behind without a word (`spec/11-open-questions.md`
//! U47). The launcher cannot look before each of its writes, so it looks more often than every five minutes.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rbw_args::ChainType;
use rbw_ipc::gui::GuiSizes;

/// What Core wants to be free at the least (`core:src/util/fs_helpers.cpp:95`), in bytes.
const MIN_DISK_SPACE: u64 = 50 << 20;

/// What it wants beside that while it runs (`core:src/init.cpp:1541`), in bytes.
pub(crate) const RESERVE: u64 = 50 << 20;

/// One GiB, which Core's text calls a GB (`core:src/init.cpp:2046`).
const GIB: u64 = 1 << 30;

/// What the node's files take on the main chain, in GiB: those that stay in its data directory, those that `-blocksdir`
/// moves, and what is left of the second with `-prune`.
///
/// The node's documents count 762 GiB at height 978,065 (`rbitcoin:docs/operator/mainnet.md:17-21`), and give the parts
/// for height 962,298: 730 GiB, of which 200 GiB are hot and 486 GiB are the file that `-prune` cuts
/// (`rbitcoin:SCHEMA.md:945-959`). These are those parts at the later total. They are looked up again with each release
/// of the node that is taken in.
pub(crate) const MAIN_CHAIN: Sizes = Sizes {
    data: 210,
    blocks: 552,
    pruned_blocks: 45,
};

/// See [`MAIN_CHAIN`].
pub(crate) struct Sizes {
    pub data: u64,
    pub blocks: u64,
    pub pruned_blocks: u64,
}

/// What the node's files take on the main chain, in bytes, with and without `-prune`.
pub(crate) fn main_chain() -> GuiSizes {
    let Sizes {
        data,
        blocks,
        pruned_blocks,
    } = MAIN_CHAIN;
    GuiSizes {
        whole: data.saturating_add(blocks).saturating_mul(GIB),
        pruned: data.saturating_add(pruned_blocks).saturating_mul(GIB),
    }
}

/// A file system: which one it is, and how many bytes are free on it for this user.
#[derive(Clone, Copy)]
struct Volume {
    id: u64,
    free: u64,
}

/// The file system of `dir`; `None` when it gives no answer, which is not taken for a full one.
fn volume(dir: &Path) -> Option<Volume> {
    let id = std::fs::metadata(dir).ok()?.dev();
    let space = rustix::fs::statvfs(dir).ok()?;
    let free = space.f_bavail.saturating_mul(space.f_frsize);
    Some(Volume { id, free })
}

/// How many bytes are free for this user at `dir`, if the system says so.
pub(crate) fn free(dir: &Path) -> Option<u64> {
    volume(dir).map(|volume| volume.free)
}

/// `CheckDiskSpace` (`core:src/util/fs_helpers.cpp:93-99`) for several directories: the first one that has less free
/// than Core's minimum and `additional` bytes.
pub(crate) fn low(dirs: &[PathBuf], additional: u64) -> Option<&Path> {
    let needed = MIN_DISK_SPACE.saturating_add(additional);
    dirs.iter()
        .find(|dir| volume(dir).is_some_and(|volume| volume.free < needed))
        .map(PathBuf::as_path)
}

/// Core's words for a directory whose disk is full (`core:src/init.cpp:2035`, `:2039`).
pub(crate) fn low_text(dir: &Path) -> Vec<u8> {
    [
        b"Disk space is low for \"",
        dir.as_os_str().as_bytes(),
        b"\"",
    ]
    .concat()
}

/// Core's warning at the first start of a chain (`core:src/init.cpp:2044-2060`), with the node's sizes instead of
/// Core's: one for each directory whose disk cannot take what will be in it. `blocks` is the directory of `-blocksdir`
/// if one was given. Only the main chain has sizes: the node's documents give none for another.
pub(crate) fn new_chain_warnings(
    chain: ChainType,
    pruned: bool,
    data: &Path,
    blocks: Option<&Path>,
) -> Vec<Vec<u8>> {
    if chain != ChainType::Main {
        return Vec::new();
    }
    let moved = if pruned {
        MAIN_CHAIN.pruned_blocks
    } else {
        MAIN_CHAIN.blocks
    };
    let parts = match blocks {
        Some(blocks) => vec![(data, MAIN_CHAIN.data), (blocks, moved)],
        None => vec![(data, MAIN_CHAIN.data.saturating_add(moved))],
    };
    lacking(&parts, volume)
}

/// The warnings for `parts`, each a directory and the GiB that will be in it. Two directories on one disk share what is
/// free: the second has what the first leaves.
fn lacking(parts: &[(&Path, u64)], volume: impl Fn(&Path) -> Option<Volume>) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    let mut before: Option<(u64, u64)> = None;
    for &(dir, size) in parts {
        let Some(here) = volume(dir) else { continue };
        let shared = before.map_or(0, |(id, size)| if id == here.id { size } else { 0 });
        let bytes = size.saturating_add(shared).saturating_mul(GIB);
        if here.free < MIN_DISK_SPACE.saturating_add(bytes) {
            let size = size.to_string();
            texts.push(
                [
                    b"Disk space for \"",
                    dir.as_os_str().as_bytes(),
                    b"\" may not accommodate the block files. Approximately ",
                    size.as_bytes(),
                    b" GB of data will be stored in this directory.",
                ]
                .concat(),
            );
        }
        before = Some((here.id, size));
    }
    texts
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/proc` has a file system of its own, which says that none of its space is free.
    const FULL: &str = "/proc";

    #[test]
    fn a_full_disk_is_low_and_one_that_does_not_answer_is_not() {
        let (room, full) = (std::env::temp_dir(), PathBuf::from(FULL));
        let missing = PathBuf::from("/no-such-directory");
        let dirs = [room.clone(), missing.clone(), full.clone()];
        assert_eq!(low(&dirs, 0), Some(full.as_path()));
        assert_eq!(low(&dirs, RESERVE), Some(full.as_path()));
        assert_eq!(low(&[missing], u64::MAX), None);
        assert_eq!(low(&[], 0), None);
        // More than any disk has.
        assert_eq!(
            low(std::slice::from_ref(&room), u64::MAX),
            Some(room.as_path())
        );
        assert_eq!(low_text(&full), b"Disk space is low for \"/proc\"");
    }

    #[test]
    fn the_first_start_says_what_will_be_in_a_directory_that_is_too_small() {
        // Each directory's disk, and the GiB that are free on it.
        let text = |free: &[(&str, u64, u64)], parts: &[(&str, u64)]| {
            let parts: Vec<_> = parts
                .iter()
                .map(|&(dir, size)| (Path::new(dir), size))
                .collect();
            let volume = |dir: &Path| {
                let found = free.iter().find(|(name, ..)| Path::new(name) == dir);
                found.map(|&(_, id, gib)| Volume {
                    id,
                    free: gib * GIB,
                })
            };
            let texts = lacking(&parts, volume);
            let texts: Vec<_> = texts
                .iter()
                .map(|text| String::from_utf8_lossy(text).into_owned())
                .collect();
            texts.join("\n")
        };
        let warning = |dir: &str, size: u64| {
            format!(
                "Disk space for \"{dir}\" may not accommodate the block files. Approximately {size} GB of data will be stored in this directory."
            )
        };
        let whole = [("/data", 762)];
        assert_eq!(text(&[("/data", 1, 763)], &whole), "");
        // Core's 50 MiB have to be left as well.
        assert_eq!(text(&[("/data", 1, 762)], &whole), warning("/data", 762));
        assert_eq!(text(&[], &whole), "");

        let split = [("/data", 210), ("/blocks", 552)];
        assert_eq!(text(&[("/data", 1, 211), ("/blocks", 2, 553)], &split), "");
        assert_eq!(
            text(&[("/data", 1, 210), ("/blocks", 2, 552)], &split),
            [warning("/data", 210), warning("/blocks", 552)].join("\n")
        );
        // On one disk: the second has what the first leaves.
        assert_eq!(text(&[("/data", 1, 763), ("/blocks", 1, 763)], &split), "");
        assert_eq!(
            text(&[("/data", 1, 600), ("/blocks", 1, 600)], &split),
            warning("/blocks", 552)
        );
    }

    #[test]
    fn only_the_main_chain_has_sizes() {
        let (full, room) = (Path::new(FULL), std::env::temp_dir());
        for chain in [
            ChainType::Testnet,
            ChainType::Testnet4,
            ChainType::Signet,
            ChainType::Regtest,
        ] {
            assert!(new_chain_warnings(chain, false, full, Some(full)).is_empty());
        }
        let sizes = |pruned, blocks| -> Vec<Option<u64>> {
            new_chain_warnings(ChainType::Main, pruned, full, blocks)
                .iter()
                .map(|text| {
                    let text = String::from_utf8_lossy(text).into_owned();
                    let (_, size) = text.split_once("Approximately ")?;
                    size.split_once(" GB")?.0.parse().ok()
                })
                .collect()
        };
        assert_eq!(sizes(false, None), [Some(762)]);
        assert_eq!(sizes(true, None), [Some(255)]);
        assert_eq!(sizes(false, Some(full)), [Some(210), Some(552)]);
        assert_eq!(sizes(true, Some(full)), [Some(210), Some(45)]);
        // A directory that is not there says nothing about its disk.
        assert_eq!(
            sizes(false, Some(&room.join("no-such-directory"))),
            [Some(210)]
        );
    }
}
