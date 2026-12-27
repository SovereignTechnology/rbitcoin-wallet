//! What an earlier `-blocksdir` or `-prune` left in the node's data directory (`spec/07-launcher.md` LA-055).
//!
//! Both options change the node's store for good. With `datadir_cold` a part of its files is in a second directory, and
//! the node starts only with the key and with the files where the key says; once it has run with `prune_seqsigwit` it
//! starts only with that key (`rbitcoin:docs/operator/operations.md:373-400`). It refuses the rest, one mistake at a
//! time and in the words of its own settings. So the launcher looks first and says what helps, in the words of the
//! options. It reads names of files and changes nothing.
//!
//! A second directory that belongs to another data directory is looked for as well, because the node does not notice
//! it. It cuts files that hold more than its data directory names down to that
//! (`rbitcoin:crates/rbitcoin-store/src/tx_table/mod.rs:1094-1102`), and the node that they belong to never starts
//! again. When it has no store yet it takes them for what is left of a first start that was cut short: it removes them
//! if it finds no transactions there, and else ends with `store meta missing`
//! (`rbitcoin:crates/rbitcoin-store/src/store.rs:669-681`).

use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The directory of the node's files in its data directory, and in the one that `datadir_cold` names.
const STORE: &str = "store";

/// The last file that the node writes when it makes a store (`rbitcoin:crates/rbitcoin-store/src/store.rs:574-576`).
const META: &str = "meta";

/// The node's mark that a part of the files is in a second directory
/// (`rbitcoin:crates/rbitcoin-store/src/store.rs:13-15`).
const MOVED_MARK: &str = "seqsigwit.reloc";

/// The node's mark that the store was opened with `prune_seqsigwit`
/// (`rbitcoin:crates/rbitcoin-query/src/lib.rs:1396-1409`).
const PRUNED_MARK: &str = "seqsigwit.prune";

/// The files that are in the second directory when there is one, by the node's own list
/// (`rbitcoin:docs/operator/operations.md:387-400`). Every store has the first [`ALWAYS`]; the others are the indexes.
const MOVED: [&str; 14] = [
    "seqsigwit.body",
    "seqsigwit.loc",
    "seqsigwit.off",
    "seqsigwit.loc.ovf",
    "txstat.body",
    "txstat.ovf",
    "txstat.blk",
    "input.loc",
    "input.off",
    "input.body",
    "blockfilter.idx",
    "blockfilter.body",
    "sp_tweaks.idx",
    "sp_tweaks.body",
];

/// See [`MOVED`].
const ALWAYS: usize = 10;

/// What this start asks of the node's files.
pub(crate) struct Wanted<'a> {
    /// The node's data directory.
    pub datadir: &'a Path,
    /// The second directory, the value of `datadir_cold`: with `-blocksdir`.
    pub second: Option<&'a Path>,
    /// The second directory of the last start, as the conf file that was written then has it ([`second_of`]).
    pub last_second: Option<&'a Path>,
    /// Whether `-prune` is on.
    pub pruned: bool,
}

/// The value of `datadir_cold` in the node's conf file that an earlier start wrote.
pub(crate) fn second_of(conf: &Path) -> Option<PathBuf> {
    let content = fs::read(conf).ok()?;
    let value = content
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"datadir_cold="))?;
    Some(PathBuf::from(std::ffi::OsString::from_vec(value.to_vec())))
}

fn text(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn quoted(path: &Path) -> Vec<u8> {
    text(&[b"\"", path.as_os_str().as_bytes(), b"\""])
}

/// Those of the files [`MOVED`] that `store` has.
fn found(store: &Path) -> Vec<&'static str> {
    let there = |name: &&str| fs::symlink_metadata(store.join(name)).is_ok();
    MOVED.into_iter().filter(there).collect()
}

/// Whether `store` has every file that is always there.
fn is_complete(store: &Path) -> bool {
    let here = found(store);
    MOVED.iter().take(ALWAYS).all(|name| here.contains(name))
}

/// Whether two paths lead to one directory.
fn is_same(one: &Path, other: &Path) -> bool {
    let id = |dir: &Path| fs::metadata(dir).map(|found| (found.dev(), found.ino()));
    one == other || matches!((id(one), id(other)), (Ok(one), Ok(other)) if one == other)
}

fn is_empty(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none()) || !dir.exists()
}

/// Whether the node's data directory has a chain: the node has made its store there.
pub(crate) fn has_chain(datadir: &Path) -> bool {
    datadir.join(STORE).join(META).exists()
}

/// Whether the node has run with `prune_seqsigwit` there, and so starts only with that.
pub(crate) fn has_pruned(datadir: &Path) -> bool {
    datadir.join(STORE).join(PRUNED_MARK).exists()
}

/// Whether the node can start on its files as `wanted` says; else the text of the init error.
pub(crate) fn check(wanted: &Wanted<'_>) -> Result<(), Vec<u8>> {
    let store = wanted.datadir.join(STORE);
    if !wanted.pruned && has_pruned(wanted.datadir) {
        return Err(unpruned(wanted));
    }
    let split = store.join(MOVED_MARK).exists();
    match wanted.second {
        Some(second) => check_split(wanted, &store, second, split),
        None if split => Err(second_missing(wanted, &store)),
        None => Ok(()),
    }
}

/// [`check`] with `-blocksdir`: the files [`MOVED`] have to be in `second` and nowhere else. `split` is whether the
/// node has used them there before.
fn check_split(
    wanted: &Wanted<'_>,
    store: &Path,
    second: &Path,
    split: bool,
) -> Result<(), Vec<u8>> {
    let moved = second.join(STORE);
    let (here, there) = (found(store), found(&moved));
    let (here_shown, there_shown) = (quoted(store), quoted(&moved));
    if is_empty(store) {
        if is_empty(&moved) {
            return Ok(());
        }
        return Err(text(&[
            b"This data directory has no chain yet, and -blocksdir leads to block data that belongs to another one, in ",
            &there_shown,
            b". Give that other -datadir, or another -blocksdir. If the block data is of no use any more, remove ",
            &quoted(second),
            b" to begin again there.",
        ]));
    }
    if !has_chain(wanted.datadir) {
        // A first start that was cut short: the node clears its files away, in both directories, and begins again.
        return Ok(());
    }
    let both: Vec<_> = here
        .iter()
        .filter(|name| there.contains(name))
        .copied()
        .collect();
    if !both.is_empty() {
        let in_use = if split { &there_shown } else { &here_shown };
        return Err(text(&[
            b"These files of rbitcoin-node are in ",
            &here_shown,
            b" and in ",
            &there_shown,
            b": ",
            both.join(" ").as_bytes(),
            b". With -blocksdir they have to be in the second place alone. The last start used those in ",
            in_use,
            b".",
        ]));
    }
    if !here.is_empty() {
        return Err(text(&[
            b"With -blocksdir these files of rbitcoin-node have to be in ",
            &there_shown,
            b" and are still in ",
            &here_shown,
            b": ",
            here.join(" ").as_bytes(),
            b". Move them there, or start without -blocksdir.",
        ]));
    }
    let missing: Vec<_> = MOVED
        .into_iter()
        .take(ALWAYS)
        .filter(|name| !there.contains(name))
        .collect();
    if missing.is_empty() {
        let last = wanted
            .last_second
            .filter(|last| split && !is_same(last, second));
        return match last.map(|last| last.join(STORE)) {
            Some(last) if is_complete(&last) => Err(text(&[
                b"-blocksdir leads to block data in ",
                &there_shown,
                b", and that of the last start is still in ",
                &quoted(&last),
                b". rbitcoin-node does not notice when block data belongs to another data directory, and cuts off what it does not know. Give the same -blocksdir as before. If the new place has a full copy, remove the old one first.",
            ])),
            _ => Ok(()),
        };
    }
    let lacks = if missing.len() == ALWAYS {
        b"there is none".to_vec()
    } else {
        text(&[missing.join(" ").as_bytes(), b" are missing"])
    };
    Err(text(&[
        b"-blocksdir does not lead to the block data of this data directory: ",
        &lacks,
        b" in ",
        &there_shown,
        b".",
        &last_place(wanted),
        b" Give the same -blocksdir as before.",
    ]))
}

/// Where the last start had the files, if that is not where this one looks: a sentence, or nothing.
fn last_place(wanted: &Wanted<'_>) -> Vec<u8> {
    match wanted.last_second {
        Some(last) if Some(last) != wanted.second => text(&[
            b" The last start had it in ",
            &quoted(&last.join(STORE)),
            b".",
        ]),
        _ => Vec::new(),
    }
}

/// The error for a start without `-blocksdir` after one with it. The node goes by its mark alone.
fn second_missing(wanted: &Wanted<'_>, store: &Path) -> Vec<u8> {
    let (store_shown, mark) = (quoted(store), quoted(&store.join(MOVED_MARK)));
    if is_complete(store) {
        return text(&[
            b"The block data of this data directory was moved for -blocksdir and is back in ",
            &store_shown,
            b". Remove the file ",
            &mark,
            b", which tells rbitcoin-node that it is elsewhere.",
        ]);
    }
    text(&[
        b"This data directory was used with -blocksdir, and most of its block data is where that led.",
        &last_place(wanted),
        b" Give the same -blocksdir again. To do without it, move the files back to ",
        &store_shown,
        b" and then remove the file ",
        &mark,
        b".",
    ])
}

/// The error for a start without `-prune` after one with it. Core's own text (`core:src/node/chainstate.cpp:55-59`)
/// sends the user to `-reindex`, which rebuilds nothing here.
fn unpruned(wanted: &Wanted<'_>) -> Vec<u8> {
    let mut remove = quoted(wanted.datadir);
    if let Some(second) = wanted.second.or(wanted.last_second) {
        remove = text(&[&remove, b" and ", &quoted(second)]);
    }
    text(&[
        b"This data directory was used with -prune, and rbitcoin-node cannot use it without -prune again. Give -prune=550. To have all blocks again, remove ",
        &remove,
        b" and start without -prune: the whole chain is then downloaded again (-reindex does not do it). No wallet is in there unless -walletdir or -wallet put it there.",
    ])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A data directory of the node's and a second one; removed at the end.
    struct Dirs(PathBuf);

    impl Dirs {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("rbw-files-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let dirs = Self(root);
            for dir in [dirs.data(), dirs.second()] {
                fs::create_dir_all(dir.join(STORE)).unwrap();
            }
            dirs
        }

        fn data(&self) -> PathBuf {
            self.0.join("data")
        }

        fn second(&self) -> PathBuf {
            self.0.join("second")
        }

        /// What the node leaves in its own directory, whatever the options.
        fn started(&self) {
            for name in [META, "txout.body", "store.secret"] {
                fs::write(self.data().join(STORE).join(name), "").unwrap();
            }
        }

        fn mark(&self, name: &str) {
            fs::write(self.data().join(STORE).join(name), "").unwrap();
        }

        /// One start; `last` is the second directory of the one before.
        fn start(&self, blocksdir: bool, prune: bool, last: Option<&Path>) -> Result<(), String> {
            let second = self.second();
            check(&Wanted {
                datadir: &self.data(),
                second: blocksdir.then_some(second.as_path()),
                last_second: last,
                pruned: prune,
            })
            .map_err(|text| String::from_utf8(text).unwrap())
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Makes the files `names` in the store of `dir`.
    fn fill(dir: &Path, names: &[&str]) {
        for name in names {
            fs::write(dir.join(STORE).join(name), "").unwrap();
        }
    }

    fn empty(dir: &Path, names: &[&str]) {
        for name in names {
            fs::remove_file(dir.join(STORE).join(name)).unwrap();
        }
    }

    const BASE: &[&str] = MOVED.split_at(ALWAYS).0;

    #[test]
    fn a_new_data_directory_starts_with_the_options_and_without() {
        let dirs = Dirs::new("new");
        for (blocksdir, prune) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(dirs.start(blocksdir, prune, None), Ok(()));
        }
        // The node makes both directories of its own: nothing is there before its first start.
        fs::remove_dir_all(&dirs.0).unwrap();
        assert_eq!(dirs.start(true, false, None), Ok(()));
        assert_eq!(dirs.start(false, false, None), Ok(()));
        // A first start that was cut short is the node's to clear away.
        let dirs = Dirs::new("cut");
        fill(&dirs.data(), &["store.secret", "txout.body"]);
        fill(&dirs.second(), &["seqsigwit.body"]);
        assert_eq!(dirs.start(true, false, None), Ok(()));
    }

    #[test]
    fn the_second_directory_is_asked_for_again() {
        let dirs = Dirs::new("again");
        dirs.started();
        dirs.mark(MOVED_MARK);
        fill(&dirs.second(), BASE);
        assert_eq!(dirs.start(true, false, Some(&dirs.second())), Ok(()));
        let (store, moved) = (dirs.data().join(STORE), dirs.second().join(STORE));
        let expected = |last: &str| {
            format!(
                "This data directory was used with -blocksdir, and most of its block data is where that led.{last} Give the same -blocksdir again. To do without it, move the files back to \"{0}\" and then remove the file \"{0}/seqsigwit.reloc\".",
                store.display()
            )
        };
        assert_eq!(dirs.start(false, false, None), Err(expected("")));
        let last = format!(" The last start had it in \"{}\".", moved.display());
        let second = dirs.second();
        assert_eq!(
            dirs.start(false, false, Some(&second)),
            Err(expected(&last))
        );

        // Back in the first directory, but for one: still the same. With all of them only the mark is in the way.
        empty(&dirs.second(), BASE);
        fill(&dirs.data(), &BASE[1..]);
        assert_eq!(dirs.start(false, false, None), Err(expected("")));
        fill(&dirs.data(), BASE);
        assert_eq!(
            dirs.start(false, false, None),
            Err(format!(
                "The block data of this data directory was moved for -blocksdir and is back in \"{0}\". Remove the file \"{0}/seqsigwit.reloc\", which tells rbitcoin-node that it is elsewhere.",
                store.display()
            ))
        );
        fs::remove_file(store.join(MOVED_MARK)).unwrap();
        assert_eq!(dirs.start(false, false, None), Ok(()));
    }

    #[test]
    fn files_that_are_in_the_first_directory_have_to_be_moved() {
        let dirs = Dirs::new("moved");
        dirs.started();
        fill(&dirs.data(), BASE);
        assert_eq!(dirs.start(false, false, None), Ok(()));
        let (store, moved) = (dirs.data().join(STORE), dirs.second().join(STORE));
        let still = |names: &[&str]| {
            format!(
                "With -blocksdir these files of rbitcoin-node have to be in \"{}\" and are still in \"{}\": {}. Move them there, or start without -blocksdir.",
                moved.display(),
                store.display(),
                names.join(" ")
            )
        };
        assert_eq!(dirs.start(true, false, None), Err(still(BASE)));
        // An index is a directory, and moves with the rest.
        fs::create_dir(store.join("blockfilter.body")).unwrap();
        assert_eq!(
            dirs.start(true, false, None),
            Err(still(&[BASE, &["blockfilter.body"]].concat()))
        );
        fs::rename(
            store.join("blockfilter.body"),
            moved.join("blockfilter.body"),
        )
        .unwrap();

        // Copied and not removed: the copy that was in use is named. Before the first start with -blocksdir it is the
        // first, after it the second.
        fill(&dirs.second(), &["input.body"]);
        let both = |used: &Path| {
            format!(
                "These files of rbitcoin-node are in \"{}\" and in \"{}\": input.body. With -blocksdir they have to be in the second place alone. The last start used those in \"{}\".",
                store.display(),
                moved.display(),
                used.display()
            )
        };
        assert_eq!(dirs.start(true, false, None), Err(both(&store)));
        dirs.mark(MOVED_MARK);
        assert_eq!(dirs.start(true, false, None), Err(both(&moved)));
        fs::remove_file(store.join(MOVED_MARK)).unwrap();

        empty(&dirs.data(), BASE);
        fill(&dirs.second(), BASE);
        assert_eq!(dirs.start(true, false, None), Ok(()));
    }

    #[test]
    fn a_second_directory_without_the_files_is_not_taken() {
        let dirs = Dirs::new("wrong");
        dirs.started();
        dirs.mark(MOVED_MARK);
        let moved = dirs.second().join(STORE);
        let expected = |lacks: &str, last: &str| {
            format!(
                "-blocksdir does not lead to the block data of this data directory: {lacks} in \"{}\".{last} Give the same -blocksdir as before.",
                moved.display()
            )
        };
        // Pruned or not: a pruned node would take empty files for its own.
        dirs.mark(PRUNED_MARK);
        let other = dirs.0.join("other");
        let last = format!(" The last start had it in \"{}/store\".", other.display());
        assert_eq!(
            dirs.start(true, true, Some(&other)),
            Err(expected("there is none", &last))
        );
        let same = dirs.second();
        assert_eq!(
            dirs.start(true, true, Some(&same)),
            Err(expected("there is none", ""))
        );
        fill(&dirs.second(), &BASE[..8]);
        assert_eq!(
            dirs.start(true, true, None),
            Err(expected("input.off input.body are missing", ""))
        );
        fill(&dirs.second(), BASE);
        assert_eq!(dirs.start(true, true, None), Ok(()));
    }

    #[test]
    fn a_second_directory_is_not_changed_for_another_while_the_first_one_is_there() {
        let dirs = Dirs::new("swapped");
        dirs.started();
        dirs.mark(MOVED_MARK);
        fill(&dirs.second(), BASE);
        let last = dirs.0.join("last");
        fs::create_dir_all(last.join(STORE)).unwrap();
        // The files were moved, and the conf file still has the old place.
        assert_eq!(dirs.start(true, false, Some(&last)), Ok(()));
        fill(&last, &BASE[1..]);
        assert_eq!(dirs.start(true, false, Some(&last)), Ok(()));
        fill(&last, BASE);
        assert_eq!(
            dirs.start(true, false, Some(&last)),
            Err(format!(
                "-blocksdir leads to block data in \"{}/store\", and that of the last start is still in \"{}/store\". rbitcoin-node does not notice when block data belongs to another data directory, and cuts off what it does not know. Give the same -blocksdir as before. If the new place has a full copy, remove the old one first.",
                dirs.second().display(),
                last.display()
            ))
        );
        // Another name of the same directory is no other place.
        let alias = dirs.0.join("alias");
        std::os::unix::fs::symlink(dirs.second(), &alias).unwrap();
        assert_eq!(dirs.start(true, false, Some(&alias)), Ok(()));
    }

    #[test]
    fn the_block_data_of_another_data_directory_is_left_alone() {
        let dirs = Dirs::new("other");
        fill(&dirs.second(), &["txstat.body"]);
        let error = dirs.start(true, false, None).unwrap_err();
        assert_eq!(
            error,
            format!(
                "This data directory has no chain yet, and -blocksdir leads to block data that belongs to another one, in \"{0}/store\". Give that other -datadir, or another -blocksdir. If the block data is of no use any more, remove \"{0}\" to begin again there.",
                dirs.second().display()
            )
        );
        // Without -blocksdir it is not looked at.
        assert_eq!(dirs.start(false, false, None), Ok(()));
    }

    #[test]
    fn a_pruned_data_directory_needs_prune_again() {
        let dirs = Dirs::new("pruned");
        dirs.started();
        fill(&dirs.data(), BASE);
        assert_eq!(dirs.start(false, true, None), Ok(()));
        dirs.mark(PRUNED_MARK);
        assert_eq!(dirs.start(false, true, None), Ok(()));
        let expected = |remove: &str| {
            Err(format!(
                "This data directory was used with -prune, and rbitcoin-node cannot use it without -prune again. Give -prune=550. To have all blocks again, remove {remove} and start without -prune: the whole chain is then downloaded again (-reindex does not do it). No wallet is in there unless -walletdir or -wallet put it there."
            ))
        };
        let (data, second) = (dirs.data(), dirs.second());
        let one = format!("\"{}\"", data.display());
        let two = format!("{one} and \"{}\"", second.display());
        assert_eq!(dirs.start(false, false, None), expected(&one));
        // The second directory goes too, whether this start names it or only the last one did.
        assert_eq!(dirs.start(true, false, None), expected(&two));
        assert_eq!(dirs.start(false, false, Some(&second)), expected(&two));
    }

    #[test]
    fn the_last_second_directory_is_read_from_the_conf_file() {
        let dirs = Dirs::new("conf");
        let conf = dirs.0.join("rbw-node.conf");
        assert_eq!(second_of(&conf), None);
        fs::write(&conf, "# datadir_cold=/no\ndatadir=/a\nnetwork=regtest\n").unwrap();
        assert_eq!(second_of(&conf), None);
        fs::write(&conf, "datadir=/a\ndatadir_cold=/b c/blocks\nrpc=1\n").unwrap();
        assert_eq!(second_of(&conf), Some(PathBuf::from("/b c/blocks")));
    }
}
