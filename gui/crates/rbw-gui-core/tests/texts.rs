//! Holds every text of the program against Core's own English catalogue.
//!
//! The file is made by `conformance/tools/gen_gui_tables.py` from `core:src/qt/locale/bitcoin_en.ts`.

use std::collections::{BTreeMap, BTreeSet};

use rbw_gui_core::text::{Msg, OWN, Piece, QT, pieces};
use rbw_gui_core::texts;

const CATALOGUE: &str = include_str!("data/core-32.1-qt-texts.tsv");

/// The texts of Core: context and text, with the comments and whether it counts.
fn catalogue() -> BTreeMap<(String, String), BTreeSet<(String, bool)>> {
    let mut texts: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for line in CATALOGUE.lines().filter(|line| !line.starts_with('#')) {
        let cells: Vec<String> = line.split('\t').map(unescape).collect();
        let [context, comment, counts, text] = cells.as_slice() else {
            panic!("{line}")
        };
        texts
            .entry((context.clone(), text.clone()))
            .or_default()
            .insert((comment.clone(), counts == "n"));
    }
    texts
}

fn unescape(cell: &str) -> String {
    let mut out = String::new();
    let mut chars = cell.chars();
    while let Some(c) = chars.next() {
        match (c, c == '\\') {
            (_, false) => out.push(c),
            (_, true) => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                other => panic!("\\{other:?} in {cell}"),
            },
        }
    }
    out
}

#[test]
fn a_text_that_qt_has_is_qts() {
    let catalogue = catalogue();
    assert!(catalogue.len() > 1000, "{}", catalogue.len());
    let mut wrong = Vec::new();
    let of_qt = |msg: &Msg| msg.context == OWN || QT.contains(&msg.context);
    for msg in texts::all().filter(|msg| !of_qt(msg)) {
        let key = (msg.context.to_owned(), msg.source.to_owned());
        let of = (msg.comment.to_owned(), msg.counts);
        match catalogue.get(&key) {
            Some(texts) if texts.contains(&of) => {}
            Some(texts) => wrong.push(format!("{msg:?}: Core has {texts:?}")),
            None => wrong.push(format!("{msg:?}: Core has none")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_text_of_our_own_is_not_in_qt() {
    let of_qt: BTreeSet<String> = catalogue().into_keys().map(|(_, text)| text).collect();
    let own: Vec<&Msg> = texts::all().filter(|msg| msg.context == OWN).collect();
    assert!(!own.is_empty());
    let twice: Vec<_> = own
        .iter()
        .filter(|msg| of_qt.contains(msg.source))
        .collect();
    assert!(twice.is_empty(), "{twice:#?}");
    for msg in own {
        assert!(!msg.source.contains("(s)") || msg.counts, "{msg:?}");
    }
}

#[test]
fn no_text_is_there_twice_and_its_arguments_are_numbered_in_a_row() {
    let mut seen = BTreeSet::new();
    for msg in texts::all() {
        assert!(
            seen.insert((msg.context, msg.source, msg.comment)),
            "{msg:?}"
        );
        assert_eq!(msg.counts, msg.source.contains("%n"), "{msg:?}");
        let arguments: BTreeSet<usize> = pieces(msg.source)
            .iter()
            .filter_map(|piece| match piece {
                Piece::Arg(number, _) => Some(*number),
                Piece::Text(_) => None,
            })
            .collect();
        assert!(
            arguments.iter().copied().eq(1..=arguments.len()),
            "{msg:?} has {arguments:?}"
        );
    }
}
