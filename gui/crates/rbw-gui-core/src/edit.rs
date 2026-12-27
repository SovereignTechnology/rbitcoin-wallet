//! A line of text that the user edits (`QLineEdit`).
//!
//! The widget says what the user did, as an [`Action`]. What becomes of the line is decided here.
//!
//! A line can be long: the console takes 16 MiB, for a transaction in hexadecimal. So nothing here looks at more of it
//! than it has to, and what can be undone is kept as what changed.

use std::ops::Range;

use unicode_segmentation::UnicodeSegmentation;

/// Where the cursor goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// Past the sign at its left.
    Left,
    /// Past the sign at its right.
    Right,
    /// To the start of the word it is in, or of the one before.
    WordLeft,
    /// To the start of the next word.
    WordRight,
    /// To the start of the line.
    Home,
    /// To its end.
    End,
}

/// What the user did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Typed this, or pasted it. It takes the place of what is marked.
    Insert(String),
    /// Deleted what is marked, or else what lies between the cursor and there.
    Delete(Motion),
    /// Moved the cursor, and marked what it passed when this is true.
    Move(Motion, bool),
    /// Put the cursor before the byte there, and marked what is between when this is true.
    Point(usize, bool),
    /// Marked the word there.
    Word(usize),
    /// Marked everything.
    All,
    /// Took the last change back.
    Undo,
    /// Made it again.
    Redo,
}

/// A change: this was taken out there, and that put in.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Change {
    at: usize,
    out: String,
    put: String,
    /// The cursor before it, and the other end of what was marked.
    before: (usize, usize),
}

/// What the user does over and over. All of it is undone at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Run {
    Typing,
    Backspace,
    Delete,
}

/// The line, its cursor, and what is marked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    text: String,
    cursor: usize,
    /// The other end of what is marked, or the cursor.
    anchor: usize,
    /// How many bytes it may have.
    longest: usize,
    done: Vec<Change>,
    undone: Vec<Change>,
    run: Option<Run>,
}

impl Edit {
    /// An empty line that takes so many bytes.
    #[must_use]
    pub fn new(longest: usize) -> Edit {
        Edit {
            text: String::new(),
            cursor: 0,
            anchor: 0,
            longest,
            done: Vec::new(),
            undone: Vec::new(),
            run: None,
        }
    }

    /// The line.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Where the cursor is, in bytes.
    #[must_use]
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// What is marked. Nothing is when it is empty.
    #[must_use]
    pub fn marked(&self) -> Range<usize> {
        self.cursor.min(self.anchor)..self.cursor.max(self.anchor)
    }

    /// The text that is marked.
    #[must_use]
    pub fn marked_text(&self) -> &str {
        self.text.get(self.marked()).unwrap_or_default()
    }

    /// Whether there is something to undo.
    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.done.is_empty()
    }

    /// Whether something was undone and nothing changed since.
    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.undone.is_empty()
    }

    /// Another line is there now. The cursor is at its end, and what was before cannot be brought back.
    pub fn set(&mut self, text: impl Into<String>) {
        let mut text = text.into();
        text.truncate(text.floor_char_boundary(self.longest));
        *self = Edit {
            cursor: text.len(),
            anchor: text.len(),
            text,
            ..Edit::new(self.longest)
        };
    }

    /// The user did something. True when the text changed.
    pub fn perform(&mut self, action: Action) -> bool {
        match action {
            Action::Insert(text) => return self.insert(&text),
            Action::Delete(motion) => return self.delete(motion),
            Action::Undo => return self.undo(),
            Action::Redo => return self.redo(),
            Action::Move(motion, mark) => {
                let marked = self.marked();
                // Without Shift an arrow leaves what is marked at that side.
                self.cursor = match motion {
                    Motion::Left if !mark && !marked.is_empty() => marked.start,
                    Motion::Right if !mark && !marked.is_empty() => marked.end,
                    _ => self.place(motion),
                };
                if !mark {
                    self.anchor = self.cursor;
                }
            }
            Action::Point(at, mark) => {
                self.cursor = self.text.floor_char_boundary(at);
                if !mark {
                    self.anchor = self.cursor;
                }
            }
            Action::Word(at) => {
                let word = word(&self.text, at);
                (self.anchor, self.cursor) = (word.start, word.end);
            }
            Action::All => (self.anchor, self.cursor) = (0, self.text.len()),
        }
        self.run = None;
        false
    }

    fn insert(&mut self, text: &str) -> bool {
        let marked = self.marked();
        let room = self.longest.saturating_sub(self.text.len() - marked.len());
        let text = text
            .get(..text.floor_char_boundary(room))
            .unwrap_or_default();
        if text.is_empty() {
            return false;
        }
        // What is pasted is undone by itself.
        let typed = text.graphemes(true).nth(1).is_none();
        self.change(marked, text, typed.then_some(Run::Typing));
        true
    }

    fn delete(&mut self, motion: Motion) -> bool {
        let marked = self.marked();
        let (range, run) = match motion {
            _ if !marked.is_empty() => (marked, None),
            Motion::Left => {
                // Of a letter with its accents only the last accent, as in Qt.
                let before = self.text.get(..self.cursor).unwrap_or_default();
                let sign = before.chars().next_back().map_or(0, char::len_utf8);
                (self.cursor - sign..self.cursor, Some(Run::Backspace))
            }
            Motion::Right => (self.cursor..self.place(motion), Some(Run::Delete)),
            _ => {
                let to = self.place(motion);
                (self.cursor.min(to)..self.cursor.max(to), None)
            }
        };
        if range.is_empty() {
            return false;
        }
        self.change(range, "", run);
        true
    }

    /// Puts a text in the place of a part of the line.
    fn change(&mut self, range: Range<usize>, put: &str, run: Option<Run>) {
        let out = self.text.get(range.clone()).unwrap_or_default().to_owned();
        let last = self.done.last_mut();
        match last.filter(|_| run.is_some() && run == self.run) {
            Some(last) if out.is_empty() => last.put.push_str(put),
            Some(last) => {
                if run == Some(Run::Backspace) {
                    last.at = range.start;
                    last.out.insert_str(0, &out);
                } else {
                    last.out.push_str(&out);
                }
            }
            None => self.done.push(Change {
                at: range.start,
                out,
                put: put.to_owned(),
                before: (self.cursor, self.anchor),
            }),
        }
        self.undone.clear();
        self.cursor = range.start + put.len();
        self.anchor = self.cursor;
        self.text.replace_range(range, put);
        self.run = run;
    }

    fn undo(&mut self) -> bool {
        let Some(change) = self.done.pop() else {
            return false;
        };
        let put = change.at..change.at + change.put.len();
        self.text.replace_range(put, &change.out);
        (self.cursor, self.anchor) = change.before;
        self.undone.push(change);
        self.run = None;
        true
    }

    fn redo(&mut self) -> bool {
        let Some(change) = self.undone.pop() else {
            return false;
        };
        let out = change.at..change.at + change.out.len();
        self.text.replace_range(out, &change.put);
        self.cursor = change.at + change.put.len();
        self.anchor = self.cursor;
        self.done.push(change);
        self.run = None;
        true
    }

    /// Where the cursor comes to.
    fn place(&self, motion: Motion) -> usize {
        let before = self.text.get(..self.cursor).unwrap_or_default();
        let after = self.text.get(self.cursor..).unwrap_or_default();
        let blank = |part: &&str| part.chars().all(char::is_whitespace);
        match motion {
            Motion::Left => before.len() - before.graphemes(true).next_back().map_or(0, str::len),
            Motion::Right => self.cursor + after.graphemes(true).next().map_or(0, str::len),
            Motion::WordLeft => {
                let mut parts = before.split_word_bounds().rev().peekable();
                let mut at = before.len();
                while let Some(part) = parts.next_if(blank) {
                    at -= part.len();
                }
                at - parts.next().map_or(0, str::len)
            }
            Motion::WordRight => {
                let mut parts = after.split_word_bounds().peekable();
                let mut at = self.cursor + parts.next().map_or(0, str::len);
                while let Some(part) = parts.next_if(blank) {
                    at += part.len();
                }
                at
            }
            Motion::Home => 0,
            Motion::End => self.text.len(),
        }
    }
}

/// The word around a byte of a text, without the space after it. At the end of the text it is the last one.
///
/// Where words end is up to the signs around them, and a text can be long. So only what is near is looked at, and a
/// word that goes on beyond that, as a transaction in hexadecimal does, ends with its letters and digits.
#[must_use]
pub fn word(text: &str, at: usize) -> Range<usize> {
    const NEAR: usize = 1024;
    let from = text.floor_char_boundary(at.saturating_sub(NEAR));
    let to = text.ceil_char_boundary(at.saturating_add(NEAR));
    let near = text.get(from..to).unwrap_or_default();
    let parts = near.split_word_bound_indices();
    let (mut before, mut here) = (None, None);
    for part in parts.take_while(|(part, _)| from + part <= at) {
        before = here.replace(part);
    }
    // Right behind a word it is that word, as in Qt, and not the space after it.
    let is_space = |(_, part): &(usize, &str)| part.trim_start().is_empty();
    let is_behind = here.is_some_and(|here| from + here.0 == at && is_space(&here));
    let part = before.filter(|before| is_behind && !is_space(before));
    let Some((start, part)) = part.or(here) else {
        return 0..0;
    };
    let (mut start, mut end) = (from + start, from + start + part.len());
    let goes_on = |sign: &u8| sign.is_ascii_alphanumeric();
    if part.bytes().all(|sign| goes_on(&sign)) {
        let (before, after) = text.as_bytes().split_at(start);
        if start == from {
            start -= before.iter().rev().take_while(|sign| goes_on(sign)).count();
        }
        if end == to {
            let after = after.iter().skip(part.len());
            end += after.take_while(|sign| goes_on(sign)).count();
        }
    }
    start..end
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line where `|` is the cursor, and `[` the other end of what is marked.
    fn line(text: &str) -> Edit {
        let mut edit = Edit::new(100);
        let plain = text.replace(['|', '['], "");
        let at = |sign: char, other: char| {
            let at = text.find(sign)?;
            Some(at - usize::from(text.find(other).is_some_and(|other| other < at)))
        };
        edit.set(plain);
        let cursor = at('|', '[').unwrap();
        edit.perform(Action::Point(at('[', '|').unwrap_or(cursor), false));
        edit.perform(Action::Point(cursor, true));
        edit
    }

    /// The reverse.
    fn shown(edit: &Edit) -> String {
        let mut text = edit.text().to_owned();
        let (cursor, anchor) = (edit.cursor, edit.anchor);
        text.insert(cursor, '|');
        if anchor != cursor {
            text.insert(anchor + usize::from(anchor > cursor), '[');
        }
        text
    }

    fn put(text: &str) -> Action {
        Action::Insert(text.to_owned())
    }

    #[test]
    fn the_cursor_goes_by_signs_by_words_and_to_the_ends() {
        use Motion::{End, Home, Left, Right, WordLeft, WordRight};
        for (before, motion, mark, after) in [
            ("ab|c", Left, false, "a|bc"),
            ("ab|c", Right, false, "abc|"),
            ("|abc", Left, false, "|abc"),
            ("abc|", Right, false, "abc|"),
            // A letter with an accent, and a flag of two signs.
            ("e\u{301}|x", Left, false, "|e\u{301}x"),
            ("|🇸🇻x", Right, false, "🇸🇻|x"),
            ("get block | hash", WordLeft, false, "get |block  hash"),
            ("get bl|ock", WordLeft, false, "get |block"),
            ("|get", WordLeft, false, "|get"),
            ("g|et   block", WordRight, false, "get   |block"),
            ("get|", WordRight, false, "get|"),
            ("ab|c", Home, false, "|abc"),
            ("ab|c", End, false, "abc|"),
            // With Shift.
            ("ab|c", Left, true, "a|b[c"),
            ("a|b[c", Right, true, "ab|c"),
            ("ab|c", Home, true, "|ab[c"),
            ("a[b|c", End, true, "a[bc|"),
            ("[one |two", WordRight, true, "[one two|"),
            // Without it an arrow goes to the end of what is marked, and the others on from the cursor.
            ("a[bcd|e", Left, false, "a|bcde"),
            ("a|bcd[e", Right, false, "abcd|e"),
            ("a|bcd[e", End, false, "abcde|"),
        ] {
            let mut edit = line(before);
            assert!(!edit.perform(Action::Move(motion, mark)), "{before}");
            assert_eq!(shown(&edit), after, "{before} {motion:?}");
        }
    }

    #[test]
    fn what_is_typed_takes_the_place_of_what_is_marked() {
        for (before, action, after) in [
            ("a|c", put("b"), "ab|c"),
            ("a[bc|d", put("x"), "ax|d"),
            ("a|bc[d", put("xyz"), "axyz|d"),
            ("a[bc|d", Action::Delete(Motion::Left), "a|d"),
            ("a[bc|d", Action::Delete(Motion::End), "a|d"),
            ("ab|c", Action::Delete(Motion::Left), "a|c"),
            ("ab|c", Action::Delete(Motion::Right), "ab|"),
            // The accent alone, but forward the whole letter.
            ("e\u{301}|", Action::Delete(Motion::Left), "e|"),
            ("|e\u{301}x", Action::Delete(Motion::Right), "|x"),
            ("one two |x", Action::Delete(Motion::WordLeft), "one |x"),
            ("one| two x", Action::Delete(Motion::WordRight), "one|two x"),
            ("one| two", Action::Delete(Motion::End), "one|"),
            ("one| two", Action::Delete(Motion::Home), "| two"),
        ] {
            let mut edit = line(before);
            assert!(edit.perform(action.clone()), "{before} {action:?}");
            assert_eq!(shown(&edit), after, "{before} {action:?}");
            // And all of it can be taken back, and made again.
            assert!(edit.perform(Action::Undo));
            assert_eq!(shown(&edit), before, "{action:?}");
            assert!(edit.perform(Action::Redo));
            assert_eq!(shown(&edit), after, "{action:?}");
        }
        for (before, action) in [
            ("|a", Action::Delete(Motion::Left)),
            ("a|", Action::Delete(Motion::Right)),
            ("a|", Action::Delete(Motion::WordRight)),
            ("a[b|", put("")),
            ("a|", Action::Undo),
            ("a|", Action::Redo),
        ] {
            let mut edit = line(before);
            assert!(!edit.perform(action.clone()), "{before} {action:?}");
            assert_eq!(shown(&edit), before);
            assert!(!edit.can_undo() && !edit.can_redo());
        }
    }

    #[test]
    fn a_run_is_undone_at_once() {
        let mut edit = line("|");
        let all = |edit: &mut Edit, action: &Action| {
            let mut seen = Vec::new();
            while edit.perform(action.clone()) {
                seen.push(shown(edit));
            }
            seen
        };
        for sign in ["o", "n", "e", " ", "é"] {
            edit.perform(put(sign));
        }
        edit.perform(put("pasted"));
        edit.perform(put("!"));
        for _ in 0..3 {
            edit.perform(Action::Delete(Motion::Left));
        }
        edit.perform(Action::Move(Motion::Home, false));
        edit.perform(Action::Delete(Motion::Right));
        edit.perform(Action::Delete(Motion::Right));
        assert_eq!(shown(&edit), "|e épast");
        assert_eq!(
            all(&mut edit, &Action::Undo),
            ["|one épast", "one épasted!|", "one épasted|", "one é|", "|",]
        );
        assert_eq!(
            all(&mut edit, &Action::Redo),
            [
                "one é|",
                "one épasted|",
                "one épasted!|",
                "one épast|",
                "|e épast",
            ]
        );
        // The cursor was somewhere else in between, so it is another run.
        let mut edit = line("|");
        edit.perform(put("a"));
        edit.perform(put("c"));
        edit.perform(Action::Move(Motion::Left, false));
        edit.perform(put("b"));
        assert_eq!(all(&mut edit, &Action::Undo), ["a|c", "|"]);
        // What comes after a change cannot be made again.
        edit.perform(put("x"));
        assert!(edit.can_undo() && !edit.can_redo());
    }

    #[test]
    fn a_click_puts_the_cursor_and_a_double_click_marks_a_word() {
        let mut edit = line("|sendtoaddress é1 2");
        for (action, after) in [
            (Action::Point(4, false), "send|toaddress é1 2"),
            (Action::Point(6, true), "send[to|address é1 2"),
            // Within a letter, and behind the end.
            (Action::Point(15, false), "sendtoaddress |é1 2"),
            (Action::Point(99, false), "sendtoaddress é1 2|"),
            (Action::Word(3), "[sendtoaddress| é1 2"),
            // Right behind it too.
            (Action::Word(13), "[sendtoaddress| é1 2"),
            (Action::Word(14), "sendtoaddress [é1| 2"),
            (Action::Word(99), "sendtoaddress é1 [2|"),
            (Action::All, "[sendtoaddress é1 2|"),
        ] {
            assert!(!edit.perform(action.clone()));
            assert_eq!(shown(&edit), after, "{action:?}");
        }
        assert_eq!(edit.marked_text(), "sendtoaddress é1 2");
        assert_eq!(edit.marked(), 0..edit.text().len());
        let mut empty = Edit::new(9);
        empty.perform(Action::Word(0));
        empty.perform(Action::All);
        assert_eq!(shown(&empty), "|");
    }

    #[test]
    fn a_word_of_any_length_is_one() {
        let hex = "0123456789abcdef".repeat(1000);
        let text = format!("decode {hex} é{hex}é, \"{hex}\"");
        let first = 7..7 + hex.len();
        for at in [7, 8, 1030, 9000, 7 + hex.len() - 1, 7 + hex.len()] {
            assert_eq!(word(&text, at), first, "{at}");
        }
        assert_eq!((word(&text, 6), word("a  b", 2)), (0..6, 1..3));
        // Beside a letter that is none of these it ends where it is lost out of sight, or with the letter.
        let second = first.end + 1;
        assert_eq!(word(&text, second).start, second);
        assert_eq!(word(&text, second + 9000).start, second + 2);
        let last = text.len() - 1 - hex.len()..text.len() - 1;
        assert_eq!(word(&text, last.start + 5000), last);
        assert_eq!(word(&text, last.end), last.end..text.len());
        assert_eq!(word("a", 0), 0..1);
        assert_eq!(word("", 5), 0..0);
    }

    #[test]
    fn a_line_takes_no_more_than_it_may() {
        let mut edit = Edit::new(5);
        edit.set("ééé");
        assert_eq!(shown(&edit), "éé|");
        assert!(!edit.perform(put("é")));
        assert!(edit.perform(put("abc")));
        assert_eq!(shown(&edit), "ééa|");
        assert!(!edit.perform(put("b")));
        // What is marked makes room.
        edit.perform(Action::All);
        assert!(edit.perform(put("123456")));
        assert_eq!(shown(&edit), "12345|");
        // Another line cannot be undone.
        edit.set("x");
        assert!(!edit.can_undo());
    }
}
