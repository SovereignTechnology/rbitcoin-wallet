//! Texts on one line, drawn word by word.
//!
//! The toolkit's painter keeps the pictures of the letters it drew, but not that a sign has none: in every frame each
//! space is looked up in the font again, and the font's own programs run for it. On a page of text that takes longer
//! than all its letters (docs/gui-spikes.md, S1). So it is never given a space here. A text is taken apart into its
//! words, and each is drawn where it belongs. A word that is on the screen more than once is shaped once.

use std::collections::HashMap;
use std::rc::Rc;

use iced::advanced::text::{self, Paragraph};
use iced::{Color, Font, Pixels, Point, Rectangle, Size, Vector, alignment};
use rbw_gui_core::text::mnemonic;
use unicode_segmentation::UnicodeSegmentation;

use crate::look::{area, fill};

/// The longest text that is looked at, in characters. Nobody reads more on one line, and a text that somebody else
/// wrote can have any length.
const LONGEST: usize = 1024;
/// How many signs of a long text are measured at once, how many bytes they may have, and how often that is done for one
/// line. A sign can have any number of accents, and letters can be without width.
const PART: (usize, usize, usize) = (32, 1024, 64);

/// Where a text that is too long is cut.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Elide {
    /// At its end.
    #[default]
    Right,
    /// In its middle.
    Middle,
}

/// How texts look.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Style {
    /// The font.
    pub font: Font,
    /// Its size.
    pub size: Pixels,
}

impl Style {
    fn shape<P: Paragraph<Font = Font>>(self, content: &str) -> P {
        P::with_text(text::Text {
            content,
            bounds: Size::INFINITE,
            size: self.size,
            line_height: text::LineHeight::default(),
            font: self.font,
            align_x: text::Alignment::Left,
            align_y: alignment::Vertical::Top,
            shaping: text::Shaping::Auto,
            wrapping: text::Wrapping::None,
        })
    }
}

/// A word, or a space.
#[derive(Clone, Debug)]
struct Piece<P> {
    /// Its first byte in the text.
    from: usize,
    /// Where it begins.
    x: f32,
    word: Option<Word<P>>,
}

/// A word and its shape.
type Word<P> = (Rc<str>, Rc<P>);

/// A text on one line.
#[derive(Clone, Debug)]
pub struct Line<P> {
    pieces: Vec<Piece<P>>,
    /// How many bytes the text has.
    bytes: usize,
    size: Size,
}

impl<P: Paragraph<Font = Font>> Line<P> {
    /// How much room it takes.
    #[must_use]
    pub fn size(&self) -> Size {
        self.size
    }

    /// Draws it with its top left corner there. It is not cut off at `clip`, which only says where it is.
    pub fn draw<R>(&self, renderer: &mut R, at: Point, color: Color, clip: Rectangle)
    where
        R: text::Renderer<Font = Font, Paragraph = P>,
    {
        for Piece { x, word, .. } in &self.pieces {
            if let Some((_, word)) = word {
                renderer.fill_paragraph(word, at + Vector::new(*x, 0.0), color, clip);
            }
        }
    }

    /// Where the sign at this byte of the text begins.
    #[must_use]
    pub fn place(&self, at: usize) -> f32 {
        if at >= self.bytes {
            return self.size.width;
        }
        let after = self.pieces.partition_point(|piece| piece.from <= at);
        let piece = after.checked_sub(1).and_then(|last| self.pieces.get(last));
        let Some(Piece { from, x, word }) = piece else {
            return 0.0;
        };
        let Some((text, word)) = word.as_ref().filter(|_| at > *from) else {
            return *x;
        };
        // The toolkit counts the signs so.
        let before = text.get(..at - from).unwrap_or(text);
        let place = word.grapheme_position(0, before.graphemes(false).count());
        x + place.map_or(0.0, |place| place.x)
    }

    /// The byte of the text where the sign begins, or ends, whose edge is nearest to this place.
    #[must_use]
    pub fn nearest(&self, place: f32) -> usize {
        let after = self.pieces.partition_point(|piece| piece.x <= place);
        let piece = after.checked_sub(1).and_then(|last| self.pieces.get(last));
        let Some(Piece { from, x, word }) = piece else {
            return 0;
        };
        let next = self.pieces.get(after);
        let next = next.map_or((self.bytes, self.size.width), |next| (next.from, next.x));
        if let Some((text, word)) = word {
            let hit = word.hit_test(Point::new(place - x, self.size.height / 2.0));
            return hit.map_or(next.0, |hit| from + hit.cursor().min(text.len()));
        }
        if place - x < (next.1 - x) / 2.0 {
            *from
        } else {
            next.0
        }
    }
}

/// The label of something that Alt and a letter choose: the text, and a line below that letter.
#[derive(Clone, Debug)]
pub struct Label<P> {
    line: Line<P>,
    /// Where the letter begins, and how wide it is.
    letter: Option<(f32, f32)>,
}

impl<P: Paragraph<Font = Font>> Label<P> {
    /// How much room it takes.
    #[must_use]
    pub fn size(&self) -> Size {
        self.line.size
    }

    /// Draws it, see [`Line::draw`].
    pub fn draw<R>(&self, renderer: &mut R, at: Point, color: Color, clip: Rectangle)
    where
        R: text::Renderer<Font = Font, Paragraph = P>,
    {
        self.line.draw(renderer, at, color, clip);
        if let Some((from, width)) = self.letter {
            let y = at.y + (self.line.size.height * 0.87).round();
            let below = area((at.x + from).round(), y, width.round(), 1.0);
            fill(renderer, below, color);
        }
    }
}

/// The words on the screen.
#[derive(Debug)]
pub struct Words<P> {
    style: Option<Style>,
    /// The width of a space and the height of a line.
    space: Size,
    words: HashMap<Rc<str>, Rc<P>>,
}

impl<P> Default for Words<P> {
    fn default() -> Words<P> {
        Words {
            style: None,
            space: Size::ZERO,
            words: HashMap::new(),
        }
    }
}

impl<P: Paragraph<Font = Font>> Words<P> {
    /// Says how the texts from now on look, and returns whether that is new: then no line from before is good any more.
    pub fn look(&mut self, style: Style) -> bool {
        if self.style == Some(style) {
            return false;
        }
        let size = |content: &str| style.shape::<P>(content).min_bounds();
        let (apart, together) = (size("n n"), size("nn"));
        self.space = Size::new(apart.width - together.width, together.height);
        self.words.clear();
        self.style = Some(style);
        true
    }

    /// Lays out a text on one line. A line break and other signs that are no letters count as a space.
    pub fn line(&mut self, content: &str) -> Line<P> {
        let mut line = Line {
            pieces: Vec::new(),
            bytes: content.len(),
            size: Size::new(0.0, self.space.height),
        };
        let space = self.space.width;
        let mut add = |from: usize, word: Option<Word<P>>| {
            let width = word.as_ref().map_or(space, |(_, word)| word.min_width());
            let x = line.size.width;
            line.pieces.push(Piece { from, x, word });
            line.size.width += width;
        };
        if turns(content) {
            // Each of the signs that are no letters by as many spaces as it has bytes, so that the places stay right.
            let blank = |sign: char| " ".repeat(sign.len_utf8());
            let blank = |sign: char| {
                if sign.is_control() {
                    blank(sign)
                } else {
                    sign.into()
                }
            };
            let content: String = content.chars().map(blank).collect();
            if let Some(word) = self.word(&content) {
                add(0, Some(word));
            }
            return line;
        }
        let mut from = 0;
        for part in content.split_inclusive(|sign: char| sign == ' ' || sign.is_control()) {
            let word = part.trim_end_matches(|sign: char| sign == ' ' || sign.is_control());
            if let Some(word) = self.word(word) {
                add(from, Some(word));
            }
            if word.len() < part.len() {
                add(from + word.len(), None);
            }
            from += part.len();
        }
        line
    }

    /// How many bytes at the beginning of a text fit into this width.
    pub fn reach(&mut self, content: &str, width: f32) -> usize {
        let (mut end, mut room) = (0, width);
        for _ in 0..PART.2 {
            let part = head(content.get(end..).unwrap_or_default());
            if part.is_empty() {
                break;
            }
            let line = self.line(part);
            if line.size.width > room {
                let mut at = line.nearest(room);
                while at > 0 && line.place(at) > room {
                    let before = part.get(..at).unwrap_or_default();
                    at -= before.graphemes(true).next_back().map_or(at, str::len);
                }
                return end + at;
            }
            room -= line.size.width;
            end += part.len();
        }
        end
    }

    /// The byte from which on the end of a text fits into this width.
    pub fn reach_back(&mut self, content: &str, width: f32) -> usize {
        let (mut from, mut room) = (content.len(), width);
        for _ in 0..PART.2 {
            let part = tail(content.get(..from).unwrap_or_default());
            if part.is_empty() {
                break;
            }
            from -= part.len();
            let line = self.line(part);
            let over = line.size.width - room;
            if over > 0.0 {
                let mut at = line.nearest(over);
                while at < part.len() && line.place(at) < over {
                    let after = part.get(at..).unwrap_or_default();
                    at += after.graphemes(true).next().map_or(part.len(), str::len);
                }
                return from + at.min(part.len());
            }
            room -= line.size.width;
        }
        from
    }

    /// Lays out a label with Qt's `&` before the letter that Alt chooses it by.
    pub fn label(&mut self, label: &str) -> Label<P> {
        let (text, letter) = mnemonic(label);
        let letter = letter.filter(|_| !turns(&text)).map(|at| {
            let before: String = text.chars().take(at).collect();
            let letter: String = text.chars().skip(at).take(1).collect();
            (self.line(&before).size.width, self.line(&letter).size.width)
        });
        Label {
            line: self.line(&text),
            letter,
        }
    }

    fn word(&mut self, word: &str) -> Option<Word<P>> {
        let style = self.style.filter(|_| !word.is_empty())?;
        if let Some((word, shape)) = self.words.get_key_value(word) {
            return Some((Rc::clone(word), Rc::clone(shape)));
        }
        let (word, shape) = (Rc::from(word), Rc::new(style.shape(word)));
        self.words.insert(Rc::clone(&word), Rc::clone(&shape));
        Some((word, shape))
    }

    /// The text on one line, cut to a width.
    pub fn fit(&mut self, content: &str, width: f32, elide: Elide) -> Line<P> {
        fit(
            content,
            width,
            elide,
            |content| self.line(content),
            |line| line.size.width,
        )
    }

    /// Forgets the words that are in no line any more.
    pub fn sweep(&mut self) {
        self.words.retain(|_, word| Rc::strong_count(word) > 1);
    }
}

/// The first signs of a text, so many as are measured at once.
fn head(text: &str) -> &str {
    let text = text
        .get(..text.floor_char_boundary(PART.1))
        .unwrap_or_default();
    let end = text.grapheme_indices(true).nth(PART.0);
    text.get(..end.map_or(text.len(), |(end, _)| end))
        .unwrap_or_default()
}

/// The last ones.
fn tail(text: &str) -> &str {
    let from = text.ceil_char_boundary(text.len().saturating_sub(PART.1));
    let text = text.get(from..).unwrap_or_default();
    let from = text.grapheme_indices(true).nth_back(PART.0 - 1);
    text.get(from.map_or(0, |(from, _)| from)..)
        .unwrap_or_default()
}

/// Whether something in the text is written from the right to the left, or changes the direction. Where a word stands
/// then depends on those beside it.
fn turns(content: &str) -> bool {
    !content.is_ascii()
        && content.chars().any(|sign| {
            matches!(
                sign,
                '\u{0590}'..='\u{08FF}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FB1D}'..='\u{FDFF}'
                    | '\u{FE70}'..='\u{FEFF}'
                    | '\u{10800}'..='\u{10FFF}'
                    | '\u{1E800}'..='\u{1EFFF}'
            )
        })
}

/// The text itself when it fits the width, else as much of it as fits beside a "…".
fn fit<L>(
    content: &str,
    width: f32,
    elide: Elide,
    mut shape: impl FnMut(&str) -> L,
    measure: impl Fn(&L) -> f32,
) -> L {
    let mut short = String::new();
    let content = match content.char_indices().nth(LONGEST) {
        None => content,
        Some((end, _)) => {
            let begin = content.char_indices().nth_back(LONGEST / 2);
            short.push_str(content.get(..end).unwrap_or_default());
            short.push('…');
            short.push_str(
                content
                    .get(begin.map_or(end, |at| at.0)..)
                    .unwrap_or_default(),
            );
            &short
        }
    };
    let whole = shape(content);
    let needed = measure(&whole);
    if needed <= width {
        return whole;
    }
    let signs: Vec<&str> = content.graphemes(true).collect();
    let mut cut = |kept: usize| {
        let (head, tail) = match elide {
            Elide::Right => (kept, 0),
            Elide::Middle => (kept.div_ceil(2), kept / 2),
        };
        let head = signs.iter().take(head);
        let tail = signs.iter().skip(signs.len() - tail);
        let text: String = head.chain(&["…"]).chain(tail).copied().collect();
        shape(&text)
    };
    // The first guess goes by the text's mean width. From there one step at a time, so that two or three are shaped.
    let mut kept =
        ((signs.len() as f32 * width / needed) as usize).min(signs.len().saturating_sub(1));
    let mut best = cut(kept);
    if measure(&best) <= width {
        while kept + 1 < signs.len() {
            let more = cut(kept + 1);
            if measure(&more) > width {
                break;
            }
            (kept, best) = (kept + 1, more);
        }
    } else {
        while kept > 0 && measure(&best) > width {
            kept -= 1;
            best = cut(kept);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shapes a text of a fixed-width font: one per character.
    fn cut(content: &str, width: f32, elide: Elide) -> String {
        fit(content, width, elide, str::to_owned, |text: &String| {
            text.chars().count() as f32
        })
    }

    #[test]
    fn a_text_is_cut_where_its_column_ends() {
        assert_eq!(cut("connection", 10.0, Elide::Right), "connection");
        assert_eq!(cut("connection", 9.9, Elide::Right), "connecti…");
        assert_eq!(cut("connection", 4.0, Elide::Right), "con…");
        assert_eq!(cut("connection", 5.0, Elide::Middle), "co…on");
        assert_eq!(cut("connection", 6.0, Elide::Middle), "con…on");
        // There is always the sign that something is missing, and nothing panics on a column without room.
        for elide in [Elide::Right, Elide::Middle] {
            assert_eq!(cut("connection", 1.0, elide), "…");
            assert_eq!(cut("connection", 0.0, elide), "…");
            assert_eq!(cut("connection", -3.0, elide), "…");
            assert_eq!(cut("", 0.0, elide), "");
        }
        assert_eq!(cut("été à Genève", 6.0, Elide::Middle), "été…ve");
        // An accent that is a character of its own stays with its letter.
        assert_eq!(cut("e\u{301}te\u{301}s", 4.0, Elide::Right), "e\u{301}t…");
    }

    #[test]
    fn letters_of_different_widths_fill_the_column() {
        // An "i" takes a fourth of an "m", so the first guess is far off in both directions.
        let measure = |text: &String| {
            text.chars()
                .map(|letter| if letter == 'i' { 1.0 } else { 4.0 })
                .sum::<f32>()
        };
        let cut = |content: &str, width| fit(content, width, Elide::Right, str::to_owned, measure);
        assert_eq!(cut("iiiiiiiimmmmmmmm", 12.0), "iiiiiiii…");
        assert_eq!(cut("mmmmmmmmiiiiiiii", 12.0), "mm…");
        assert_eq!(cut("mmmmmmmmiiiiiiii", 39.0), "mmmmmmmmiii…");
        assert_eq!(cut("mmmmmmmmiiiiiiii", 40.0), "mmmmmmmmiiiiiiii");
    }

    #[test]
    fn only_the_two_ends_of_a_very_long_text_are_looked_at() {
        let long = format!("begin{}end", "x".repeat(1_000_000));
        let seen = std::cell::Cell::new(0);
        let look = |elide| {
            let shape = |text: &str| {
                seen.set(seen.get().max(text.chars().count()));
                text.to_owned()
            };
            fit(&long, 9.0, elide, shape, |text: &String| {
                text.chars().count() as f32
            })
        };
        assert_eq!(look(Elide::Right), "beginxxx…");
        assert_eq!(look(Elide::Middle), "begi…xend");
        assert!(seen.get() <= 2 * LONGEST, "{}", seen.get());
        // Letters that take no room do not get around it.
        let flat = fit(
            &"\u{200B}".repeat(1_000_000),
            9.0,
            Elide::Right,
            str::to_owned,
            |_| 0.0,
        );
        assert!(flat.chars().count() <= 2 * LONGEST);
    }

    type Shaped = <iced::Renderer as text::Renderer>::Paragraph;

    const STYLE: Style = Style {
        font: Font::with_name("Fira Sans"),
        size: Pixels(13.0),
    };

    fn words() -> Words<Shaped> {
        let mut words = Words::default();
        assert!(words.look(STYLE));
        assert!(!words.look(STYLE));
        words
    }

    #[test]
    fn a_line_of_words_is_as_wide_as_the_text() {
        let mut words = words();
        for content in [
            "",
            "Bitcoin",
            "Payment to yourself",
            "  two before,  two between and two after  ",
            "Überweisung für Kaffee – 3 €",
        ] {
            let whole = STYLE.shape::<Shaped>(content).min_bounds();
            let line = words.line(content).size();
            // A font may move a letter that stands beside a space.
            let same = (whole.width - line.width).abs() <= 0.5;
            assert!(same, "{content:?}: {whole:?} {line:?}");
        }
        assert_eq!(words.line("a\tb\nc").size(), words.line("a b c").size());
        assert_eq!(words.line("").size().height, words.line("x").size().height);
    }

    #[test]
    fn no_space_reaches_the_painter_and_a_word_is_shaped_once() {
        let mut words = words();
        let line = words.line("one two  one ");
        assert_eq!(words.words.len(), 2);
        let shown = line.pieces.iter();
        let shown: Vec<_> = shown
            .filter_map(|piece| Some((piece.x, piece.word.as_ref()?)))
            .collect();
        let [first, second, third] = shown.as_slice() else {
            panic!("three words");
        };
        assert!(Rc::ptr_eq(&first.1.1, &third.1.1));
        assert_eq!(first.0, 0.0);
        let space = words.space.width;
        assert!(space > 1.0, "{space}");
        assert_eq!(second.0, first.1.1.min_width() + space);
        assert_eq!(third.0, second.0 + second.1.1.min_width() + 2.0 * space);
        drop(shown);
        // What no line has any more is forgotten.
        let other = words.line("two three");
        drop(line);
        words.sweep();
        assert_eq!(words.words.len(), 2);
        drop(other);
        words.sweep();
        assert!(words.words.is_empty());
    }

    #[test]
    fn a_label_has_a_line_below_its_letter() {
        let mut words = words();
        let marked = |words: &mut Words<Shaped>, label: &str| words.label(label).letter;
        let width = |words: &mut Words<Shaped>, text: &str| words.line(text).size().width;
        assert_eq!(words.label("E&xit").size(), words.line("Exit").size());
        let (before, letter) = marked(&mut words, "E&xit").unwrap();
        assert_eq!(before, width(&mut words, "E"));
        assert_eq!(letter, width(&mut words, "x"));
        assert_eq!(marked(&mut words, "&File").unwrap().0, 0.0);
        assert_eq!(marked(&mut words, "R && D"), None);
        // Where a letter stands in a word of this script is up to the letters after it.
        assert_eq!(marked(&mut words, "&שלום"), None);
    }

    #[test]
    fn a_text_from_the_right_to_the_left_stays_whole() {
        let mut words = words();
        for content in ["שלום עולם", "with العربية in it", "a \u{202E}b c"] {
            assert_eq!(words.line(content).pieces.len(), 1, "{content:?}");
        }
        // Two words and the space between them.
        assert_eq!(words.line("привет мир").pieces.len(), 3);
        assert_eq!(words.line("你好 世界").pieces.len(), 3);
    }

    #[test]
    fn a_sign_and_its_place_belong_together() {
        let mut words = words();
        for content in [
            "getblockhash 1  é\t2",
            " one",
            "one ",
            "ffi office",
            "e\u{301}t 你好",
            " ",
        ] {
            let line = words.line(content);
            let mut signs: Vec<usize> = content.grapheme_indices(true).map(|(at, _)| at).collect();
            signs.push(content.len());
            let places: Vec<f32> = signs.iter().map(|at| line.place(*at)).collect();
            assert_eq!(places.first(), Some(&0.0), "{content:?}");
            assert_eq!(places.last(), Some(&line.size().width), "{content:?}");
            assert!(places.is_sorted_by(|a, b| a < b), "{content:?} {places:?}");
            for (at, place) in signs.iter().zip(&places) {
                assert_eq!(line.nearest(place - 0.4), *at, "{content:?} {at}");
                assert_eq!(line.nearest(place + 0.4), *at, "{content:?} {at}");
            }
            assert_eq!(line.nearest(-9.0), 0);
            assert_eq!(line.nearest(9999.0), content.len());
        }
        let line = words.line("");
        assert_eq!((line.place(0), line.nearest(5.0)), (0.0, 0));
    }

    #[test]
    fn as_much_of_a_text_fits_as_its_width_says() {
        let mut words = words();
        let long = "getblock 00ff iiii mmmm\n".repeat(40);
        let whole = words.line(&long);
        let bytes = long.len();
        for width in [0.0, 0.5, 7.0, 100.0, 333.3, 1000.0, 2500.0] {
            let end = words.reach(&long, width);
            assert!(whole.place(end) <= width + 0.01, "{width}: {end}");
            assert!(whole.place(end + 1) > width - 0.01, "{width}: {end}");
            let from = words.reach_back(&long, width);
            let taken = |from: usize| whole.size().width - whole.place(from);
            assert!(taken(from) <= width + 0.01, "{width}: {from}");
            assert!(
                from == 0 || taken(from - 1) > width - 0.01,
                "{width}: {from}"
            );
        }
        assert_eq!(words.reach(&long, 1e6), bytes);
        assert_eq!(words.reach_back(&long, 1e6), 0);
        assert_eq!((words.reach("", 9.0), words.reach_back("", 9.0)), (0, 0));
    }

    #[test]
    fn of_a_text_without_end_only_what_is_in_view_is_looked_at() {
        let mut words = words();
        let long = "0123456789abcdef".repeat(1 << 20);
        let end = words.reach(&long, 800.0);
        assert!((50..500).contains(&end), "{end}");
        let from = words.reach_back(&long, 800.0);
        assert!((50..500).contains(&(long.len() - from)), "{from}");
        // Each sign takes a letter's room, or none at all: there is an end to both.
        let accents = format!("e{}", "\u{301}".repeat(1 << 20));
        assert!(words.reach(&accents, 800.0) <= PART.1 * PART.2);
        let nothing = "\u{200B}".repeat(1 << 20);
        assert!(words.reach(&nothing, 800.0) <= 3 * PART.0 * PART.2);
        assert!(nothing.len() - words.reach_back(&nothing, 800.0) <= 3 * PART.0 * PART.2);
    }

    #[test]
    fn another_size_starts_anew() {
        let mut words = words();
        let small = words.line("Bitcoin").size();
        let style = Style {
            size: Pixels(26.0),
            ..STYLE
        };
        assert!(words.look(style));
        let large = words.line("Bitcoin").size();
        assert!((large.width - 2.0 * small.width).abs() < 2.0, "{large:?}");
        assert!(large.height > 1.9 * small.height, "{large:?}");
    }
}
