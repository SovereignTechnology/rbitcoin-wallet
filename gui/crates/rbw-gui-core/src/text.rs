//! How a text of the program becomes what the user reads.
//!
//! Every text is a [`Msg`]. Where Bitcoin-Qt has the screen its English text is Qt's, byte for byte, under the context
//! Qt files it under (`spec/08-gui.md` D17), so that Core's translations fit it. [`Tr`] is the language: today English
//! alone. It is a value that is handed on and not a global, as Qt's translator is, so a test says which language it
//! means.
//!
//! The markers are Qt's: `%1` to `%99` stand for arguments, `%n` for a count, `(s)` for the plural of an English
//! word, and `&` stands before the letter that Alt chooses.

/// The context of a text that Bitcoin-Qt does not have.
pub const OWN: &str = "rbw-gui";

/// The contexts of the texts that Qt itself has. Their translations are in Qt's catalogue, not in Core's.
pub const QT: [&str; 2] = ["QLineEdit", "QPlatformTheme"];

/// One text: what Qt calls a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Msg {
    /// The class whose `tr` Core calls, one of [`QT`], or [`OWN`].
    pub context: &'static str,
    /// The English text.
    pub source: &'static str,
    /// What tells two texts of one context apart that are the same in English.
    pub comment: &'static str,
    /// It has a `%n`, and a form for each kind of number.
    pub counts: bool,
}

impl Msg {
    /// A text without a comment and without a count.
    #[must_use]
    pub const fn new(context: &'static str, source: &'static str) -> Msg {
        Msg {
            context,
            source,
            comment: "",
            counts: false,
        }
    }

    /// The same text with Qt's comment.
    #[must_use]
    pub const fn comment(self, comment: &'static str) -> Msg {
        Msg { comment, ..self }
    }

    /// The same text, with a count in it.
    #[must_use]
    pub const fn counted(self) -> Msg {
        Msg {
            counts: true,
            ..self
        }
    }

    /// [`Msg::counted`] with the name the count has in the list of texts.
    pub(crate) const fn counted_by(self, _n: &str) -> Msg {
        self.counted()
    }
}

/// The language the program speaks.
#[derive(Clone, Debug)]
pub struct Tr {
    _english: (),
}

impl Tr {
    /// The texts as they are in the source.
    #[must_use]
    pub const fn english() -> Tr {
        Tr { _english: () }
    }

    /// Qt's `tr(text)`.
    #[must_use]
    pub fn text(&self, msg: &Msg) -> &'static str {
        msg.source
    }

    /// Qt's `tr(text).arg(first, second, ...)`: all of them at once, so an argument that has a `%1` in it stays what
    /// it is. A marker without an argument stays, as in Qt.
    #[must_use]
    pub fn with(&self, msg: &Msg, args: &[&str]) -> String {
        fill(self.text(msg), args)
    }

    /// [`Tr::with`] for a place that shows no HTML: without the tags that make a word bold.
    #[must_use]
    pub fn plain(&self, msg: &Msg, args: &[&str]) -> String {
        let text = self.text(msg).replace("<b>", "").replace("</b>", "");
        fill(&text, args)
    }

    /// Qt's `tr(text, "", n)`.
    #[must_use]
    pub fn count(&self, msg: &Msg, n: i64) -> String {
        // English has two forms, and all of Core's English catalogue forms them so
        // (`conformance/tools/gen_gui_tables.py` stops when one does not).
        let form = self.text(msg).replace("(s)", if n == 1 { "" } else { "s" });
        form.replace("%n", &n.to_string())
    }
}

fn fill(text: &str, args: &[&str]) -> String {
    let mut out = String::new();
    for piece in pieces(text) {
        match piece {
            Piece::Text(text) => out.push_str(text),
            Piece::Arg(number, marker) => {
                let arg = number.checked_sub(1).and_then(|at| args.get(at));
                out.push_str(arg.copied().unwrap_or(marker));
            }
        }
    }
    out
}

/// A part of a text: what stands there, or an argument's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    /// Text.
    Text(&'a str),
    /// The number of an argument, from 1, and its marker as written.
    Arg(usize, &'a str),
}

/// The parts of a text in their order.
#[must_use]
pub fn pieces(text: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = text;
    let mut from = 0;
    while let Some(at) = rest.get(from..).and_then(|tail| tail.find('%')) {
        let at = from + at;
        let digits = rest
            .bytes()
            .skip(at + 1)
            .take(2)
            .take_while(u8::is_ascii_digit)
            .count();
        let (text, marker, tail) = (
            rest.get(..at).unwrap_or_default(),
            rest.get(at..at + 1 + digits).unwrap_or_default(),
            rest.get(at + 1 + digits..).unwrap_or_default(),
        );
        match marker.get(1..).and_then(|number| number.parse().ok()) {
            Some(number) => {
                if !text.is_empty() {
                    out.push(Piece::Text(text));
                }
                out.push(Piece::Arg(number, marker));
                rest = tail;
                from = 0;
            }
            // `%n`, or a percent sign.
            None => from = at + 1,
        }
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest));
    }
    out
}

/// A label and the letter Alt chooses it with: `&Peers` is `Peers` and its first letter, `&&` an ampersand.
#[must_use]
pub fn mnemonic(label: &str) -> (String, Option<usize>) {
    let mut out = String::new();
    let mut letter = None;
    let mut chars = label.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            match chars.next_if_eq(&'&') {
                Some(_) => out.push('&'),
                None => letter = letter.or(chars.peek().map(|_| out.chars().count())),
            }
        } else {
            out.push(c);
        }
    }
    (out, letter)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    fn msg(source: &'static str) -> Msg {
        Msg::new(OWN, source)
    }

    #[test]
    fn arguments_go_where_their_numbers_are() {
        let text = msg("%2 and %1, 100% of %10, %");
        assert_eq!(
            EN.with(&text, &["one", "two"]),
            "two and one, 100% of %10, %"
        );
        // One argument's text is no marker for the next, and neither is a marker in a language that writes after it.
        assert_eq!(EN.with(&msg("%1%2"), &["%2", "x"]), "%2x");
        assert_eq!(EN.with(&msg("%1é%2"), &["a", "b"]), "aéb");
        assert_eq!(EN.with(&msg("%0 %1"), &["a"]), "%0 a");
        assert_eq!(EN.with(&msg("%n %1"), &["a"]), "%n a");
        assert_eq!(EN.with(&msg("%é%1"), &["a"]), "%éa");
        assert_eq!(EN.with(&msg(""), &["a"]), "");
    }

    #[test]
    fn a_place_without_html_gets_no_tags_and_loses_none_of_an_argument() {
        let text = msg("It is <b>on</b>: <b>%1</b>");
        assert_eq!(EN.plain(&text, &["<b>a</b>"]), "It is on: <b>a</b>");
        assert_eq!(EN.with(&text, &["a"]), "It is <b>on</b>: <b>a</b>");
    }

    #[test]
    fn a_marker_takes_two_digits_at_most() {
        assert_eq!(
            pieces("a%123"),
            [Piece::Text("a"), Piece::Arg(12, "%12"), Piece::Text("3")]
        );
    }

    #[test]
    fn one_is_counted_as_one() {
        let blocks = msg("%n block(s) of %n").counted();
        for (n, text) in [
            (0, "0 blocks of 0"),
            (1, "1 block of 1"),
            (2, "2 blocks of 2"),
            (-1, "-1 blocks of -1"),
        ] {
            assert_eq!(EN.count(&blocks, n), text);
        }
    }

    #[test]
    fn a_mnemonic_is_the_letter_after_the_ampersand() {
        for (label, text, letter) in [
            ("&Peers", "Peers", Some(0)),
            ("S&end", "Send", Some(1)),
            ("R && D", "R & D", None),
            ("É&té", "Été", Some(1)),
            ("a&b&c", "abc", Some(1)),
            ("end&", "end", None),
            ("", "", None),
        ] {
            assert_eq!(mnemonic(label), (text.to_owned(), letter), "{label}");
        }
    }
}
