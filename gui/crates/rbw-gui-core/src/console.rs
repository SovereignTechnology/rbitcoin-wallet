//! The RPC console: its command language, and what the window does with a line (`core:src/qt/rpcconsole.cpp`,
//! `spec/08-gui.md` GU-502 to GU-504).
//!
//! Nothing is run here. [`Console::submit`] says what to run, the program runs it where it may wait, and gives the
//! [`Answer`] back with [`Console::answered`].

mod command;

use std::ops::Range;

use crate::edit::{Action, Edit};
use crate::format::LocalTime;
use crate::rpc::methods;
use crate::text::{Piece, Tr, pieces};
use crate::texts::node_window as texts;

pub use command::{Answer, Execute, Failure, answer};

/// The key that empties the console (`core:src/qt/forms/debugwindow.ui:569`), which Qt does not translate.
pub const CLEAR_KEYS: &str = "Ctrl+L";
/// The longest line, in bytes (`core:src/qt/rpcconsole.cpp:530`).
const MAX_INPUT: usize = 16 << 20;
/// The smallest and the largest font, in points (`core:src/qt/rpcconsole.cpp:58`).
pub const FONT_RANGE: std::ops::RangeInclusive<u16> = 4..=40;
/// `CONSOLE_HISTORY` (`core:src/qt/rpcconsole.cpp:56`).
const HISTORY: usize = 50;

/// Whose words a [`Line`] has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The user's.
    Request,
    /// The endpoint's or the program's.
    Reply,
    /// The endpoint's or the program's, about something that went wrong.
    Error,
}

/// How a part of a [`Line`] looks that does not look as its kind has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// A key or a command in the welcome text.
    Key,
    /// The warning in it.
    Warning,
}

/// One entry of the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Its number. No other line of this console has it, before or after.
    pub number: u64,
    /// When.
    pub time: LocalTime,
    /// Whose.
    pub kind: Kind,
    /// What.
    pub text: String,
    /// The parts of it with a look of their own, in their order.
    pub styles: Vec<(Range<usize>, Style)>,
}

/// A line to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    /// The line as typed, for [`answer`].
    pub line: String,
    /// Where to send it: [`endpoint`] of the chosen wallet.
    pub path: String,
}

/// What a press of Enter asks the program to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submit {
    /// Nothing.
    Nothing,
    /// Show this in a dialog with the title `Error`; the line stays.
    Refused(String),
    /// Stop everything. It does not wait for the command that runs.
    Stop,
    /// Run this.
    Run(Command),
}

/// The path of the endpoint for a wallet, or for none.
///
/// Core's console sends a command for the wallet with the empty name to `/` (`core:src/qt/rpcconsole.cpp:297-301`),
/// where it fails as soon as a second wallet is loaded; here it goes to that wallet.
#[must_use]
pub fn endpoint(wallet: Option<&str>) -> String {
    let Some(name) = wallet else {
        return "/".to_owned();
    };
    let mut path = "/wallet/".to_owned();
    // QUrl::toPercentEncoding.
    for byte in name.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                path.push(char::from(byte));
            }
            _ => path.push_str(&format!("%{byte:02X}")),
        }
    }
    path
}

/// The words that complete the command line, while they are shown.
#[derive(Clone, Debug)]
struct List {
    /// What was typed: they begin with it.
    typed: String,
    /// The one that is marked, which stands in the command line.
    marked: Option<usize>,
}

/// The console's state.
#[derive(Clone, Debug)]
pub struct Console {
    /// The command line.
    input: Edit,
    /// The name this program goes by.
    client: String,
    lines: Vec<Line>,
    /// How many there ever were.
    count: u64,
    font_size: u16,
    /// The words that complete a line, sorted.
    words: Vec<String>,
    list: Option<List>,
    /// Lines that ran, filtered. They are never written anywhere (GU-212).
    history: Vec<String>,
    /// Where in the history Up and Down are; its length when they are not in it.
    at: usize,
    /// What was typed before Up.
    before: String,
    /// The wallet of the last command.
    wallet: Option<String>,
    executing: bool,
}

impl Console {
    /// The console with its welcome text.
    #[must_use]
    pub fn new(tr: &Tr, now: LocalTime, client: &str, font_size: u16) -> Console {
        let mut console = Console {
            input: Edit::new(MAX_INPUT),
            client: client.to_owned(),
            lines: Vec::new(),
            count: 0,
            font_size: font_size.clamp(*FONT_RANGE.start(), *FONT_RANGE.end()),
            words: Vec::new(),
            list: None,
            history: Vec::new(),
            at: 0,
            before: String::new(),
            wallet: None,
            executing: false,
        };
        console.clear(tr, now);
        console
    }

    /// What the window shows, oldest first.
    #[must_use]
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// The command line.
    #[must_use]
    pub fn input(&self) -> &Edit {
        &self.input
    }

    /// The user did something in the command line. After what is typed come the words that complete it.
    pub fn edit(&mut self, action: Action) {
        let types = matches!(action, Action::Insert(_) | Action::Delete(_));
        if self.input.perform(action) {
            let typed = self.input.text();
            let completes = |word: &String| !typed.is_empty() && word.starts_with(typed);
            self.list = (types && self.words.iter().any(completes)).then(|| List {
                typed: typed.to_owned(),
                marked: None,
            });
        }
    }

    /// The font's size in points.
    #[must_use]
    pub fn font_size(&self) -> u16 {
        self.font_size
    }

    /// Makes the font one point larger or smaller, within [`FONT_RANGE`]. True when it changed, and is to be stored.
    pub fn resize_font(&mut self, by: i16) -> bool {
        let size = self.font_size.saturating_add_signed(by);
        let changes = FONT_RANGE.contains(&size) && size != self.font_size;
        if changes {
            self.font_size = size;
        }
        changes
    }

    /// Empties the window and the command line; the welcome text comes back.
    pub fn clear(&mut self, tr: &Tr, now: LocalTime) {
        self.set_input("");
        self.forget_draft();
        self.lines.clear();
        let (mut text, mut styles) = (String::new(), Vec::new());
        let mut warning = 0;
        for piece in pieces(tr.text(&texts::WELCOME)) {
            let from = text.len();
            let (part, is_key) = match piece {
                Piece::Text(part) => (part, false),
                Piece::Arg(1, _) => (self.client.as_str(), false),
                Piece::Arg(2, _) => (CLEAR_KEYS, true),
                Piece::Arg(3, _) => (tr.text(&texts::BIGGER_KEYS), true),
                Piece::Arg(4, _) => (tr.text(&texts::SMALLER_KEYS), true),
                Piece::Arg(5, _) => ("help", true),
                Piece::Arg(6, _) => ("help-console", true),
                // Around the warning stand the marks that make it red.
                Piece::Arg(7, _) => {
                    warning = from;
                    continue;
                }
                Piece::Arg(8, _) => {
                    styles.push((warning..from, Style::Warning));
                    continue;
                }
                Piece::Arg(_, marker) => (marker, false),
            };
            text.push_str(part);
            if is_key {
                styles.push((from..text.len(), Style::Key));
            }
        }
        self.push(now, Kind::Reply, text, styles);
    }

    fn set_input(&mut self, line: &str) {
        self.input.set(line);
        self.list = None;
    }

    /// Takes the names of the methods from the endpoint's answer to `help`.
    pub fn learn(&mut self, help: &str) {
        self.words = methods(help)
            .flat_map(|name| [name.to_owned(), format!("help {name}")])
            .chain(["help-console".to_owned()])
            .collect();
        self.words.sort_unstable();
        self.words.dedup();
    }

    /// The words that begin with what was typed, sorted, while they are to be shown.
    #[must_use]
    pub fn completions(&self) -> &[String] {
        let Some(List { typed, .. }) = &self.list else {
            return &[];
        };
        let from = self.words.partition_point(|word| word < typed);
        let words = self.words.get(from..).unwrap_or_default();
        let count = words.partition_point(|word| word.starts_with(typed));
        words.get(..count).unwrap_or_default()
    }

    /// The one of them that is marked.
    #[must_use]
    pub fn completion(&self) -> Option<usize> {
        self.list.as_ref()?.marked
    }

    /// One of them was clicked.
    pub fn complete(&mut self, which: usize) {
        if let Some(word) = self.completions().get(which).cloned() {
            self.set_input(&word);
        }
    }

    /// Escape was pressed, or the keyboard is somewhere else now: they are not shown any more.
    pub fn hide_completions(&mut self) {
        self.list = None;
    }

    /// Up (-1) and Down (1): through the words that complete the line while they are shown (`QCompleter`), else through
    /// the lines from before. After the last word, and before the first, comes what was typed. A larger step does not
    /// go beyond them.
    pub fn step(&mut self, by: isize) {
        let count = self.completions().len();
        let Some(last) = count.checked_sub(1) else {
            return self.browse(by);
        };
        let marked = match self.completion() {
            _ if by == 0 => return,
            None => Some(if by < 0 { last } else { 0 }),
            Some(at) if by.unsigned_abs() > 1 => Some(at.saturating_add_signed(by).min(last)),
            Some(at) => at.checked_add_signed(by).filter(|at| *at < count),
        };
        let word = marked.and_then(|at| self.completions().get(at)).cloned();
        if let Some(list) = &mut self.list {
            list.marked = marked;
            self.input.set(word.unwrap_or_else(|| list.typed.clone()));
        }
    }

    /// Enter was pressed, with this wallet chosen (`core:src/qt/rpcconsole.cpp:998-1069`).
    pub fn submit(&mut self, tr: &Tr, now: LocalTime, wallet: Option<&str>) -> Submit {
        self.list = None;
        let line = self.input.text().trim().to_owned();
        if line.is_empty() {
            return Submit::Nothing;
        }
        let shown = match command::filtered(&line) {
            Ok(shown) => shown,
            Err(why) => return Submit::Refused(format!("Error: {why}")),
        };
        if line == "stop" {
            return Submit::Stop;
        }
        if self.executing {
            return Submit::Nothing;
        }
        self.set_input("");
        self.forget_draft();
        if self.wallet.as_deref() != wallet {
            let which = match wallet {
                Some(name) => tr.with(&texts::WITH_WALLET, &[name]),
                None => tr.text(&texts::WITHOUT_WALLET).to_owned(),
            };
            self.say(now, Kind::Request, which);
            self.wallet = wallet.map(str::to_owned);
        }
        self.say(now, Kind::Request, shown.clone());
        self.say(now, Kind::Reply, tr.text(&texts::EXECUTING).to_owned());
        self.executing = true;

        self.history.retain(|earlier| *earlier != shown);
        self.history.push(shown);
        if self.history.len() > HISTORY {
            self.history.remove(0);
        }
        self.at = self.history.len();
        Submit::Run(Command {
            line,
            path: endpoint(wallet),
        })
    }

    /// The command that [`Console::submit`] gave out is done.
    pub fn answered(&mut self, tr: &Tr, now: LocalTime, answer: Answer) {
        // The line that says it runs is the last one, unless the window was cleared meanwhile.
        let executing = |line: &mut Line| line.text == tr.text(&texts::EXECUTING);
        if self.executing {
            self.lines.pop_if(executing);
        }
        self.executing = false;
        match answer {
            Answer::Reply(text) => self.say(now, Kind::Reply, text),
            Answer::Error(text) => self.say(now, Kind::Error, text),
        }
    }

    /// Through the lines from before (`core:src/qt/rpcconsole.cpp:1071-1090`).
    fn browse(&mut self, by: isize) {
        if self.at == self.history.len() {
            self.before = self.input.text().to_owned();
        }
        self.at = self.at.saturating_add_signed(by).min(self.history.len());
        let line = self.history.get(self.at).unwrap_or(&self.before);
        self.input.set(line);
    }

    /// The line that was left for one of the history does not come back: it is as it was typed, with a passphrase in it
    /// perhaps.
    fn forget_draft(&mut self) {
        self.before.clear();
        self.at = self.history.len();
    }

    fn say(&mut self, time: LocalTime, kind: Kind, text: String) {
        self.push(time, kind, text, Vec::new());
    }

    fn push(
        &mut self,
        time: LocalTime,
        kind: Kind,
        text: String,
        styles: Vec<(Range<usize>, Style)>,
    ) {
        self.count += 1;
        self.lines.push(Line {
            number: self.count,
            time,
            kind,
            text,
            styles,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::Motion;

    const EN: Tr = Tr::english();
    const NOW: LocalTime = LocalTime {
        year: 2026,
        month: 12,
        day: 23,
        weekday: 2,
        hour: 1,
        minute: 2,
        second: 3,
    };

    fn console() -> Console {
        Console::new(&EN, NOW, "rbitcoin-wallet", 10)
    }

    /// Types a line in place of the one that is there.
    fn type_in(console: &mut Console, line: &str) {
        console.edit(Action::All);
        console.edit(Action::Delete(Motion::Left));
        console.edit(Action::Insert(line.to_owned()));
    }

    /// Types a line and presses Enter.
    fn enter(console: &mut Console, line: &str, wallet: Option<&str>) -> Submit {
        type_in(console, line);
        console.submit(&EN, NOW, wallet)
    }

    /// [`enter`], and the command is answered.
    fn run(console: &mut Console, line: &str) {
        assert!(matches!(enter(console, line, None), Submit::Run(_)));
        console.answered(&EN, NOW, Answer::Reply("done".to_owned()));
    }

    /// Everything after the welcome text.
    fn shown(console: &Console) -> Vec<(Kind, String)> {
        let lines = console.lines().iter().skip(1);
        lines.map(|line| (line.kind, line.text.clone())).collect()
    }

    #[test]
    fn the_welcome_text_names_the_keys_and_warns() {
        let console = console();
        let [welcome] = console.lines() else {
            panic!("{:?}", console.lines())
        };
        let start = "Welcome to the rbitcoin-wallet RPC console.\nUse up and";
        assert!(welcome.text.starts_with(start), "{}", welcome.text);
        let parts = welcome.styles.iter();
        let parts: Vec<_> = parts
            .map(|(at, style)| (*style, &welcome.text[at.clone()]))
            .collect();
        let [keys @ .., (Style::Warning, warning)] = parts.as_slice() else {
            panic!("{parts:?}")
        };
        let named = ["Ctrl+L", "Ctrl++", "Ctrl+-", "help", "help-console"];
        assert_eq!(keys, named.map(|key| (Style::Key, key)));
        assert!(warning.starts_with("WARNING: Scammers"), "{warning}");
        assert!(warning.ends_with("of a command."), "{warning}");
    }

    #[test]
    fn a_command_is_shown_runs_and_is_answered() {
        let mut console = console();
        let word = "w".repeat(9);
        let line = format!("walletpassphrase {word} 60");
        let submit = enter(&mut console, &format!("  {line} "), Some("a b/ü"));
        assert_eq!(
            submit,
            Submit::Run(Command {
                line,
                path: "/wallet/a%20b%2F%C3%BC".to_owned(),
            })
        );
        assert_eq!(console.input().text(), "");
        let wallet = "Executing command using \"a b/ü\" wallet".to_owned();
        let command = "walletpassphrase(…)".to_owned();
        assert_eq!(
            shown(&console),
            [
                (Kind::Request, wallet.clone()),
                (Kind::Request, command.clone()),
                (Kind::Reply, "Executing…".to_owned()),
            ]
        );
        // Nothing starts beside it, and the line stays; but the program can always be stopped.
        assert_eq!(enter(&mut console, "uptime", None), Submit::Nothing);
        assert_eq!(console.input().text(), "uptime");
        assert_eq!(enter(&mut console, " stop ", None), Submit::Stop);
        console.answered(&EN, NOW, Answer::Error("no (code -1)".to_owned()));
        assert_eq!(
            shown(&console),
            [
                (Kind::Request, wallet),
                (Kind::Request, command),
                (Kind::Error, "no (code -1)".to_owned()),
            ]
        );
        assert!(!format!("{console:?}").contains(&word));
        // The wallet is named again only when it is another one.
        assert!(matches!(
            enter(&mut console, "uptime", None),
            Submit::Run(Command { path, .. }) if path == "/"
        ));
        assert!(shown(&console).contains(&(
            Kind::Request,
            "Executing command without any wallet".to_owned()
        )));
    }

    #[test]
    fn a_line_that_is_none_stays_and_the_dialog_says_why() {
        let mut console = console();
        for (line, why) in [
            ("echo 'a", "Error: Invalid command line"),
            ("echo a,,b", "Error: Invalid Syntax"),
        ] {
            assert_eq!(
                enter(&mut console, line, None),
                Submit::Refused(why.to_owned())
            );
            assert_eq!(console.input().text(), line);
        }
        assert_eq!(enter(&mut console, "  ", None), Submit::Nothing);
        assert_eq!(shown(&console), []);
        type_in(&mut console, "");
        console.step(-1);
        assert_eq!(console.input().text(), "");
    }

    #[test]
    fn a_console_cleared_while_a_command_runs_keeps_its_welcome() {
        let mut console = console();
        enter(&mut console, "uptime", None);
        console.clear(&EN, NOW);
        console.answered(&EN, NOW, Answer::Reply("1".to_owned()));
        assert_eq!(console.lines().len(), 2);
        assert_eq!(shown(&console), [(Kind::Reply, "1".to_owned())]);
    }

    #[test]
    fn up_and_down_go_through_the_last_fifty_lines() {
        let mut console = console();
        for number in 0..60 {
            run(&mut console, &format!("getblockhash {number}"));
        }
        // An earlier line comes to the end of the list and is not in it twice.
        run(&mut console, "getblockhash 20");
        type_in(&mut console, "typed");
        let mut seen = Vec::new();
        for _ in 0..60 {
            console.step(-1);
            seen.push(console.input().text().to_owned());
        }
        assert_eq!(seen[0], "getblockhash 20");
        assert_eq!(seen[1], "getblockhash 59");
        assert_eq!(seen[49], "getblockhash 10");
        assert_eq!(seen[59], "getblockhash 10");
        assert_eq!(
            seen.iter()
                .filter(|line| *line == "getblockhash 20")
                .count(),
            1
        );
        for _ in 0..60 {
            console.step(1);
        }
        assert_eq!(console.input().text(), "typed");
    }

    /// The end of the line is no end of the argument: a backslash takes it away, and a bracket is missing.
    #[test]
    fn a_hidden_argument_without_an_end_is_neither_shown_nor_kept() {
        for (before, after) in [
            (" ", "\\"),
            (" ", " 60\\"),
            ("(", " getblockcount("),
            (" \"", "\\\""),
        ] {
            let line = format!("walletpassphrase{before}{}{after}", "w".repeat(9));
            let mut console = console();
            match enter(&mut console, &line, None) {
                Submit::Run(command) => {
                    assert_eq!(command.line, line);
                    console.answered(&EN, NOW, Answer::Reply(String::new()));
                    let echo = (Kind::Request, "walletpassphrase(…)".to_owned());
                    assert!(shown(&console).contains(&echo), "{after}");
                    console.step(-1);
                    assert_eq!(console.input().text(), "walletpassphrase(…)", "{after}");
                }
                // It stays in the field alone, for the user to end it.
                other => {
                    assert!(matches!(other, Submit::Refused(_)), "{after}");
                    assert!(shown(&console).is_empty(), "{after}");
                    console.set_input("");
                    console.step(-1);
                }
            }
            assert!(!format!("{console:?}").contains("www"), "{after}");
        }
    }

    #[test]
    fn a_line_that_was_left_does_not_come_back_after_it_was_given_up() {
        let typed = format!("walletpassphrase {} 60", "w".repeat(9));
        let mut console = console();
        run(&mut console, "uptime");
        console.set_input(&typed);
        console.step(-1);
        assert_eq!(console.input().text(), "uptime");
        console.clear(&EN, NOW);
        for by in [1, -1, 1] {
            console.step(by);
            assert!(!console.input().text().contains("www"), "{by}");
        }
        // Nor when the line of the history was run in its place, or the line itself after a look at the history.
        for runs in [false, true] {
            console.set_input(&typed);
            console.step(-1);
            if runs {
                console.step(1);
                assert_eq!(console.input().text(), typed);
            }
            let submit = console.submit(&EN, NOW, None);
            assert!(matches!(submit, Submit::Run(_)));
            console.answered(&EN, NOW, Answer::Reply(String::new()));
            assert!(!format!("{console:?}").contains("www"), "{runs}");
        }
    }

    #[test]
    fn words_come_from_either_kind_of_help() {
        let mut console = console();
        console.learn("== Blockchain ==\ngetblock \"blockhash\" ( verbosity )\ngetblockhash height\n\n== Util ==\necho");
        for (input, words) in [
            ("getb", vec!["getblock", "getblockhash"]),
            (
                "help",
                vec![
                    "help echo",
                    "help getblock",
                    "help getblockhash",
                    "help-console",
                ],
            ),
            ("help getblockh", vec!["help getblockhash"]),
            ("Get", vec![]),
            ("", vec![]),
            ("z", vec![]),
        ] {
            type_in(&mut console, input);
            assert_eq!(console.completions(), words, "{input}");
        }
        console.learn("uptime\nhelp\n");
        type_in(&mut console, "up");
        assert_eq!(console.completions(), ["uptime"]);
    }

    #[test]
    fn up_and_down_go_through_the_words_while_they_are_shown() {
        let mut console = console();
        console.learn("getblock\ngetblockhash\ngetblockstats\nuptime\n");
        run(&mut console, "uptime");
        type_in(&mut console, "getb");
        // Past the last one stands what was typed, and before the first one too.
        for (by, line, marked) in [
            (1, "getblock", Some(0)),
            (1, "getblockhash", Some(1)),
            (1, "getblockstats", Some(2)),
            (1, "getb", None),
            (-1, "getblockstats", Some(2)),
            (-7, "getblock", Some(0)),
            (7, "getblockstats", Some(2)),
            (7, "getblockstats", Some(2)),
            (0, "getblockstats", Some(2)),
            (-1, "getblockhash", Some(1)),
        ] {
            console.step(by);
            assert_eq!(console.input().text(), line, "{by}");
            assert_eq!(console.completion(), marked, "{by}");
            assert_eq!(console.completions().len(), 3);
        }
        // The marked word is what runs, and the list is gone.
        assert!(matches!(
            console.submit(&EN, NOW, None),
            Submit::Run(Command { line, .. }) if line == "getblockhash"
        ));
        assert!(console.completions().is_empty());
        console.answered(&EN, NOW, Answer::Reply("done".to_owned()));

        // A click takes a word, and does not run it.
        type_in(&mut console, "getb");
        console.complete(2);
        assert_eq!(console.input().text(), "getblockstats");
        assert!(console.completions().is_empty());
        console.complete(0);
        assert_eq!(console.input().text(), "getblockstats");
        // Without the list the lines from before come. They bring none, and neither does an undo.
        console.step(-1);
        console.step(-1);
        assert_eq!(console.input().text(), "uptime");
        assert!(console.completions().is_empty());
        type_in(&mut console, "up");
        assert_eq!(console.completions(), ["uptime"]);
        console.hide_completions();
        assert!(console.completions().is_empty());
        console.edit(Action::Insert("t".to_owned()));
        assert_eq!(console.completions(), ["uptime"]);
        console.edit(Action::Undo);
        assert!(console.completions().is_empty());
        console.edit(Action::Move(Motion::Home, false));
        assert!(console.completions().is_empty());
    }

    #[test]
    fn no_two_lines_have_the_same_number() {
        let mut console = console();
        let mut seen = std::collections::BTreeSet::new();
        for clears in [false, true, false] {
            enter(&mut console, "uptime", None);
            seen.extend(console.lines().iter().map(|line| line.number));
            let before = seen.len();
            if clears {
                console.clear(&EN, NOW);
            }
            // "Executing…" is not there any more, and neither is its number.
            console.answered(&EN, NOW, Answer::Reply("Executing…".to_owned()));
            seen.extend(console.lines().iter().map(|line| line.number));
            assert_eq!(seen.len(), before + 1 + usize::from(clears));
        }
    }

    #[test]
    fn the_font_stays_in_its_range() {
        let mut console = console();
        assert!(console.resize_font(1));
        assert_eq!(console.font_size(), 11);
        while console.resize_font(1) {}
        assert_eq!(console.font_size(), 40);
        while console.resize_font(-1) {}
        assert_eq!(console.font_size(), 4);
        // A stored size that is none of these.
        assert_eq!(Console::new(&EN, NOW, "x", 0).font_size(), 4);
    }

    #[test]
    fn a_line_has_an_end() {
        let mut console = console();
        type_in(&mut console, &"é".repeat(MAX_INPUT));
        assert_eq!(console.input().text().len(), MAX_INPUT);
        type_in(&mut console, &format!("a{}", "é".repeat(MAX_INPUT)));
        assert_eq!(console.input().text().len(), MAX_INPUT - 1);
    }

    #[test]
    fn the_wallet_with_the_empty_name_has_its_own_path() {
        assert_eq!(endpoint(None), "/");
        assert_eq!(endpoint(Some("")), "/wallet/");
        assert_eq!(endpoint(Some("Az09-._~")), "/wallet/Az09-._~");
        assert_eq!(endpoint(Some("a/../b?%")), "/wallet/a%2F..%2Fb%3F%25");
    }
}
