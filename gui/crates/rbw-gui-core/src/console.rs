//! The RPC console: its command language, and what the window does with a line (`core:src/qt/rpcconsole.cpp`,
//! `spec/08-gui.md` GU-502 to GU-504).
//!
//! Nothing is run here. [`Console::submit`] says what to run, the program runs it where it may wait, and gives the
//! [`Answer`] back with [`Console::answered`].

mod command;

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

/// How a part of a [`Line`] looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// As the line's kind has it.
    Plain,
    /// A key or a command in the welcome text.
    Key,
    /// The warning in it.
    Warning,
}

/// One entry of the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// When.
    pub time: LocalTime,
    /// Whose.
    pub kind: Kind,
    /// What, in parts.
    pub text: Vec<(Style, String)>,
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

/// The console's state.
#[derive(Clone, Debug)]
pub struct Console {
    /// The command line.
    input: String,
    /// The name this program goes by.
    client: String,
    lines: Vec<Line>,
    font_size: u16,
    /// The words that complete a line, sorted.
    words: Vec<String>,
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
            input: String::new(),
            client: client.to_owned(),
            lines: Vec::new(),
            font_size: font_size.clamp(*FONT_RANGE.start(), *FONT_RANGE.end()),
            words: Vec::new(),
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
    pub fn input(&self) -> &str {
        &self.input
    }

    /// The user changed the command line.
    pub fn set_input(&mut self, mut line: String) {
        line.truncate(line.floor_char_boundary(MAX_INPUT));
        self.input = line;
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
        self.input.clear();
        self.forget_draft();
        self.lines.clear();
        let mut style = Style::Plain;
        let mut text: Vec<(Style, String)> = Vec::new();
        for piece in pieces(tr.text(&texts::WELCOME)) {
            let (style, part) = match piece {
                Piece::Text(part) => (style, part),
                Piece::Arg(1, _) => (style, self.client.as_str()),
                Piece::Arg(2, _) => (Style::Key, CLEAR_KEYS),
                Piece::Arg(3, _) => (Style::Key, tr.text(&texts::BIGGER_KEYS)),
                Piece::Arg(4, _) => (Style::Key, tr.text(&texts::SMALLER_KEYS)),
                Piece::Arg(5, _) => (Style::Key, "help"),
                Piece::Arg(6, _) => (Style::Key, "help-console"),
                // Around the warning stand the marks that make it red.
                Piece::Arg(7, _) => {
                    style = Style::Warning;
                    continue;
                }
                Piece::Arg(8, _) => {
                    style = Style::Plain;
                    continue;
                }
                Piece::Arg(_, marker) => (style, marker),
            };
            match text.last_mut() {
                Some((last, before)) if *last == style => before.push_str(part),
                _ => text.push((style, part.to_owned())),
            }
        }
        self.lines.push(Line {
            time: now,
            kind: Kind::Reply,
            text,
        });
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

    /// The words that begin with what is typed, sorted.
    #[must_use]
    pub fn completions(&self) -> &[String] {
        if self.input.is_empty() {
            return &[];
        }
        let from = self.words.partition_point(|word| *word < self.input);
        let words = self.words.get(from..).unwrap_or_default();
        let count = words.partition_point(|word| word.starts_with(&self.input));
        words.get(..count).unwrap_or_default()
    }

    /// Enter was pressed, with this wallet chosen (`core:src/qt/rpcconsole.cpp:998-1069`).
    pub fn submit(&mut self, tr: &Tr, now: LocalTime, wallet: Option<&str>) -> Submit {
        let line = self.input.trim().to_owned();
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
        self.input.clear();
        self.forget_draft();
        if self.wallet.as_deref() != wallet {
            let which = match wallet {
                Some(name) => tr.with(&texts::WITH_WALLET, &[name]),
                None => tr.text(&texts::WITHOUT_WALLET).to_owned(),
            };
            self.push(now, Kind::Request, which);
            self.wallet = wallet.map(str::to_owned);
        }
        self.push(now, Kind::Request, shown.clone());
        self.push(now, Kind::Reply, tr.text(&texts::EXECUTING).to_owned());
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
        let executing = |line: &mut Line| matches!(line.text.as_slice(), [(Style::Plain, text)] if text == tr.text(&texts::EXECUTING));
        if self.executing {
            self.lines.pop_if(executing);
        }
        self.executing = false;
        match answer {
            Answer::Reply(text) => self.push(now, Kind::Reply, text),
            Answer::Error(text) => self.push(now, Kind::Error, text),
        }
    }

    /// Up (-1) and Down (1) (`core:src/qt/rpcconsole.cpp:1071-1090`).
    pub fn browse(&mut self, by: isize) {
        if self.at == self.history.len() {
            self.before.clone_from(&self.input);
        }
        self.at = self.at.saturating_add_signed(by).min(self.history.len());
        let line = self.history.get(self.at).unwrap_or(&self.before);
        self.input.clone_from(line);
    }

    /// The line that was left for one of the history does not come back: it is as it was typed, with a passphrase in it
    /// perhaps.
    fn forget_draft(&mut self) {
        self.before.clear();
        self.at = self.history.len();
    }

    fn push(&mut self, time: LocalTime, kind: Kind, text: String) {
        let text = vec![(Style::Plain, text)];
        self.lines.push(Line { time, kind, text });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Types a line and presses Enter.
    fn enter(console: &mut Console, line: &str, wallet: Option<&str>) -> Submit {
        console.set_input(line.to_owned());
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
        lines
            .map(|line| {
                (
                    line.kind,
                    line.text.iter().map(|(_, part)| part.as_str()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn the_welcome_text_names_the_keys_and_warns() {
        let console = console();
        let [welcome] = console.lines() else {
            panic!("{:?}", console.lines())
        };
        let keys: Vec<&str> = welcome
            .text
            .iter()
            .filter(|(style, _)| *style == Style::Key)
            .map(|(_, text)| text.as_str())
            .collect();
        assert_eq!(keys, ["Ctrl+L", "Ctrl++", "Ctrl+-", "help", "help-console"]);
        let (first, last) = (welcome.text.first(), welcome.text.last());
        assert!(first.is_some_and(|(style, text)| {
            *style == Style::Plain
                && text.starts_with("Welcome to the rbitcoin-wallet RPC console.\nUse up and")
        }));
        assert!(last.is_some_and(|(style, text)| {
            *style == Style::Warning
                && text.starts_with("WARNING: Scammers")
                && text.ends_with("of a command.")
        }));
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
        assert_eq!(console.input(), "");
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
        assert_eq!(console.input(), "uptime");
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
            assert_eq!(console.input(), line);
        }
        assert_eq!(enter(&mut console, "  ", None), Submit::Nothing);
        assert_eq!(shown(&console), []);
        console.input.clear();
        console.browse(-1);
        assert_eq!(console.input(), "");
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
        console.set_input("typed".to_owned());
        let mut seen = Vec::new();
        for _ in 0..60 {
            console.browse(-1);
            seen.push(console.input().to_owned());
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
            console.browse(1);
        }
        assert_eq!(console.input(), "typed");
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
                    console.browse(-1);
                    assert_eq!(console.input(), "walletpassphrase(…)", "{after}");
                }
                // It stays in the field alone, for the user to end it.
                other => {
                    assert!(matches!(other, Submit::Refused(_)), "{after}");
                    assert!(shown(&console).is_empty(), "{after}");
                    console.set_input(String::new());
                    console.browse(-1);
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
        console.set_input(typed.clone());
        console.browse(-1);
        assert_eq!(console.input(), "uptime");
        console.clear(&EN, NOW);
        for by in [1, -1, 1] {
            console.browse(by);
            assert!(!console.input().contains("www"), "{by}");
        }
        // Nor when the line of the history was run in its place, or the line itself after a look at the history.
        for runs in [false, true] {
            console.set_input(typed.clone());
            console.browse(-1);
            if runs {
                console.browse(1);
                assert_eq!(console.input(), typed);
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
            console.set_input(input.to_owned());
            assert_eq!(console.completions(), words, "{input}");
        }
        console.learn("uptime\nhelp\n");
        console.set_input("up".to_owned());
        assert_eq!(console.completions(), ["uptime"]);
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
        console.set_input("é".repeat(MAX_INPUT));
        assert_eq!(console.input().len(), MAX_INPUT);
        console.set_input(format!("a{}", "é".repeat(MAX_INPUT)));
        assert_eq!(console.input().len(), MAX_INPUT - 1);
    }

    #[test]
    fn the_wallet_with_the_empty_name_has_its_own_path() {
        assert_eq!(endpoint(None), "/");
        assert_eq!(endpoint(Some("")), "/wallet/");
        assert_eq!(endpoint(Some("Az09-._~")), "/wallet/Az09-._~");
        assert_eq!(endpoint(Some("a/../b?%")), "/wallet/a%2F..%2Fb%3F%25");
    }
}
