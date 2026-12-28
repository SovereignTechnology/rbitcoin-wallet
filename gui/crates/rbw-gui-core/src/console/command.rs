//! The language of the console's line, and what running one gives.

use std::ops::Range;

use rbw_coreutil::to_integral;
use rbw_json::Value;

use crate::convert;

/// Runs one method and waits for its answer. Which wallet it asks is the caller's.
pub type Execute<'a> = dyn FnMut(&str, Value) -> Result<Value, Failure> + 'a;

/// Why a line gave no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The error object of the endpoint's reply.
    Rpc(Value),
    /// What was wrong before there was a reply.
    Local(String),
}

/// What the console shows for a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The result.
    Reply(String),
    /// An error, in red.
    Error(String),
}

/// The methods whose arguments never reach the history and the screen: Core's (`core:src/qt/rpcconsole.cpp:75-83`),
/// and two more that take private keys in descriptors (`spec/08-gui.md` D14).
const HIDDEN: [&str; 10] = [
    "createwallet",
    "createwalletdescriptor",
    "migratewallet",
    "signmessagewithprivkey",
    "signrawtransactionwithkey",
    "walletpassphrase",
    "walletpassphrasechange",
    "encryptwallet",
    "importdescriptors",
    "descriptorprocesspsbt",
];

/// What takes the place of the arguments of [`HIDDEN`].
const NOT_SHOWN: &str = "(…)";

/// The answer to `help-console` (`core:src/qt/rpcconsole.cpp:395-415`), which Qt does not translate.
const HELP: &str = "
This console accepts RPC commands using the standard syntax.
   example:    getblockhash 0

This console can also accept RPC commands using the parenthesized syntax.
   example:    getblockhash(0)

Commands may be nested when specified with the parenthesized syntax.
   example:    getblock(getblockhash(0) 1)

A space or a comma can be used to delimit arguments for either syntax.
   example:    getblockhash 0
               getblockhash,0

Named results can be queried with a non-quoted key string in brackets using the parenthesized syntax.
   example:    getblock(getblockhash(0) 1)[tx]

Results without keys can be queried with an integer in brackets using the parenthesized syntax.
   example:    getblock(getblockhash(0),1)[tx][0]

";

/// `RPCExecutor::request` (`core:src/qt/rpcconsole.cpp:387-441`): runs a line and says what to show.
pub fn answer(line: &str, execute: &mut Execute<'_>) -> Answer {
    if line == "help-console" {
        return Answer::Reply(HELP.to_owned());
    }
    match parse(line.as_bytes(), Some(execute)) {
        Ok(Parsed {
            complete: true,
            result,
            ..
        }) => Answer::Reply(String::from_utf8_lossy(&result).into_owned()),
        Ok(_) => Answer::Error("Parse error: unbalanced ' or \"".to_owned()),
        Err(Failure::Local(text)) => Answer::Error(format!("Error: {text}")),
        Err(Failure::Rpc(error)) => {
            let code = error.find_value("code").get_int::<i32>();
            let message = error.find_value("message").get_str_bytes();
            Answer::Error(match (code, message) {
                (Ok(code), Ok(message)) => {
                    format!("{} (code {code})", String::from_utf8_lossy(message))
                }
                _ => String::from_utf8_lossy(&error.write()).into_owned(),
            })
        }
    }
}

/// The line as the history and the screen have it, with `(…)` for the arguments that nobody should see twice.
///
/// # Errors
/// The line is none; the text says why.
pub fn filtered(line: &str) -> Result<String, String> {
    match parse(line.as_bytes(), None) {
        Ok(Parsed {
            complete: true,
            filtered,
            ..
        }) => Ok(String::from_utf8_lossy(&filtered).into_owned()),
        Ok(_) => Err("Invalid command line".to_owned()),
        Err(Failure::Local(text)) => Err(text),
        // Nothing was asked.
        Err(Failure::Rpc(_)) => Err(String::new()),
    }
}

/// What [`parse`] made of a line.
struct Parsed {
    /// The line was one or more whole commands.
    complete: bool,
    /// The last command's result, when it ran.
    result: Vec<u8>,
    /// The line without what [`HIDDEN`] hides.
    filtered: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Between arguments.
    Space,
    /// After a comma: an argument has to follow.
    AfterComma,
    /// After an argument that a bracket or the end of the line closed.
    AfterBracket,
    /// In an argument.
    Argument,
    SingleQuoted,
    DoubleQuoted,
    /// After a `\` outside quotes.
    Escape,
    /// After a `\` in double quotes.
    EscapeInQuotes,
    /// After a command that ran.
    Ran,
    /// In the `[…]` after a command.
    Query,
}

/// `RPCConsole::RPCParseCommandLine` (`core:src/qt/rpcconsole.cpp:142-385`), byte for byte as Core reads the line.
/// Without `execute` nothing runs, and every command has the result `null`.
///
/// Core reads before the start of its stack when two words follow a command that ran on the outer level
/// (`getblockcount() a b`), and what comes then is undefined. Here it is the syntax error that one word gives.
fn parse(line: &[u8], execute: Option<&mut Execute<'_>>) -> Result<Parsed, Failure> {
    let mut parser = Parser {
        execute,
        state: State::Space,
        stack: vec![Vec::new()],
        argument: Vec::new(),
        last: Value::NULL,
        result: Vec::new(),
        ran: false,
        depth: 0,
        hidden_from: 0,
        hidden: Vec::new(),
    };
    for (at, byte) in line.iter().chain(b"\n").enumerate() {
        parser.byte(at, *byte)?;
    }
    Ok(parser.finish(line))
}

struct Parser<'a, 'b> {
    execute: Option<&'a mut Execute<'b>>,
    state: State,
    /// The commands that are not closed yet, each with its method first.
    stack: Vec<Vec<Vec<u8>>>,
    argument: Vec<u8>,
    /// The last command's result, or the part of it that was asked for.
    last: Value,
    result: Vec<u8>,
    ran: bool,
    /// The commands open inside a hidden one, itself included.
    depth: usize,
    hidden_from: usize,
    hidden: Vec<Range<usize>>,
}

fn invalid_syntax() -> Failure {
    Failure::Local("Invalid Syntax".to_owned())
}

/// A result as text: a string without its quotes.
fn text_of(value: &Value) -> Vec<u8> {
    match value.get_str_bytes() {
        Ok(text) => text.to_vec(),
        Err(_) => value.write_pretty(2),
    }
}

impl Parser<'_, '_> {
    fn byte(&mut self, at: usize, byte: u8) -> Result<(), Failure> {
        if matches!(self.state, State::Ran | State::Query) {
            match byte {
                b'[' => {
                    self.argument.clear();
                    self.state = State::Query;
                    return Ok(());
                }
                b']' if self.state == State::Query => {
                    self.query()?;
                    self.state = State::Ran;
                    return Ok(());
                }
                _ if self.state == State::Query => {
                    self.argument.push(byte);
                    return Ok(());
                }
                _ => {}
            }
            self.close(at);
            let result = text_of(&self.last);
            if !result.is_empty() {
                if self.stack.is_empty() {
                    self.result = result;
                } else {
                    self.add(result, at)?;
                }
            }
            self.argument.clear();
            self.state = State::Space;
        }
        match (self.state, byte) {
            (State::SingleQuoted, b'\'') | (State::DoubleQuoted, b'"') => {
                self.state = State::Argument;
            }
            (State::SingleQuoted, _) => self.argument.push(byte),
            (State::DoubleQuoted, b'\\') => self.state = State::EscapeInQuotes,
            (State::DoubleQuoted, _) => self.argument.push(byte),
            (State::Escape, _) => {
                self.argument.push(byte);
                self.state = State::Argument;
            }
            (State::EscapeInQuotes, _) => {
                if !matches!(byte, b'"' | b'\\') {
                    self.argument.push(b'\\');
                }
                self.argument.push(byte);
                self.state = State::DoubleQuoted;
            }
            (_, b'"') => self.state = State::DoubleQuoted,
            (_, b'\'') => self.state = State::SingleQuoted,
            (_, b'\\') => self.state = State::Escape,
            (_, b'(' | b')' | b'\n') => self.bracket(at, byte)?,
            (_, b' ' | b',' | b'\t') => self.separator(at, byte)?,
            _ => {
                self.argument.push(byte);
                self.state = State::Argument;
            }
        }
        Ok(())
    }

    /// A bracket, or the end of the line.
    fn bracket(&mut self, at: usize, byte: u8) -> Result<(), Failure> {
        match self.state {
            State::AfterComma => return Err(invalid_syntax()),
            State::Argument => {
                if byte == b'(' && self.stack.last().is_some_and(|open| !open.is_empty()) {
                    if self.depth > 0 {
                        self.depth += 1;
                    }
                    self.stack.push(Vec::new());
                }
                let argument = std::mem::take(&mut self.argument);
                self.add(argument, at)?;
                self.state = State::AfterBracket;
            }
            _ => {}
        }
        let command = self.stack.last().and_then(|open| open.split_first());
        let (b')' | b'\n', Some((method, args))) = (byte, command) else {
            return Ok(());
        };
        if let Some(execute) = &mut self.execute {
            // Core's text about an argument repeats it.
            let is_hidden = self.depth > 0;
            let params = convert::params(method, args).map_err(|text| {
                Failure::Local(if is_hidden {
                    format!("Error parsing JSON: {NOT_SHOWN}")
                } else {
                    text
                })
            })?;
            self.last = execute(&String::from_utf8_lossy(method), params)?;
        }
        self.ran = true;
        self.argument.clear();
        self.state = State::Ran;
        Ok(())
    }

    fn separator(&mut self, at: usize, byte: u8) -> Result<(), Failure> {
        if self.state == State::AfterComma && byte == b',' {
            return Err(invalid_syntax());
        }
        if self.state == State::Argument {
            let argument = std::mem::take(&mut self.argument);
            self.add(argument, at)?;
        }
        self.state = match self.state {
            State::AfterBracket | State::Argument if byte == b',' => State::AfterComma,
            _ => State::Space,
        };
        Ok(())
    }

    /// Adds a word to the innermost open command. After a command on the outer level nothing may follow.
    fn add(&mut self, word: Vec<u8>, at: usize) -> Result<(), Failure> {
        let open = self.stack.last_mut().ok_or_else(invalid_syntax)?;
        let hides = |method: &&str| method.as_bytes().eq_ignore_ascii_case(&word);
        if open.is_empty() && self.depth == 0 && HIDDEN.iter().any(hides) {
            self.depth = 1;
            self.hidden_from = at;
        }
        open.push(word);
        Ok(())
    }

    /// Leaves the innermost command.
    fn close(&mut self, at: usize) {
        if self.depth == 1 {
            self.hidden.push(self.hidden_from..at);
        }
        self.depth = self.depth.saturating_sub(1);
        self.stack.pop();
    }

    /// Takes the part of the result that `[key]` or `[index]` names.
    fn query(&mut self) -> Result<(), Failure> {
        if self.argument.is_empty() || self.execute.is_none() {
            return Ok(());
        }
        let part = if self.last.is_array() {
            std::str::from_utf8(&self.argument)
                .ok()
                .and_then(to_integral::<u64>)
                .map(|index| self.last.at(usize::try_from(index).unwrap_or(usize::MAX)))
        } else if self.last.is_object() {
            Some(self.last.find_value(&self.argument))
        } else {
            None
        };
        let invalid = || Failure::Local("Invalid result query".to_owned());
        self.last = part.ok_or_else(invalid)?.clone();
        Ok(())
    }

    fn finish(mut self, line: &[u8]) -> Parsed {
        if self.state == State::Ran {
            self.close(line.len());
            self.result = text_of(&self.last);
        }
        // A command that the line leaves open, by a bracket that is missing or a backslash at its end. Core shows its
        // arguments.
        if self.depth > 0 {
            self.hidden.push(self.hidden_from..line.len());
        }
        let mut filtered = Vec::with_capacity(line.len());
        let mut from = 0;
        for hidden in self.hidden {
            filtered.extend_from_slice(line.get(from..hidden.start).unwrap_or_default());
            filtered.extend_from_slice(NOT_SHOWN.as_bytes());
            from = hidden.end;
        }
        filtered.extend_from_slice(line.get(from..).unwrap_or_default());
        Parsed {
            complete: match self.state {
                State::Ran | State::Argument => true,
                // The line had no command in it: `()`.
                State::Space => self.ran,
                _ => false,
            },
            result: self.result,
            filtered,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core's test server in miniature: `rpcNestedTest` gives its arguments back, the rest is made up in the shape of
    /// the methods that `core:src/qt/test/rpcnestedtests.cpp` calls. The calls are counted.
    #[derive(Default)]
    struct Server {
        calls: Vec<String>,
    }

    impl Server {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, Failure> {
            let args = String::from_utf8(params.write()).expect("UTF-8");
            self.calls.push(format!("{method} {args}"));
            let json = match method {
                "getblockchaininfo" if params.is_empty() => r#"{"chain":"main","blocks":0}"#,
                "getblockchaininfo" => r#"{"code":-1,"message":"getblockchaininfo\n"}"#,
                "getbestblockhash" => r#""00ab""#,
                "getblock" => r#"{"hash":"00ab","tx":["4a5e","77"],"n":{"0":"zero"}}"#,
                "empty" => r#""""#,
                "rpcNestedTest" => &args,
                "bare" => r#"{"message":"no code"}"#,
                "worded" => r#"{"code":"x","message":"no number"}"#,
                "offline" => return Err(Failure::Local("connection lost".to_owned())),
                _ => r#"{"code":-32601,"message":"Method not found"}"#,
            };
            let value = Value::read(json).expect("JSON");
            let known = ["code", "message"].iter().all(|key| !value.exists(key));
            if known {
                Ok(value)
            } else {
                Err(Failure::Rpc(value))
            }
        }
    }

    fn run(line: &str) -> Answer {
        let mut server = Server::default();
        answer(line, &mut |method, params| server.call(method, params))
    }

    #[track_caller]
    fn gives(line: &str, result: &str) {
        assert_eq!(run(line), Answer::Reply(result.to_owned()), "{line}");
    }

    #[track_caller]
    fn fails(line: &str, text: &str) {
        assert_eq!(run(line), Answer::Error(text.to_owned()), "{line}");
    }

    // The cases of core:src/qt/test/rpcnestedtests.cpp:63-164, in its order.

    #[test]
    fn a_result_can_be_queried_and_nested() {
        gives("getblockchaininfo()[chain]", "main");
        assert_eq!(
            filtered("getblockchaininfo()[chain]").as_deref(),
            Ok("getblockchaininfo()[chain]")
        );
        let mut server = Server::default();
        for line in [
            "getblock(getbestblockhash())",
            "getblock(getblock(getbestblockhash())[hash], true)",
            "getblock( getblock( getblock(getbestblockhash())[hash] )[hash], true)",
        ] {
            let answer = answer(line, &mut |method, params| server.call(method, params));
            assert!(matches!(answer, Answer::Reply(_)), "{answer:?}");
        }
        assert_eq!(
            server.calls,
            [
                "getbestblockhash []",
                r#"getblock ["00ab"]"#,
                "getbestblockhash []",
                r#"getblock ["00ab"]"#,
                r#"getblock ["00ab",true]"#,
                "getbestblockhash []",
                r#"getblock ["00ab"]"#,
                r#"getblock ["00ab"]"#,
                r#"getblock ["00ab",true]"#,
            ]
        );
        gives("getblock(getbestblockhash())[tx][0]", "4a5e");
        assert_eq!(
            filtered("getblock(getbestblockhash())[tx][0]").as_deref(),
            Ok("getblock(getbestblockhash())[tx][0]")
        );
    }

    #[test]
    fn a_command_needs_no_brackets() {
        let info = "{\n  \"chain\": \"main\",\n  \"blocks\": 0\n}";
        for line in [
            "getblockchaininfo",
            "getblockchaininfo()",
            "getblockchaininfo ",
            // An open bracket without an argument, brackets without a command and one bracket too many do no harm.
            "getblockchaininfo(",
            "getblockchaininfo()()()",
            "getblockchaininfo)",
        ] {
            gives(line, info);
        }
        // The quotes are part of the key.
        gives("getblockchaininfo()[\"chain\"]", "null");
        for line in [
            "createrawtransaction [] {} 0",
            "createrawtransaction([],{},0)",
            "createrawtransaction( [],  {} , 0   )",
        ] {
            let mut server = Server::default();
            answer(line, &mut |method, params| server.call(method, params));
            assert_eq!(server.calls, ["createrawtransaction [[],{},0]"], "{line}");
        }
    }

    #[test]
    fn secrets_are_left_out_of_the_filtered_line() {
        for (line, shown) in [
            ("createwallet test true", "createwallet(…)"),
            ("createwalletdescriptor abc", "createwalletdescriptor(…)"),
            ("migratewallet abc abc", "migratewallet(…)"),
            ("signmessagewithprivkey abc", "signmessagewithprivkey(…)"),
            (
                "signmessagewithprivkey abc,def",
                "signmessagewithprivkey(…)",
            ),
            (
                "signrawtransactionwithkey(abc)",
                "signrawtransactionwithkey(…)",
            ),
            ("walletpassphrase(help())", "walletpassphrase(…)"),
            (
                "walletpassphrasechange(help(walletpassphrasechange(abc)))",
                "walletpassphrasechange(…)",
            ),
            ("help(encryptwallet(abc, def))", "help(encryptwallet(…))"),
            // And ours: the case of the name, the two methods Core leaves out, more than one, and none to hide.
            ("WalletPassphrase abc 60", "WalletPassphrase(…)"),
            ("walletpassphrase", "walletpassphrase(…)"),
            ("'walletpassphrase' a", "'walletpassphrase'(…)"),
            ("importdescriptors [{}]", "importdescriptors(…)"),
            ("descriptorprocesspsbt a [b]", "descriptorprocesspsbt(…)"),
            (
                "a(encryptwallet(b) signmessagewithprivkey(c)) ",
                "a(encryptwallet(…) signmessagewithprivkey(…)) ",
            ),
            ("echo walletpassphrase abc", "echo walletpassphrase abc"),
            ("encryptwallet(\"ä)\") ", "encryptwallet(…) "),
            // Core shows what a line leaves open.
            ("walletpassphrase abc\\", "walletpassphrase(…)"),
            ("help(encryptwallet(abc\\", "help(encryptwallet(…)"),
            ("walletpassphrase(abc getblockcount(", "walletpassphrase(…)"),
        ] {
            assert_eq!(filtered(line).as_deref(), Ok(shown), "{line}");
        }
    }

    #[test]
    fn an_error_does_not_repeat_what_the_line_hides() {
        for line in [
            "importdescriptors abc",
            "walletpassphrase 60 abc",
            "walletpassphrase(getblock(a abc) 60)",
        ] {
            fails(line, "Error: Error parsing JSON: (…)");
        }
        fails("a(getblock(a abc))", "Error: Error parsing JSON: abc");
    }

    #[test]
    fn arguments_are_split_as_a_shell_splits_them() {
        for (line, args) in [
            ("rpcNestedTest", "[]"),
            ("rpcNestedTest ''", r#"[""]"#),
            ("rpcNestedTest \"\"", r#"[""]"#),
            ("rpcNestedTest '' abc", r#"["","abc"]"#),
            ("rpcNestedTest abc '' abc", r#"["abc","","abc"]"#),
            ("rpcNestedTest abc  abc", r#"["abc","abc"]"#),
            ("rpcNestedTest abc\t\tabc", r#"["abc","abc"]"#),
            ("rpcNestedTest(abc )", r#"["abc"]"#),
            ("rpcNestedTest( abc )", r#"["abc"]"#),
            ("rpcNestedTest(   abc   ,   cba )", r#"["abc","cba"]"#),
            // And ours: quotes and escapes.
            (r"rpcNestedTest 'a\b' c\ d", r#"["a\\b","c d"]"#),
            (r#"rpcNestedTest "a\"b\\c\d""#, r#"["a\"b\\c\\d"]"#),
            (r#"rpcNestedTest a"b c"'d e'"#, r#"["ab cd e"]"#),
            ("rpcNestedTest a, ,b", r#"["a","b"]"#),
            ("rpcNestedTest é", r#"["é"]"#),
        ] {
            let mut server = Server::default();
            answer(line, &mut |method, params| server.call(method, params));
            assert_eq!(server.calls, [format!("rpcNestedTest {args}")], "{line}");
        }
    }

    #[test]
    fn what_is_no_command_is_an_error() {
        for line in [
            "getblockchaininfo() .",
            "getblockchaininfo() getblockchaininfo()",
            "rpcNestedTest abc,,abc",
            "rpcNestedTest(abc,,abc)",
            "rpcNestedTest(abc,,)",
            // Undefined in Core.
            "getblockchaininfo() a b",
            "rpcNestedTest a,",
        ] {
            fails(line, "Error: Invalid Syntax");
            assert_eq!(filtered(line), Err("Invalid Syntax".to_owned()), "{line}");
        }
        for line in [
            ")",
            "()",
            "(",
            ",",
            "",
            "getblockchaininfo 'a",
            "getblockchaininfo \"a",
            "getblockchaininfo()[chain",
            "'",
        ] {
            fails(line, "Parse error: unbalanced ' or \"");
            assert_eq!(
                filtered(line),
                Err("Invalid command line".to_owned()),
                "{line}"
            );
        }
        fails("getblockchaininfo(True)", "getblockchaininfo\n (code -1)");
        fails(
            "a(getblockchaininfo(True))",
            "getblockchaininfo\n (code -1)",
        );
        fails("a(getblockchaininfo())", "Method not found (code -32601)");
    }

    // Ours.

    #[test]
    fn a_query_goes_into_objects_by_name_and_into_arrays_by_number() {
        gives("getblock(a)[n][0]", "zero");
        gives("getblock(a)[tx][2]", "null");
        gives("getblock(a)[tx][18446744073709551615]", "null");
        gives("getblock(a)[tx][]", "[\n  \"4a5e\",\n  \"77\"\n]");
        gives("getblock(a)[tx][[1]", "77");
        gives("getblock(a)[nothing]", "null");
        for line in [
            "getblock(a)[tx][x]",
            "getblock(a)[tx][-1]",
            "getblock(a)[tx][+1]",
            "getblock(a)[tx][ 1]",
            "getblock(a)[hash][0]",
            "getblock(a)[nothing][0]",
        ] {
            fails(line, "Error: Invalid result query");
            // Nothing is asked for the filtered line.
            assert_eq!(filtered(line).as_deref(), Ok(line));
        }
    }

    #[test]
    fn an_empty_result_is_no_argument() {
        let mut server = Server::default();
        answer("getblock(empty() 1)", &mut |method, params| {
            server.call(method, params)
        });
        assert_eq!(server.calls, ["empty []", r#"getblock ["1"]"#]);
        gives("empty", "");
    }

    #[test]
    fn an_error_is_shown_as_core_shows_it() {
        fails("bare", r#"{"message":"no code"}"#);
        fails("worded", r#"{"code":"x","message":"no number"}"#);
        fails("offline", "Error: connection lost");
        fails("getblock a x", "Error: Error parsing JSON: x");
    }

    #[test]
    fn a_line_that_ends_in_a_backslash_runs_nothing() {
        // The newline is escaped, so the command never ends (`core:src/qt/rpcconsole.cpp:357-359`, `:373-374`).
        gives("getblockchaininfo\\", "");
    }

    #[test]
    fn help_console_is_answered_here() {
        let Answer::Reply(help) = run("help-console") else {
            panic!("an error")
        };
        assert!(help.starts_with("\nThis console accepts RPC commands"));
        assert!(help.ends_with("getblock(getblockhash(0),1)[tx][0]\n\n"));
    }

    #[test]
    fn no_line_panics() {
        // Every line of up to five of the bytes that mean something, run and not run.
        let bytes = b"a[]()'\"\\, \n";
        let mut line = Vec::new();
        for number in 0..bytes.len().pow(5) {
            line.clear();
            let mut rest = number;
            while rest > 0 {
                line.push(bytes[rest % bytes.len()]);
                rest /= bytes.len();
            }
            let line = String::from_utf8(line.clone()).expect("ASCII");
            let ran = run(&line);
            if filtered(&line).is_err() {
                assert!(matches!(ran, Answer::Error(_)), "{line:?} {ran:?}");
            }
            // And whatever comes after an argument that is hidden, it is not to be seen.
            for before in ["encryptwallet Q", "a(encryptwallet(Q"] {
                let shown = filtered(&format!("{before}{line}")).unwrap_or_default();
                assert!(!shown.contains('Q'), "{before}{line:?} {shown}");
            }
        }
    }
}
