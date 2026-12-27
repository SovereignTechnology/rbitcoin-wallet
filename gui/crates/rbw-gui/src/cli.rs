//! The program's command line (`core:src/qt/bitcoin.cpp:470-560`).
//!
//! Only what this version can do is an option of it. Bitcoin-Qt takes those of `bitcoind` too, because the node is in
//! it; ours come with the mode that starts one.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rbw_args::{
    ArgsError, ArgsManager, ChainType, OptionsCategory, RegisterError, help_requested,
    setup_help_options,
};
use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::{help, own};

/// The name this project's programs go by.
pub(crate) const PRODUCT: &str = "rbitcoin-wallet";

/// The version, as Core writes its own.
pub(crate) const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// What a user pays with, `bitcoin:` in any case.
const PAYMENT: &[u8] = b"bitcoin:";

/// The options that choose the chain, with Core's words (`core:src/chainparamsbase.cpp:15-28`).
const CHAINS: [(&str, &str, u32); 5] = [
    (
        "-chain=<chain>",
        "Use the chain <chain> (default: main). Allowed values: main, test, testnet4, signet, regtest",
        ArgsManager::ALLOW_ANY,
    ),
    (
        "-regtest",
        "Enter regression test mode, which uses a special chain in which blocks can be solved instantly. This is \
         intended for regression testing tools and app development. Equivalent to -chain=regtest.",
        ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
    ),
    (
        "-signet",
        "Use the signet chain. Equivalent to -chain=signet. Note that the network is defined by the \
         -signetchallenge parameter",
        ArgsManager::ALLOW_ANY,
    ),
    (
        "-testnet",
        "Use the testnet3 chain. Equivalent to -chain=test. Support for testnet3 is deprecated and will be removed \
         in an upcoming release. Consider moving to testnet4 now by using -testnet4.",
        ArgsManager::ALLOW_ANY,
    ),
    (
        "-testnet4",
        "Use the testnet4 chain. Equivalent to -chain=testnet4.",
        ArgsManager::ALLOW_ANY,
    ),
];

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// To write this, and nothing else.
    Print(String),
    /// To open the window.
    Run(Options),
}

/// How the window is opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Options {
    /// The data directory of the node that already runs.
    pub(crate) datadir: PathBuf,
    /// The chain, when it is chosen here.
    pub(crate) chain: Option<ChainType>,
    /// Where the node answers, when that is said here.
    pub(crate) connect: Option<String>,
    /// The window is minimized at first.
    pub(crate) minimized: bool,
    /// Something is to be paid.
    pub(crate) pays: bool,
    /// What `-help` would have written.
    pub(crate) help: String,
}

/// Something is wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Wrong {
    /// What the terminal says.
    pub(crate) line: String,
    /// What the window says.
    pub(crate) window: String,
}

impl Wrong {
    fn new(text: impl Into<String>) -> Wrong {
        let line = text.into();
        let window = line.clone();
        Wrong { line, window }
    }
}

/// Reads it. The first of them is the program's name.
pub(crate) fn read(tr: &Tr, argv: impl IntoIterator<Item = OsString>) -> Result<Asked, Wrong> {
    let argv: Vec<Vec<u8>> = argv.into_iter().map(OsStringExt::into_vec).collect();
    let mut args = options().map_err(|error| Wrong::new(error.to_string()))?;
    if let Err(error) = args.parse_parameters(&argv) {
        let line = format!("Error parsing command line arguments: {error}");
        let window = format!("{line}.");
        return Err(Wrong { line, window });
    }
    let pays = loose(argv.get(1..).unwrap_or_default())?;
    let is_set = |name| args.get_bool_arg_or(name, false).unwrap_or_default();
    if is_set("-version") {
        return Ok(Asked::Print(about_text(tr)));
    }
    let wrong = |error: ArgsError| Wrong::new(error.to_string());
    let help = help_text(tr, &args).map_err(wrong)?;
    if help_requested(&args) {
        return Ok(Asked::Print(help));
    }
    let name = |option: &'static str| option.split('=').next().unwrap_or(option);
    let is_chosen = CHAINS
        .iter()
        .any(|(option, ..)| args.is_arg_set(name(option)));
    let chain = args.get_chain_type().map_err(wrong)?;
    let datadir = args.get_path_arg("-rbwgui-attach", Path::new(""));
    let datadir = datadir.map_err(wrong)?;
    if datadir.as_os_str().is_empty() {
        return Err(Wrong::new(
            "This version cannot start a node. Say which one to show with -rbwgui-attach=<datadir>",
        ));
    }
    let connect = args.get_arg("-rbwgui-rpcconnect").map_err(wrong)?;
    let connect = connect.filter(|_| !args.is_arg_negated("-rbwgui-rpcconnect"));
    Ok(Asked::Run(Options {
        datadir,
        chain: is_chosen.then_some(chain),
        connect: connect.map(|connect| String::from_utf8_lossy(&connect).into_owned()),
        minimized: is_set("-min"),
        pays,
        help,
    }))
}

fn options() -> Result<ArgsManager, RegisterError> {
    const ANY: u32 = ArgsManager::ALLOW_ANY;
    let mut args = ArgsManager::new();
    setup_help_options(&mut args)?;
    let version = "Print version and exit";
    args.add_arg("-version", version, ANY, OptionsCategory::Options)?;
    let debug = "Print help message with debugging options and exit";
    args.add_arg("-help-debug", debug, ANY, OptionsCategory::DebugTest)?;
    for (option, help, flags) in CHAINS {
        args.add_arg(option, help, flags, OptionsCategory::Chainparams)?;
    }
    args.add_arg("-min", "Start minimized", ANY, OptionsCategory::Gui)?;
    args.add_arg(
        "-rbwgui-attach=<datadir>",
        "Show the node that already runs with this data directory. Nothing is started, and closing the window does \
         not stop the node.",
        ANY,
        OptionsCategory::Gui,
    )?;
    args.add_arg(
        "-rbwgui-rpcconnect=<ip>:<port>",
        "Where that node answers, an address of this machine (default: from its configuration file)",
        ANY,
        OptionsCategory::Gui,
    )?;
    Ok(args)
}

/// Goes through what is no option (`core:src/qt/bitcoin.cpp:523-551`). True: there is something to pay.
fn loose(argv: &[Vec<u8>]) -> Result<bool, Wrong> {
    let mut pays = false;
    for argument in argv {
        let is_option = argument.starts_with(b"-");
        let start = argument.get(..PAYMENT.len());
        let is_payment = start.is_some_and(|start| start.eq_ignore_ascii_case(PAYMENT));
        pays |= is_payment;
        let shown = String::from_utf8_lossy(argument);
        if pays && is_option {
            return Err(Wrong::new(format!(
                "Options ('{shown}') cannot follow a BIP-21 payment URI"
            )));
        }
        if !is_payment && !is_option {
            return Err(Wrong::new(format!(
                "Command line contains unexpected token '{shown}', see rbw-gui -h for a list of options."
            )));
        }
    }
    Ok(pays)
}

/// `rbitcoin-wallet version v0.0.1`.
pub(crate) fn version_line(tr: &Tr) -> String {
    format!("{PRODUCT} {} {VERSION}", tr.text(&help::VERSION))
}

/// What `-version` writes: the same as the dialog of `&About`.
fn about_text(tr: &Tr) -> String {
    let (notice, licence) = (tr.text(&own::NOTICE), tr.text(&own::LICENCE));
    format!("{}\n\n{notice}\n\n{licence}\n", version_line(tr))
}

/// What `-help` writes, and the dialog of `&Command-line options` shows.
fn help_text(tr: &Tr, args: &ArgsManager) -> Result<String, ArgsError> {
    let options = args.get_help_message()?;
    Ok(format!(
        "{}\n\n\
         The rbw-gui application provides a graphical interface for a node that answers as Bitcoin Core does.\n\n\
         This version shows a node that already runs, and has no wallet windows yet.\n\n\
         You can optionally specify a payment [URI], in e.g. the BIP21 URI format.\n\n\
         Usage: rbw-gui [options] [URI]\n\n\n{options}",
        version_line(tr)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    fn asked(line: &[&str]) -> Result<Asked, Wrong> {
        let argv = ["rbw-gui"].iter().chain(line);
        read(&EN, argv.map(|argument| OsString::from(*argument)))
    }

    fn attached() -> Options {
        Options {
            datadir: "/srv/node".into(),
            chain: None,
            connect: None,
            minimized: false,
            pays: false,
            help: printed(&["-help"]),
        }
    }

    /// What is written when that is all it is to do.
    fn printed(line: &[&str]) -> String {
        match asked(line) {
            Ok(Asked::Print(text)) => text,
            other => panic!("{other:?}"),
        }
    }

    fn wrong(line: &[&str]) -> Wrong {
        asked(line).expect_err("a mistake")
    }

    #[test]
    fn the_window_opens_as_it_was_asked_to() {
        assert_eq!(
            asked(&["-rbwgui-attach=/srv/node"]),
            Ok(Asked::Run(attached()))
        );
        assert_eq!(
            asked(&[
                "-rbwgui-attach=/srv/node",
                "-regtest",
                "-min",
                "-rbwgui-rpcconnect=127.0.0.1:18500",
                "BitCoin:?amount=1",
            ]),
            Ok(Asked::Run(Options {
                chain: Some(ChainType::Regtest),
                connect: Some("127.0.0.1:18500".to_owned()),
                minimized: true,
                pays: true,
                ..attached()
            }))
        );
        // The configuration does not choose the chain when the command line says which one it is.
        let main = asked(&["-rbwgui-attach=/srv/node", "-chain=main"]);
        let chain = Some(ChainType::Main);
        assert_eq!(
            main,
            Ok(Asked::Run(Options {
                chain,
                ..attached()
            }))
        );
    }

    #[test]
    fn without_a_node_to_show_it_says_so() {
        for line in [
            &[][..],
            &["-min"],
            &["-rbwgui-attach="],
            &["-norbwgui-attach"],
        ] {
            assert!(
                wrong(line).line.contains("-rbwgui-attach=<datadir>"),
                "{line:?}"
            );
        }
    }

    #[test]
    fn mistakes_are_said_as_qt_says_them() {
        let unknown = wrong(&["-server"]);
        assert_eq!(
            unknown.line,
            "Error parsing command line arguments: Invalid parameter -server"
        );
        assert_eq!(unknown.window, format!("{}.", unknown.line));
        assert_eq!(
            wrong(&["-min", "file"]).line,
            "Command line contains unexpected token 'file', see rbw-gui -h for a list of options."
        );
        assert_eq!(
            wrong(&["bitcoin:?amount=1", "-min"]).line,
            "Options ('-min') cannot follow a BIP-21 payment URI"
        );
        // It is so too when the user only wants to read the options.
        assert_eq!(wrong(&["-help", "file"]).window, wrong(&["file"]).window);
        let two = wrong(&["-regtest", "-signet", "-rbwgui-attach=/srv/node"]).line;
        assert!(two.contains("-regtest") && two.contains("-signet"), "{two}");
    }

    #[test]
    fn help_and_version_say_what_the_program_is() {
        let help = printed(&["-?"]);
        assert_eq!(help, printed(&["-h"]));
        for text in [
            "Usage: rbw-gui [options] [URI]\n",
            "\n  -rbwgui-attach=<datadir>\n",
            "\n  -min\n       Start minimized\n",
            "\n  -signet\n",
        ] {
            assert!(help.contains(text), "{text:?} in {help}");
        }
        // As Core's, it lists this one only for who asks for everything.
        let regtest = "\n  -regtest\n";
        assert!(!help.contains(regtest) && printed(&["-help-debug"]).contains(regtest));

        let version = printed(&["-version"]);
        assert!(
            version.starts_with("rbitcoin-wallet version v"),
            "{version}"
        );
        assert!(version.contains("do not use it with real funds"));
        assert_eq!(version, printed(&["-help", "-version"]));
    }
}
