//! The help text: `GetHelpMessage` and the functions around it (`core:src/common/args.cpp:720` to `:857`).

use rbw_coreutil::format_paragraph;

use crate::args::{ArgsManager, OptionsCategory, RegisterError};
use crate::error::ArgsError;

/// The heading the help prints for a category, if it prints one.
///
/// The `switch` of `GetHelpMessage` (`core:src/common/args.cpp:739`).
fn group_heading(category: OptionsCategory, show_debug: bool) -> Option<&'static str> {
    match category {
        OptionsCategory::Options => Some("Options:"),
        OptionsCategory::Connection => Some("Connection options:"),
        OptionsCategory::Zmq => Some("ZeroMQ notification options:"),
        OptionsCategory::DebugTest => Some("Debugging/Testing options:"),
        OptionsCategory::NodeRelay => Some("Node relay options:"),
        OptionsCategory::BlockCreation => Some("Block creation options:"),
        OptionsCategory::Rpc => Some("RPC server options:"),
        OptionsCategory::Ipc => Some("IPC interprocess connection options:"),
        OptionsCategory::Wallet => Some("Wallet options:"),
        OptionsCategory::WalletDebugTest => {
            show_debug.then_some("Wallet debugging/testing options:")
        }
        OptionsCategory::Chainparams => Some("Chain selection options:"),
        OptionsCategory::Gui => Some("UI Options:"),
        OptionsCategory::Commands => Some("Commands:"),
        OptionsCategory::RegisterCommands => Some("Register Commands:"),
        OptionsCategory::CliCommands => Some("CLI Commands:"),
        OptionsCategory::CommandOptions | OptionsCategory::Hidden => None,
    }
}

impl ArgsManager {
    /// The option part of the `-help` output: per category in Core's category order a heading and its
    /// options by name, `DEBUG_ONLY` ones only when `-help-debug` is set. A command is followed by the
    /// command options registered for it. Hidden options are not listed.
    ///
    /// Port of `GetHelpMessage` (`core:src/common/args.cpp:720`). The only error is the one `GetBoolArg`
    /// throws for a `-help-debug` that `settings.json` set to a number, an array or an object.
    pub fn get_help_message(&self) -> Result<String, ArgsError> {
        let show_debug = self.get_bool_arg_or("-help-debug", false)?;
        let shown = |flags: u32| show_debug || flags & Self::DEBUG_ONLY == 0;
        let command_options = self.available_args.get(&OptionsCategory::CommandOptions);

        let mut usage = String::new();
        for (category, category_args) in &self.available_args {
            if let Some(heading) = group_heading(*category, show_debug) {
                usage.push_str(&help_message_group(heading));
            }
            if *category == OptionsCategory::CommandOptions {
                continue;
            }
            // When we get to the hidden options, stop
            if *category == OptionsCategory::Hidden {
                break;
            }
            for (arg_name, arg_info) in category_args {
                if !shown(arg_info.flags) {
                    continue;
                }
                usage.push_str(&help_message_opt(
                    arg_name,
                    &arg_info.help_param,
                    &arg_info.help_text,
                    false,
                ));
                if *category != OptionsCategory::Commands {
                    continue;
                }
                let (Some(select), Some(command_options)) =
                    (self.command_args.get(arg_name), command_options)
                else {
                    continue;
                };
                for (name, info) in command_options {
                    if shown(info.flags) && select.contains(name) {
                        usage.push_str(&help_message_opt(
                            name,
                            &info.help_param,
                            &info.help_text,
                            true,
                        ));
                    }
                }
            }
        }
        Ok(usage)
    }
}

/// Whether help has been requested: one of `-?`, `-h`, `-help` and `-help-debug` is set, negated or not.
///
/// Port of `HelpRequested` (`core:src/common/args.cpp:812`).
pub fn help_requested(args: &ArgsManager) -> bool {
    args.is_arg_set("-?")
        || args.is_arg_set("-h")
        || args.is_arg_set("-help")
        || args.is_arg_set("-help-debug")
}

/// Registers `-help` and its hidden spellings `-h` and `-?`.
///
/// Port of `SetupHelpOptions` (`core:src/common/args.cpp:817`).
pub fn setup_help_options(args: &mut ArgsManager) -> Result<(), RegisterError> {
    args.add_arg(
        "-help",
        "Print this help message and exit (also -h or -?)",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    )?;
    args.add_hidden_args(&["-h", "-?"])
}

/// A group heading of the help text: the message and an empty line.
///
/// Port of `HelpMessageGroup` (`core:src/common/args.cpp:823`).
pub fn help_message_group(message: &str) -> String {
    format!("{message}\n\n")
}

/// One option of the help text: the option and its parameter indented by 2, then the description indented
/// by 7 and wrapped at column 79, then an empty line. A sub-option (`subopt`) is indented by 7 and 12.
///
/// Port of `HelpMessageOpt` (`core:src/common/args.cpp:827`).
pub fn help_message_opt(option: &str, help_param: &str, message: &str, subopt: bool) -> String {
    const SCREEN_WIDTH: usize = 79;
    // A sub-option sits at the message indent of an option, and its message as much further in.
    let (opt_indent, msg_indent): (usize, usize) = if subopt { (7, 12) } else { (2, 7) };
    let msg_width = SCREEN_WIDTH.saturating_sub(msg_indent);
    format!(
        "{:opt_indent$}{option}{help_param}\n{:msg_indent$}{}\n\n",
        "",
        "",
        format_paragraph(message, msg_width, msg_indent),
    )
}

/// Whether `test_option` is one of the values of `-test`.
///
/// Port of `HasTestOption` (`core:src/common/args.cpp:851`). The error is the one `GetArgs` throws.
pub fn has_test_option(args: &ArgsManager, test_option: &str) -> Result<bool, ArgsError> {
    Ok(args
        .get_args("-test")?
        .iter()
        .any(|option| option == test_option.as_bytes()))
}
