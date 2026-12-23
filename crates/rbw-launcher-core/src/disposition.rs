//! The disposition engine: what the parsed arguments mean on this node (`spec/07-launcher.md` section 3).
//!
//! Pure functions over an [`ArgsManager`], to be called after parameter interaction (LA-026). For every
//! option that is set to something other than Core's default they give a refusal (LA-041), a warning for
//! `debug.log` (accepted-no-effect, decision D9), a node conf line (the mappings that are plain data) or
//! the owner that emulates it. A mapping that is a function ([`Conversion::Function`]; the module
//! `mappings`) is asked at every start, set or not, and gives Core's own error for a bad value (LA-043),
//! a refusal, or its conf lines and what is to be asked of the node once it serves (LA-057).
//!
//! No text built here holds the value of a `SENSITIVE` option (LA-027).

use std::fmt;

use rbw_args::{ArgsError, ArgsManager, ChainType};

use crate::mappings::{self, Ctx};
use crate::options::{Conversion, CoreDefault, Disposition, OptionRow, Owner, option_table};
use crate::order::CoreStep;

/// One line for the node's conf file: `key=value`.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeConf {
    /// The rbitcoin-node conf key.
    pub key: &'static str,
    /// The value, as bytes: it can come from a configuration file (LA-061 checks it before it is written).
    pub value: Vec<u8>,
    /// Whether the value is that of a `SENSITIVE` option. It then goes into the generated conf file and
    /// nowhere else (LA-027).
    pub sensitive: bool,
}

impl fmt::Debug for NodeConf {
    /// Never prints a sensitive value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.sensitive {
            "****".into()
        } else {
            String::from_utf8_lossy(&self.value)
        };
        write!(f, "{}={value}", self.key)
    }
}

/// What the edge asks of the node when that starts to serve: what an option says and the node's conf file has no key
/// for, or none that says all of it (LA-057).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartCall {
    /// `setmocktime`: the time for the clocks of the node.
    SetMockTime(u64),
    /// `addnode` with `add`: a peer that the node is to keep a connection to beside its others.
    AddNode(String),
}

/// What one option, set to something other than Core's default, leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The start stops: `Error: ` and this text, exit status 1 (LA-041, LA-008). The text is ours: the
    /// node cannot do what the option asks.
    Refused(Vec<u8>),
    /// The start stops in the same way with a text that is Core's own: the value is one Core itself
    /// rejects (LA-043), at that place of its start. No build may accept it.
    Invalid(CoreStep, Vec<u8>),
    /// A warning Core itself gives (`InitWarning`, `core:src/node/interface_ui.cpp:33`): logged and
    /// printed on standard error as `Warning: ` and this text.
    CoreWarning(CoreStep, Vec<u8>),
    /// A warning line of ours for `debug.log` (accepted-no-effect; decision D9: never stderr).
    Warning(Vec<u8>),
    /// A line of ours for `debug.log` that warns of nothing: what this start does beside what its options say, or
    /// where a default of Core's does not hold in full (decision D12).
    Note(Vec<u8>),
    /// A line of the node's conf file.
    NodeConf(NodeConf),
    /// A call to the node once it serves.
    StartCall(StartCall),
    /// The owner process produces Core's behaviour; a later step hands it the value.
    Emulated(Owner),
}

/// A verdict with the option it is about: one line of what [`evaluate`] finds (`spec/07-launcher.md`
/// section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The option's row.
    pub option: &'static OptionRow,
    /// What it leads to.
    pub verdict: Verdict,
}

/// The node's name for a chain, the value of its `network` key: `mainnet`, `testnet`, `testnet4`, `signet`,
/// `regtest` (`spec/07-launcher.md` section 3.5, the `-chain` row).
pub fn node_network_name(chain: ChainType) -> &'static str {
    match chain {
        ChainType::Main => "mainnet",
        ChainType::Testnet => "testnet",
        ChainType::Testnet4 => "testnet4",
        ChainType::Signet => "signet",
        ChainType::Regtest => "regtest",
    }
}

/// The mapped options whose conversion is a function that does not exist: none, as a test proves. Such
/// an option would be refused whenever it is set.
pub fn pending_mappings() -> impl Iterator<Item = &'static OptionRow> {
    let missing = |row: &&OptionRow| {
        row.mapping.is_some_and(|mapping| {
            mapping.conversion == Conversion::Function && !mappings::has_function(mapping.id)
        })
    };
    option_table().iter().filter(missing)
}

fn bool_text(value: bool) -> Vec<u8> {
    if value { b"1".to_vec() } else { b"0".to_vec() }
}

/// The option's value as text if it is set to something other than Core's default, `None` if it is unset
/// or at the default (LA-041: an option at Core's default is never refused). The comparison is the one
/// Core's own getter for that type makes, so `-par=0`, `-nopar` and no `-par` at all are the same. An error
/// is the one that getter throws for a `settings.json` value of the wrong type.
fn non_default(row: &OptionRow, args: &ArgsManager) -> Result<Option<Vec<u8>>, ArgsError> {
    let name = row.name;
    if !args.is_arg_set(name) {
        return Ok(None);
    }
    let given = || -> Result<Vec<u8>, ArgsError> { Ok(args.get_arg(name)?.unwrap_or_default()) };
    Ok(match row.default {
        CoreDefault::Bool(default) => {
            let value = args.get_bool_arg_or(name, default)?;
            (value != default).then(|| bool_text(value))
        }
        CoreDefault::Int(default) => {
            if args.get_int_arg_or(name, default)? == default {
                None
            } else {
                Some(given()?)
            }
        }
        CoreDefault::Str(default) => Some(given()?).filter(|value| value != default.as_bytes()),
        CoreDefault::Varies => Some(given()?),
        // A value that is no amount is not the default; Core's own check of it is LA-043's.
        CoreDefault::Amount(default) => {
            Some(given()?).filter(|value| mappings::parse_money(value) != Some(default))
        }
        // A negation gives Core the empty list it has anyway. Where it means more than that
        // (`-noconnect` is not `-connect` left out), the option's mapping is a function.
        CoreDefault::Unset if args.is_arg_negated(name) => None,
        CoreDefault::Unset => Some(given()?),
    })
}

/// `-name=value`, the value of a `SENSITIVE` option replaced by `****` (LA-027).
fn shown(row: &OptionRow, value: &[u8]) -> Vec<u8> {
    let value: &[u8] = if row.is_sensitive() { b"****" } else { value };
    [row.name.as_bytes(), b"=", value].concat()
}

fn refusal(row: &OptionRow, value: &[u8], reason: &str) -> Verdict {
    let mut text = shown(row, value);
    text.extend_from_slice(b" is not supported with rbitcoin-node: ");
    text.extend_from_slice(reason.as_bytes());
    Verdict::Refused(text)
}

/// The warning of an accepted-no-effect option: `-<name>=<value> has no effect with rbitcoin-node`, and
/// the row's reason if it has one (LA-041).
fn no_effect(row: &OptionRow, value: &[u8]) -> Verdict {
    let mut text = shown(row, value);
    text.extend_from_slice(b" has no effect with rbitcoin-node");
    if !row.reason.is_empty() {
        text.extend_from_slice(b": ");
        text.extend_from_slice(row.reason.as_bytes());
    }
    Verdict::Warning(text)
}

/// Core's own error for an option that it does not take on mainnet, before the node would have a say.
fn mainnet_error(row: &OptionRow, args: &ArgsManager) -> Result<Option<Verdict>, ArgsError> {
    let (step, text) = match row.name {
        "-vbparams" if args.is_arg_set(row.name) => (
            CoreStep::Mainnet,
            "The -vbparams option may not be used on mainnet.",
        ),
        "-acceptnonstdtxn" if args.get_bool_arg_or(row.name, false)? => (
            CoreStep::AcceptNonStdTxn,
            "acceptnonstdtxn is not currently supported for main chain",
        ),
        _ => return Ok(None),
    };
    Ok(Some(Verdict::Invalid(step, text.as_bytes().to_vec())))
}

/// What one option leads to: nothing while it is unset or at Core's default, else its verdicts (a mapped
/// row can give several conf lines, and a warning beside them). A mapping that is a function decides for
/// itself, set or not.
pub fn evaluate_option(
    row: &'static OptionRow,
    args: &ArgsManager,
    chain: ChainType,
) -> Result<Vec<Verdict>, ArgsError> {
    if row.disposition == Disposition::Emulated {
        let set = args.is_arg_set(row.name);
        return Ok(set
            .then_some(Verdict::Emulated(row.owner))
            .into_iter()
            .collect());
    }
    if let Some(mapping) = row.mapping
        && mapping.conversion == Conversion::Function
    {
        let ctx = Ctx {
            args,
            chain,
            row,
            conformance: false,
        };
        return mappings::run(mapping.id, &ctx).unwrap_or_else(|| {
            let reason = format!("the mapping \"{}\" has no function", mapping.id);
            Ok(vec![refusal(row, b"", &reason)])
        });
    }
    if chain == ChainType::Main
        && let Some(error) = mainnet_error(row, args)?
    {
        return Ok(vec![error]);
    }
    if let (Some(node_does), CoreDefault::Bool(default)) = (row.node_does, row.default) {
        // The node acts as `node_does` whatever is asked: only the other value, given explicitly, is
        // without effect.
        let value = args.get_bool_arg_or(row.name, default)?;
        if !args.is_arg_set(row.name) || value == node_does {
            return Ok(Vec::new());
        }
        return Ok(vec![no_effect(row, &bool_text(value))]);
    }
    let Some(value) = non_default(row, args)? else {
        return Ok(Vec::new());
    };
    if let (Some(followed), CoreDefault::Bool(default)) = (row.node_follows, row.default) {
        // The node does what `followed` says: where that is what this option asks, it has its effect.
        let followed_default = option_table()
            .iter()
            .find(|other| other.name == followed)
            .and_then(|other| match other.default {
                CoreDefault::Bool(default) => Some(default),
                _ => None,
            });
        let followed_value = |default| match followed {
            // `-signetseednode` turns the node's own seeds off too.
            "-dnsseed" => mappings::has_seeds(args, chain),
            _ => args.get_bool_arg_or(followed, default),
        };
        if let Some(followed_default) = followed_default
            && followed_value(followed_default)? == args.get_bool_arg_or(row.name, default)?
        {
            return Ok(Vec::new());
        }
    }
    let conf = |key: &'static str, value: Vec<u8>| {
        Verdict::NodeConf(NodeConf {
            key,
            value,
            sensitive: row.is_sensitive(),
        })
    };
    let mut verdicts = Vec::new();
    match (row.disposition, row.mapping) {
        (Disposition::Refused, _) => verdicts.push(refusal(row, &value, row.reason)),
        (Disposition::AcceptedNoEffect, _) if row.silent => {}
        (Disposition::AcceptedNoEffect, _) => verdicts.push(no_effect(row, &value)),
        (_, None) => {}
        (_, Some(mapping)) => match mapping.conversion {
            // Asked above.
            Conversion::Function => {}
            Conversion::Bool | Conversion::NotBool => {
                let set = args.get_bool_arg_or(row.name, false)?;
                let node = set != (mapping.conversion == Conversion::NotBool);
                verdicts.push(conf(mapping.node_key, bool_text(node)));
            }
            Conversion::Int => {
                let number = args.get_int_arg_or(row.name, 0)?;
                verdicts.push(conf(mapping.node_key, number.to_string().into_bytes()));
            }
            Conversion::Str => {
                for each in args.get_args(row.name)? {
                    verdicts.push(conf(mapping.node_key, each));
                }
            }
            Conversion::Chain => {
                let network = node_network_name(chain).as_bytes().to_vec();
                verdicts.push(conf(mapping.node_key, network));
            }
        },
    }
    if !row.warning.is_empty() && !verdicts.is_empty() {
        let mut text = shown(row, &value);
        text.extend_from_slice(b": ");
        text.extend_from_slice(row.warning.as_bytes());
        verdicts.push(Verdict::Warning(text));
    }
    Ok(verdicts)
}

/// What a build does with one option instead of the product's verdicts, or `None` to keep those: the
/// seam for the differences of conformance mode ([`Hooks::conformance_verdicts`];
/// `spec/07-launcher.md` section 8).
///
/// [`Hooks::conformance_verdicts`]: crate::Hooks::conformance_verdicts
pub type Overrides<'a> = &'a dyn Fn(&'static OptionRow, &[Verdict]) -> Option<Vec<Verdict>>;

/// The findings for every option of the table, in the table's order, as the product has them. `chain` is
/// the chain that `init_config_dirs` selected; `args` have been through parameter interaction (LA-026).
/// The caller stops at the first [`Verdict::Invalid`] by its [`CoreStep`], and without one at the first
/// [`Verdict::Refused`], before any child process is started (LA-041), and logs the warnings and the notes.
pub fn evaluate(args: &ArgsManager, chain: ChainType) -> Result<Vec<Finding>, ArgsError> {
    evaluate_with(args, chain, &|_, _| None)
}

/// Core's defaults that do not hold with this node on this chain, one line for `debug.log` each (decision D12). An
/// option that was given, or that parameter interaction has set, is not among them: [`evaluate`] answers for it.
pub(crate) fn defaults_not_applied(
    args: &ArgsManager,
    chain: ChainType,
) -> impl Iterator<Item = &'static str> {
    let scripts = mappings::checks_more_scripts(args, chain).then_some((
        "-assumevalid",
        "Bitcoin Core's default -assumevalid is not applied on this chain: rbitcoin-node checks the scripts of every block",
    ));
    [
        (
            "-txindex",
            "Bitcoin Core's default -txindex=0 does not hold: rbitcoin-node finds every transaction by its txid",
        ),
        (
            "-natpmp",
            "Bitcoin Core's default -natpmp=1 is not applied: rbitcoin-node asks no router to forward its port",
        ),
        (
            "-listenonion",
            "Bitcoin Core's default -listenonion=1 is not applied: rbitcoin-node makes an onion service when -listenonion=1 is given",
        ),
        (
            "-acceptnonstdtxn",
            "Bitcoin Core's default -acceptnonstdtxn=0 does not hold: rbitcoin-node takes and relays transactions that Bitcoin Core calls nonstandard",
        ),
    ]
    .into_iter()
    .chain(scripts)
    .filter(|(option, _)| !args.is_arg_set(option))
    .map(|(_, line)| line)
}

/// [`evaluate`], with each option's verdicts shown to `overrides` first.
pub fn evaluate_with(
    args: &ArgsManager,
    chain: ChainType,
    overrides: Overrides<'_>,
) -> Result<Vec<Finding>, ArgsError> {
    let mut findings = Vec::new();
    for option in option_table() {
        let product = evaluate_option(option, args, chain)?;
        let verdicts = overrides(option, &product).unwrap_or(product);
        for verdict in verdicts {
            findings.push(Finding { option, verdict });
        }
    }
    Ok(findings)
}
