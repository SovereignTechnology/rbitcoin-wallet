//! The disposition engine: what the parsed arguments mean on this node (`spec/07-launcher.md` section 3).
//!
//! Pure functions over an [`ArgsManager`]. For every option that is set to something other than Core's
//! default they give a refusal (LA-041), a warning for `debug.log` (accepted-no-effect, decision D9), a
//! node conf line (the mappings that are plain data) or the owner that emulates it. Mappings that need
//! Core's value check or a real conversion ([`Conversion::Later`]) are step S22 of `docs/m0-plan.md`; until
//! then an explicit value of such an option is refused as not yet supported.
//!
//! No text built here holds the value of a `SENSITIVE` option (LA-027).

use std::fmt;

use rbw_args::{ArgsError, ArgsManager, ChainType};

use crate::options::{Conversion, CoreDefault, Disposition, OptionRow, Owner, option_table};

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

/// What one option, set to something other than Core's default, leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The start stops: `Error: ` and this text, exit status 1 (LA-041, LA-008).
    Refused(Vec<u8>),
    /// A warning line for `debug.log` (accepted-no-effect; decision D9: never stderr).
    Warning(Vec<u8>),
    /// A line of the node's conf file.
    NodeConf(NodeConf),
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

/// The mapped options whose conversion no function implements yet: what step S22 has left.
pub fn pending_mappings() -> impl Iterator<Item = &'static OptionRow> {
    option_table().iter().filter(|row| is_later(row))
}

fn is_later(row: &OptionRow) -> bool {
    row.mapping
        .is_some_and(|mapping| mapping.conversion == Conversion::Later)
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
        // A negation gives Core the empty list it has anyway. Where a mapping function still has to
        // decide, it is not for this step to say that (`-noconnect` is not `-connect` left out).
        CoreDefault::Unset if args.is_arg_negated(name) && !is_later(row) => None,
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

/// What one option leads to: nothing while it is unset or at Core's default, else its verdicts (a mapped
/// row can give several conf lines, and a warning beside them).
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
    let Some(value) = non_default(row, args)? else {
        return Ok(Vec::new());
    };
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
        (Disposition::AcceptedNoEffect, _) => {
            let mut text = shown(row, &value);
            text.extend_from_slice(b" has no effect with rbitcoin-node");
            if !row.reason.is_empty() {
                text.extend_from_slice(b": ");
                text.extend_from_slice(row.reason.as_bytes());
            }
            verdicts.push(Verdict::Warning(text));
        }
        (_, None) => {}
        (_, Some(mapping)) => match mapping.conversion {
            Conversion::Later => {
                let reason = format!(
                    "not yet supported (the mapping \"{}\" is not built yet)",
                    mapping.id
                );
                verdicts.push(refusal(row, &value, &reason));
            }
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

/// The findings for every option of the table, in the table's order. `chain` is the chain that
/// `init_config_dirs` selected. The caller stops at the first [`Verdict::Refused`], before any child
/// process is started (LA-041), and logs the warnings.
pub fn evaluate(args: &ArgsManager, chain: ChainType) -> Result<Vec<Finding>, ArgsError> {
    let mut findings = Vec::new();
    for option in option_table() {
        for verdict in evaluate_option(option, args, chain)? {
            findings.push(Finding { option, verdict });
        }
    }
    Ok(findings)
}
