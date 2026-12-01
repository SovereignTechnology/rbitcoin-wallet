//! Public keys, multisig scripts and descriptors in arguments.

use rbw_coreutil::{is_hex, try_parse_hex};
use rbw_descriptor::{FlatSigningProvider, OutputType, ParseError, ScriptId, parse};
use rbw_json::Value;
use rbw_keys::destination::script_for_destination;
use rbw_keys::script::{MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_ELEMENT_SIZE};
use rbw_keys::solver::script_for_multisig;
use rbw_keys::{AddressParams, Destination, PubKey, Script};
use rbw_rpc_model::{RpcError, RpcErrorCode};

use crate::args::{get_error, type_error};

/// How many positions of a descriptor one call may name (`core:src/rpc/util.cpp:1338`).
const RANGE_MAX: i64 = 1_000_000;

/// The last position `EvalDescriptorStringOrObject` looks at when no range is given (`core:src/rpc/util.cpp:1347`).
const DEFAULT_RANGE_END: i64 = 1000;

fn invalid_parameter(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

fn invalid_address_or_key(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

/// What a descriptor that does not parse is answered with: its text is for the caller that sent the descriptor.
pub fn descriptor_error(error: &ParseError) -> RpcError {
    invalid_address_or_key(error.message())
}

/// `HexToPubKey` (`core:src/rpc/util.cpp:224-237`).
pub fn hex_to_pub_key(text: &str) -> Result<PubKey, RpcError> {
    let wrong = |what: &str| Err(invalid_address_or_key(&format!("Pubkey \"{text}\" {what}")));
    let Some(bytes) = Some(text)
        .filter(|text| is_hex(text))
        .and_then(try_parse_hex)
    else {
        return wrong("must be a hex string");
    };
    if text.len() != 66 && text.len() != 130 {
        return wrong("must have a length of either 33 or 65 bytes");
    }
    let key = PubKey::from_slice(&bytes);
    if key.is_fully_valid() {
        Ok(key)
    } else {
        wrong("must be cryptographically valid.")
    }
}

/// `AddAndGetDestinationForScript` (`core:src/outputtype.cpp:54-78`). `None` where Core asserts: no script has an address
/// of the kinds that are left.
fn add_and_get_destination_for_script(
    keystore: &mut FlatSigningProvider,
    script: &Script,
    kind: OutputType,
) -> Option<Destination> {
    let mut add = |script: &Script| {
        keystore
            .scripts
            .entry(ScriptId::of(script))
            .or_insert_with(|| script.clone());
    };
    add(script);
    match kind {
        OutputType::Legacy => Some(Destination::script_hash(script)),
        OutputType::P2shSegwit | OutputType::Bech32 => {
            let witness = Destination::witness_v0_script_hash(script);
            let program = script_for_destination(&witness);
            // So that P2WSH and P2SH-P2WSH outputs are recognized.
            add(&program);
            Some(if kind == OutputType::Bech32 {
                witness
            } else {
                Destination::script_hash(&program)
            })
        }
        OutputType::Bech32m | OutputType::Unknown => None,
    }
}

/// `AddAndGetMultisigDestination` (`core:src/rpc/util.cpp:240-273`): the address of a multisig, and its script, which is
/// added to the keystore. With an uncompressed key the address is a legacy one whatever was asked for.
pub fn add_and_get_multisig_destination(
    required: i32,
    keys: &[PubKey],
    kind: OutputType,
    keystore: &mut FlatSigningProvider,
) -> Result<(Destination, Script), RpcError> {
    if required < 1 {
        return Err(invalid_parameter(
            "a multisignature address must require at least one key to redeem",
        ));
    }
    let count = i32::try_from(keys.len()).unwrap_or(i32::MAX);
    if count < required {
        return Err(invalid_parameter(&format!(
            "not enough keys supplied (got {} keys, but need at least {required} to redeem)",
            keys.len()
        )));
    }
    if count > MAX_PUBKEYS_PER_MULTISIG {
        return Err(invalid_parameter(&format!(
            "Number of keys involved in the multisignature address creation > {MAX_PUBKEYS_PER_MULTISIG}\nReduce the number"
        )));
    }
    let script = script_for_multisig(required, keys);
    let kind = if keys.iter().all(PubKey::is_compressed) {
        kind
    } else {
        OutputType::Legacy
    };
    let size = script.as_bytes().len();
    if kind == OutputType::Legacy && size > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(invalid_parameter(&format!(
            "redeemScript exceeds size limit: {size} > {MAX_SCRIPT_ELEMENT_SIZE}"
        )));
    }
    let destination = add_and_get_destination_for_script(keystore, &script, kind)
        .ok_or_else(|| RpcError::new(RpcErrorCode::InternalError, "no such multisig address"))?;
    Ok((destination, script))
}

/// `ParseRange` (`core:src/rpc/util.cpp:1314-1326`).
fn parse_range(value: &Value) -> Result<(i64, i64), RpcError> {
    let number = |value: &Value| value.get_int::<i64>().map_err(get_error);
    if value.is_num() {
        return Ok((0, number(value)?));
    }
    let (low, high) = (value.at(0), value.at(1));
    if value.is_array() && value.len() == 2 && low.is_num() && high.is_num() {
        let (low, high) = (number(low)?, number(high)?);
        if low > high {
            return Err(invalid_parameter(
                "Range specified as [begin,end] must not have begin after end",
            ));
        }
        return Ok((low, high));
    }
    Err(invalid_parameter(
        "Range must be specified as end or as [begin,end]",
    ))
}

/// `ParseDescriptorRange` (`core:src/rpc/util.cpp:1328-1342`): the first and the last position, both in it.
pub fn parse_descriptor_range(value: &Value) -> Result<(u32, u32), RpcError> {
    let (low, high) = parse_range(value)?;
    if low < 0 {
        return Err(invalid_parameter("Range should be greater or equal than 0"));
    }
    if high >> 31 != 0 {
        return Err(invalid_parameter("End of range is too high"));
    }
    if high >= low.saturating_add(RANGE_MAX) {
        return Err(invalid_parameter("Range is too large"));
    }
    // What fits 31 bits fits; `low` is not above `high`, or `high` alone was given and `low` is 0.
    let position = |value: i64| {
        u32::try_from(value).map_err(|_| invalid_parameter("End of range is too high"))
    };
    Ok((position(low)?, position(high)?))
}

/// `EvalDescriptorStringOrObject` (`core:src/rpc/util.cpp:1344-1382`): the scripts of a descriptor given as a string or as an
/// object with a range. What is known about them goes into `provider`, with `expand_private` their private keys too.
pub fn eval_descriptor_string_or_object(
    object: &Value,
    provider: &mut FlatSigningProvider,
    expand_private: bool,
    params: &'static AddressParams,
) -> Result<Vec<Script>, RpcError> {
    let mut range = parse_descriptor_range(&Value::int(DEFAULT_RANGE_END))?;
    let text = if object.is_str() {
        object.get_str().map_err(get_error)?
    } else if object.is_object() {
        let text = object.find_value("desc");
        if text.is_null() {
            return Err(invalid_parameter(
                "Descriptor needs to be provided in scan object",
            ));
        }
        let text = text.get_str().map_err(get_error)?;
        let given = object.find_value("range");
        if !given.is_null() {
            range = parse_descriptor_range(given)?;
        }
        text
    } else {
        return Err(invalid_parameter(
            "Scan object needs to be either a string or an object",
        ));
    };
    let descriptors = parse(text, params, provider, false).map_err(|e| descriptor_error(&e))?;
    if !descriptors.first().is_some_and(|first| first.is_range()) {
        range = (0, 0);
    }
    let mut scripts = Vec::new();
    let mut known = FlatSigningProvider::new();
    for position in range.0..=range.1 {
        for descriptor in &descriptors {
            let mut expanded = descriptor
                .expand(position, &*provider, &mut known, None)
                .ok_or_else(|| {
                    invalid_address_or_key(&format!(
                        "Cannot derive script without private keys: '{text}'"
                    ))
                })?;
            if expand_private {
                descriptor.expand_private(position, &*provider, &mut known);
            }
            scripts.append(&mut expanded);
        }
    }
    known.merge(std::mem::take(provider));
    *provider = known;
    Ok(scripts)
}

/// `ParseOutputType` of a string argument that has a default.
pub fn parse_output_type(value: &Value, default: OutputType) -> Result<OutputType, RpcError> {
    if value.is_null() {
        return Ok(default);
    }
    let name = value.get_str_bytes().map_err(type_error)?;
    std::str::from_utf8(name)
        .ok()
        .and_then(OutputType::from_name)
        .ok_or_else(|| {
            let mut message = b"Unknown address type '".to_vec();
            message.extend_from_slice(name);
            message.push(b'\'');
            RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rbw_keys::params::REGTEST;

    use super::*;

    fn message(error: RpcError) -> String {
        String::from_utf8(error.message).unwrap()
    }

    #[test]
    fn ranges() {
        let range =
            |text: &str| parse_descriptor_range(&Value::read(text).unwrap()).map_err(message);
        assert_eq!(range("0"), Ok((0, 0)));
        assert_eq!(range("7"), Ok((0, 7)));
        assert_eq!(range("[3,3]"), Ok((3, 3)));
        assert_eq!(
            range("[2147483647,2147483647]"),
            Ok((i32::MAX as u32, i32::MAX as u32))
        );
        assert_eq!(range("[1,1000000]"), Ok((1, 1_000_000)));
        assert_eq!(range("999999"), Ok((0, 999_999)));
        for (text, expected) in [
            ("1000000", "Range is too large"),
            ("[1,1000001]", "Range is too large"),
            ("2147483648", "End of range is too high"),
            // A negative end alone is not below the beginning for `ParseRange`, and its sign bits are the high ones.
            ("-1", "End of range is too high"),
            ("[-1,0]", "Range should be greater or equal than 0"),
            (
                "[2,1]",
                "Range specified as [begin,end] must not have begin after end",
            ),
            ("[1]", "Range must be specified as end or as [begin,end]"),
            (
                "[1,2,3]",
                "Range must be specified as end or as [begin,end]",
            ),
            (
                "[1,\"2\"]",
                "Range must be specified as end or as [begin,end]",
            ),
            ("\"1\"", "Range must be specified as end or as [begin,end]"),
            ("{}", "Range must be specified as end or as [begin,end]"),
            ("1.5", "JSON integer out of range"),
            ("[0,99999999999999999999]", "JSON integer out of range"),
        ] {
            assert_eq!(range(text), Err(expected.to_owned()), "{text}");
        }
    }

    /// Core's `core:src/key_io.cpp` aside, the texts of `HexToPubKey`.
    #[test]
    fn pub_keys() {
        const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        assert!(hex_to_pub_key(KEY).unwrap().is_compressed());
        assert!(hex_to_pub_key(&KEY.to_uppercase()).is_ok());
        for (text, what) in [
            ("", "must be a hex string"),
            ("0", "must be a hex string"),
            ("zz", "must be a hex string"),
            ("00", "must have a length of either 33 or 65 bytes"),
            (
                &format!("{KEY}00"),
                "must have a length of either 33 or 65 bytes",
            ),
            // The x coordinate is no point's.
            (
                &format!("02{}", "ff".repeat(32)),
                "must be cryptographically valid.",
            ),
            (
                &format!("05{}", &KEY[2..]),
                "must be cryptographically valid.",
            ),
        ] {
            assert_eq!(
                hex_to_pub_key(text).map_err(message).unwrap_err(),
                format!("Pubkey \"{text}\" {what}")
            );
        }
    }

    #[test]
    fn scan_objects() {
        const XPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
        let eval = |text: &str| {
            let object = Value::read(text).unwrap();
            let mut known = FlatSigningProvider::new();
            eval_descriptor_string_or_object(&object, &mut known, false, &REGTEST)
                .map(|scripts| scripts.len())
                .map_err(message)
        };
        let ranged = format!("wpkh({XPUB}/<0;1>/*)");
        // Two descriptors, positions 0 to 1000.
        assert_eq!(eval(&format!("\"{ranged}\"")), Ok(2002));
        assert_eq!(eval(&format!(r#"{{"desc":"{ranged}","range":4}}"#)), Ok(10));
        assert_eq!(
            eval(&format!(r#"{{"desc":"{ranged}","range":[4,5]}}"#)),
            Ok(4)
        );
        // One position whatever the range.
        assert_eq!(
            eval(&format!(r#"{{"desc":"combo({XPUB}/1)","range":9}}"#)),
            Ok(4)
        );
        assert_eq!(eval(r#""raw(51)""#), Ok(1));
        for (text, expected) in [
            (
                "{}",
                "Descriptor needs to be provided in scan object".to_owned(),
            ),
            (
                "[]",
                "Scan object needs to be either a string or an object".to_owned(),
            ),
            (
                "5",
                "Scan object needs to be either a string or an object".to_owned(),
            ),
            (
                r#"{"desc":"raw(51)","range":"1"}"#,
                "Range must be specified as end or as [begin,end]".to_owned(),
            ),
            (
                r#""a""#,
                "'a' is not a valid descriptor function".to_owned(),
            ),
            (
                &format!("\"pkh({XPUB}/1h/*)\""),
                format!("Cannot derive script without private keys: 'pkh({XPUB}/1h/*)'"),
            ),
        ] {
            assert_eq!(eval(text), Err(expected), "{text}");
        }
        // What is known of a script is what solves it.
        let mut known = FlatSigningProvider::new();
        let text = Value::str(format!("sh(wpkh({XPUB}/0))"));
        let scripts = eval_descriptor_string_or_object(&text, &mut known, false, &REGTEST).unwrap();
        let inferred = rbw_descriptor::infer_descriptor(&scripts[0], &known, &REGTEST);
        assert!(inferred.is_solvable());
    }
}
