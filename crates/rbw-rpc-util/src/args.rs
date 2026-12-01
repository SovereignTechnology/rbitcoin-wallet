//! Reading arguments: what becomes of an exception of `UniValue`, and `ParseHashV` and its relatives.

use rbw_coreutil::{is_hex, try_parse_hex};
use rbw_json::{GetError, TypeError, Value};
use rbw_keys::Txid;
use rbw_rpc_model::{RpcError, RpcErrorCode};

/// What `ExecuteCommand` makes of a `UniValue::type_error` (`core:src/rpc/server.cpp:889-890`).
pub fn type_error(error: TypeError) -> RpcError {
    RpcError::new(RpcErrorCode::TypeError, error.to_string())
}

/// What `ExecuteCommand` makes of any exception of `UniValue` (`core:src/rpc/server.cpp:889-893`).
pub fn get_error(error: GetError) -> RpcError {
    match error {
        GetError::Type(error) => type_error(error),
        other => RpcError::new(RpcErrorCode::MiscError, other.to_string()),
    }
}

/// `-8`, with a message of bytes.
fn invalid_parameter(message: Vec<u8>) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

/// `<name> must be hexadecimal string (not '<text>')`.
fn not_hexadecimal(name: &str, text: &[u8]) -> RpcError {
    let mut message = format!("{name} must be hexadecimal string (not '").into_bytes();
    message.extend_from_slice(text);
    message.extend_from_slice(b"')");
    invalid_parameter(message)
}

/// `ParseHashV` (`core:src/rpc/util.cpp:122-130`): 64 hexadecimal digits, as the bytes in the order of the hash and not
/// of the text.
pub fn parse_hash(value: &Value, name: &str) -> Result<[u8; 32], RpcError> {
    let text = value.get_str_bytes().map_err(type_error)?;
    if let Some(Txid(hash)) = std::str::from_utf8(text).ok().and_then(Txid::from_hex) {
        return Ok(hash);
    }
    if text.len() != 64 {
        let length = text.len();
        let mut message = format!("{name} must be of length 64 (not {length}, for '").into_bytes();
        message.extend_from_slice(text);
        message.extend_from_slice(b"')");
        return Err(invalid_parameter(message));
    }
    Err(not_hexadecimal(name, text))
}

/// `ParseHashO` (`core:src/rpc/util.cpp:131-134`): [`parse_hash`] of a member.
pub fn parse_hash_member(object: &Value, key: &str) -> Result<[u8; 32], RpcError> {
    parse_hash(object.find_value(key), key)
}

/// `ParseHexV` (`core:src/rpc/util.cpp:135-143`) of the text of a string; what is none has an empty text there.
pub fn parse_hex(text: &[u8], name: &str) -> Result<Vec<u8>, RpcError> {
    std::str::from_utf8(text)
        .ok()
        .filter(|text| is_hex(text))
        .and_then(try_parse_hex)
        .ok_or_else(|| not_hexadecimal(name, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(error: RpcError) -> (RpcErrorCode, String) {
        (error.code, String::from_utf8_lossy(&error.message).into())
    }

    #[test]
    fn hashes() {
        let text = format!("01{}FF", "0".repeat(60));
        let hash = parse_hash(&Value::str(text), "txid").unwrap();
        assert_eq!((hash[0], hash[31]), (0xff, 1));
        let refused = |value: Value| message(parse_hash(&value, "blockhash").unwrap_err());
        assert_eq!(
            refused(Value::str("foobar")),
            (
                RpcErrorCode::InvalidParameter,
                "blockhash must be of length 64 (not 6, for 'foobar')".into()
            )
        );
        assert_eq!(
            refused(Value::str("")),
            (
                RpcErrorCode::InvalidParameter,
                "blockhash must be of length 64 (not 0, for '')".into()
            )
        );
        let text = format!("ZZZ{}", "0".repeat(61));
        assert_eq!(
            refused(Value::str(text.clone())),
            (
                RpcErrorCode::InvalidParameter,
                format!("blockhash must be hexadecimal string (not '{text}')")
            )
        );
        // The length is of bytes.
        assert_eq!(
            refused(Value::str("\u{e9}")).1,
            "blockhash must be of length 64 (not 2, for '\u{e9}')"
        );
        assert_eq!(
            refused(Value::bool(true)),
            (
                RpcErrorCode::TypeError,
                "JSON value of type bool is not of expected type string".into()
            )
        );
        let object = Value::read(r#"{"a":1}"#).unwrap();
        assert_eq!(
            message(parse_hash_member(&object, "txid").unwrap_err()),
            (
                RpcErrorCode::TypeError,
                "JSON value of type null is not of expected type string".into()
            )
        );
    }

    #[test]
    fn hex() {
        assert_eq!(parse_hex(b"00Ff", "Data"), Ok(vec![0, 0xff]));
        for bad in ["", "0", "foo", "0x00", "00 00", " 00", "\u{e9}\u{e9}"] {
            assert_eq!(
                message(parse_hex(bad.as_bytes(), "Data").unwrap_err()),
                (
                    RpcErrorCode::InvalidParameter,
                    format!("Data must be hexadecimal string (not '{bad}')")
                )
            );
        }
    }

    #[test]
    fn exceptions() {
        let one = Value::read("1.5").unwrap();
        assert_eq!(
            message(get_error(one.get_int::<i32>().unwrap_err())),
            (RpcErrorCode::MiscError, "JSON integer out of range".into())
        );
        assert_eq!(
            message(get_error(Value::str("1").get_int::<i32>().unwrap_err())),
            (
                RpcErrorCode::TypeError,
                "JSON value of type string is not of expected type number".into()
            )
        );
    }
}
