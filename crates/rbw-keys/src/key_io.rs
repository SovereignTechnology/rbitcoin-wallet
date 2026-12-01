//! Keys and addresses as text: `core:src/key_io.cpp`.
//!
//! Core reads the chain from a global; here it is an argument.

use std::fmt;

use zeroize::Zeroizing;

use crate::base58::{
    decode_base58, decode_base58_check, decode_check_secret, encode_base58_check,
    encode_check_secret,
};
use crate::bech32::{self, Encoding};
use crate::bip32::{EXTKEY_SIZE, ExtKey, ExtPubKey};
use crate::destination::{ANCHOR_BYTES, Destination, WitnessUnknown, is_valid_destination};
use crate::key::Key;
use crate::params::AddressParams;
use crate::pubkey::XOnlyPubKey;
use crate::secret::{SecretBytes, SecretString};

/// `BECH32_WITNESS_PROG_MAX_LEN` (`core:src/key_io.cpp:20`).
const WITNESS_PROGRAM_MAX: usize = 40;

/// Why a text is not an address: the two out-parameters of `DecodeDestination` (`core:src/key_io.cpp:85`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationError {
    /// Core's text. It holds nothing of the input, except the human-readable part of an address for another network.
    pub message: String,
    /// The indices at which a bech32 text seems to be wrong. `None` where Core does not set them, which is everywhere but
    /// after a bech32 error location; that may find none.
    pub locations: Option<Vec<usize>>,
}

impl fmt::Display for DestinationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DestinationError {}

impl From<&str> for DestinationError {
    fn from(message: &str) -> Self {
        Self {
            message: message.to_owned(),
            locations: None,
        }
    }
}

/// `EncodeDestination` (`core:src/key_io.cpp:23-83`, `:295-298`): the address. Empty for a destination without one, and
/// for a witness program of version 0 or a size that is not 2 to 40 bytes.
pub fn encode_destination(destination: &Destination, params: &AddressParams) -> String {
    let base58 = |prefix: u8, hash: &[u8; 20]| {
        let mut data = vec![prefix];
        data.extend_from_slice(hash);
        encode_base58_check(&data)
    };
    let segwit = |version: u8, program: &[u8]| {
        let encoding = if version == 0 {
            Encoding::Bech32
        } else {
            Encoding::Bech32m
        };
        let mut data = vec![version];
        data.extend(bech32::to_groups(program));
        bech32::encode(encoding, params.bech32_hrp, &data).unwrap_or_default()
    };
    match destination {
        Destination::None(_) | Destination::PubKey(_) => String::new(),
        Destination::PubKeyHash(hash) => base58(params.pubkey_address, hash),
        Destination::ScriptHash(hash) => base58(params.script_address, hash),
        Destination::WitnessV0KeyHash(hash) => segwit(0, hash),
        Destination::WitnessV0ScriptHash(hash) => segwit(0, hash),
        Destination::WitnessV1Taproot(key) => segwit(1, &key.0),
        Destination::PayToAnchor => segwit(1, &ANCHOR_BYTES),
        Destination::WitnessUnknown(unknown) => {
            let program = unknown.program();
            if unknown.version() < 1 || program.len() < 2 || program.len() > WITNESS_PROGRAM_MAX {
                return String::new();
            }
            segwit(unknown.version(), program)
        }
    }
}

/// `DecodeDestination` (`core:src/key_io.cpp:85-211`): the destination of an address, or what is wrong with it. Core answers
/// `CNoDestination` in that case.
pub fn decode_destination(
    text: impl AsRef<[u8]>,
    params: &AddressParams,
) -> Result<Destination, DestinationError> {
    let text = text.as_ref();
    let hrp = params.bech32_hrp.as_bytes();
    // False for a valid bech32 address of a network whose prefix does not begin with this one's.
    let is_bech32 = text
        .get(..hrp.len())
        .is_some_and(|head| head.to_ascii_lowercase() == hrp);
    if !is_bech32 {
        return decode_base58_destination(text, params);
    }
    match bech32::decode(text) {
        Some(decoded) => decode_segwit_destination(&decoded, params),
        None => {
            let (message, locations) = bech32::locate_errors(text);
            Err(DestinationError {
                message: message.to_owned(),
                locations: Some(locations),
            })
        }
    }
}

/// The base58 half of `DecodeDestination` (`core:src/key_io.cpp:94-129`).
fn decode_base58_destination(
    text: &[u8],
    params: &AddressParams,
) -> Result<Destination, DestinationError> {
    let Some(data) = decode_base58_check(text, 21) else {
        // "Try Base58 decoding without the checksum, using a much larger max length".
        return Err(match decode_base58(text, 100) {
            None => "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
            Some(_) => "Invalid checksum or length of Base58 address (P2PKH or P2SH)",
        }
        .into());
    };
    let Some((&prefix, hash)) = data.split_first() else {
        return Err("Invalid or unsupported Base58-encoded address.".into());
    };
    match <[u8; 20]>::try_from(hash) {
        Ok(hash) if prefix == params.pubkey_address => Ok(Destination::PubKeyHash(hash)),
        Ok(hash) if prefix == params.script_address => Ok(Destination::ScriptHash(hash)),
        Err(_) if prefix == params.script_address || prefix == params.pubkey_address => {
            Err("Invalid length for Base58 address (P2PKH or P2SH)".into())
        }
        _ => Err("Invalid or unsupported Base58-encoded address.".into()),
    }
}

/// The bech32 half of `DecodeDestination` (`core:src/key_io.cpp:133-204`).
fn decode_segwit_destination(
    decoded: &bech32::Decoded,
    params: &AddressParams,
) -> Result<Destination, DestinationError> {
    let Some((&version, groups)) = decoded.data.split_first() else {
        return Err("Empty Bech32 data section".into());
    };
    if decoded.hrp != params.bech32_hrp {
        return Err(format!(
            "Invalid or unsupported prefix for Segwit (Bech32) address (expected {}, got {}).",
            params.bech32_hrp, decoded.hrp
        )
        .as_str()
        .into());
    }
    if version == 0 && decoded.encoding != Encoding::Bech32 {
        return Err("Version 0 witness address must use Bech32 checksum".into());
    }
    if version != 0 && decoded.encoding != Encoding::Bech32m {
        return Err("Version 1+ witness address must use Bech32m checksum".into());
    }
    let Some(program) = bech32::from_groups(groups) else {
        return Err("Invalid padding in Bech32 data section".into());
    };
    let size = program.len();
    let byte_str = if size == 1 { "byte" } else { "bytes" };
    if version == 0 {
        if let Ok(hash) = <[u8; 20]>::try_from(program.as_slice()) {
            return Ok(Destination::WitnessV0KeyHash(hash));
        }
        if let Ok(hash) = <[u8; 32]>::try_from(program.as_slice()) {
            return Ok(Destination::WitnessV0ScriptHash(hash));
        }
        return Err(format!(
            "Invalid Bech32 v0 address program size ({size} {byte_str}), per BIP141"
        )
        .as_str()
        .into());
    }
    if version == 1 {
        if let Ok(key) = <[u8; 32]>::try_from(program.as_slice()) {
            return Ok(Destination::WitnessV1Taproot(XOnlyPubKey(key)));
        }
        if program == ANCHOR_BYTES {
            return Ok(Destination::PayToAnchor);
        }
    }
    if version > 16 {
        return Err("Invalid Bech32 address witness version".into());
    }
    if !(2..=WITNESS_PROGRAM_MAX).contains(&size) {
        return Err(
            format!("Invalid Bech32 address program size ({size} {byte_str})")
                .as_str()
                .into(),
        );
    }
    WitnessUnknown::new(version, program)
        .map(Destination::WitnessUnknown)
        .ok_or_else(|| "Invalid Bech32 address witness version".into())
}

/// `IsValidDestinationString` (`core:src/key_io.cpp:311-320`).
pub fn is_valid_destination_string(text: impl AsRef<[u8]>, params: &AddressParams) -> bool {
    decode_destination(text, params).is_ok_and(|destination| is_valid_destination(&destination))
}

/// `DecodeSecret` (`core:src/key_io.cpp:214-230`): a private key in wallet import format. The buffers are wiped.
pub fn decode_secret(text: impl AsRef<[u8]>, params: &AddressParams) -> Option<Key> {
    let data = decode_check_secret(text.as_ref(), 34)?;
    let (&prefix, rest) = data.split_first()?;
    if prefix != params.secret_key {
        return None;
    }
    match rest {
        [key @ .., 1] if key.len() == 32 => Key::from_slice(key, true),
        key if key.len() == 32 => Key::from_slice(key, false),
        _ => None,
    }
}

/// `EncodeSecret` (`core:src/key_io.cpp:232-243`).
pub fn encode_secret(key: &Key, params: &AddressParams) -> SecretString {
    let mut data = Zeroizing::new(Vec::with_capacity(34));
    data.push(params.secret_key);
    data.extend_from_slice(key.expose_secret());
    if key.is_compressed() {
        data.push(1);
    }
    SecretString::new(encode_check_secret(&data))
}

/// The 74 bytes of an extended key behind its prefix.
fn decode_extended(text: &[u8], prefix: &[u8; 4]) -> Option<SecretBytes> {
    let data = decode_check_secret(text, 78)?;
    let code = data.strip_prefix(prefix)?;
    (code.len() == EXTKEY_SIZE).then(|| SecretBytes::new(code.to_vec()))
}

/// The text of 74 bytes of an extended key behind a prefix.
fn encode_extended(prefix: &[u8; 4], code: &[u8]) -> SecretString {
    let mut data = Zeroizing::new(Vec::with_capacity(EXTKEY_SIZE.saturating_add(4)));
    data.extend_from_slice(prefix);
    data.extend_from_slice(code);
    SecretString::new(encode_check_secret(&data))
}

/// `DecodeExtPubKey` (`core:src/key_io.cpp:245-256`). `None` where Core answers a key that is not valid.
pub fn decode_ext_pub_key(text: impl AsRef<[u8]>, params: &AddressParams) -> Option<ExtPubKey> {
    let code = decode_extended(text.as_ref(), &params.ext_public_key)?;
    ExtPubKey::decode(code.expose().first_chunk()?)
}

/// `EncodeExtPubKey` (`core:src/key_io.cpp:258-266`). `None`, where Core asserts, for a key that is not compressed. An
/// extended public key is handled as a secret (SE-001).
pub fn encode_ext_pub_key(key: &ExtPubKey, params: &AddressParams) -> Option<SecretString> {
    Some(encode_extended(&params.ext_public_key, &key.encode()?))
}

/// `DecodeExtKey` (`core:src/key_io.cpp:268-282`). `None` where Core answers a key that is not valid.
pub fn decode_ext_key(text: impl AsRef<[u8]>, params: &AddressParams) -> Option<ExtKey> {
    let code = decode_extended(text.as_ref(), &params.ext_secret_key)?;
    ExtKey::decode(code.expose().first_chunk()?)
}

/// `EncodeExtKey` (`core:src/key_io.cpp:284-293`).
pub fn encode_ext_key(key: &ExtKey, params: &AddressParams) -> SecretString {
    encode_extended(&params.ext_secret_key, key.encode().expose())
}
