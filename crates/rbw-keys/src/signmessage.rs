//! Messages signed with the key of an address: `core:src/common/signmessage.cpp`.

use rbw_coreutil::{decode_base64, encode_base64};

use crate::destination::Destination;
use crate::hash::HashWriter;
use crate::key::{Key, SignError};
use crate::key_io::decode_destination;
use crate::params::AddressParams;
use crate::pubkey::PubKey;
use crate::serialize::write_bytes;

/// `MESSAGE_MAGIC` (`core:src/common/signmessage.cpp:27`): what is hashed before a message, so that nobody signs a
/// transaction by accident.
pub const MESSAGE_MAGIC: &str = "Bitcoin Signed Message:\n";

/// What a signature of a message came to: `MessageVerificationResult` (`core:src/common/signmessage.h:21-39`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageVerification {
    /// `ERR_INVALID_ADDRESS`: the address is not one.
    InvalidAddress,
    /// `ERR_ADDRESS_NO_KEY`: the address is valid and not that of a key hash.
    AddressNoKey,
    /// `ERR_MALFORMED_SIGNATURE`: the signature is not base64.
    MalformedSignature,
    /// `ERR_PUBKEY_NOT_RECOVERED`: no public key comes out of the signature.
    PubKeyNotRecovered,
    /// `ERR_NOT_SIGNED`: the signature is another key's, or of another message.
    NotSigned,
    /// `OK`.
    Verified,
}

/// `MessageHash` (`core:src/common/signmessage.cpp:73-79`).
pub fn message_hash(message: impl AsRef<[u8]>) -> [u8; 32] {
    let mut writer = HashWriter::new();
    write_bytes(&mut writer, MESSAGE_MAGIC.as_bytes());
    write_bytes(&mut writer, message.as_ref());
    writer.get_hash()
}

/// `MessageVerify` (`core:src/common/signmessage.cpp:29-57`).
pub fn message_verify(
    address: impl AsRef<[u8]>,
    signature: &str,
    message: impl AsRef<[u8]>,
    params: &AddressParams,
) -> MessageVerification {
    let Ok(destination) = decode_destination(address, params) else {
        return MessageVerification::InvalidAddress;
    };
    if !matches!(destination, Destination::PubKeyHash(_)) {
        return MessageVerification::AddressNoKey;
    }
    let Some(signature) = decode_base64(signature) else {
        return MessageVerification::MalformedSignature;
    };
    let Some(key) = PubKey::recover_compact(&message_hash(message), &signature) else {
        return MessageVerification::PubKeyNotRecovered;
    };
    if Destination::pub_key_hash(&key) != destination {
        return MessageVerification::NotSigned;
    }
    MessageVerification::Verified
}

/// `MessageSign` (`core:src/common/signmessage.cpp:59-71`): the signature in base64.
pub fn message_sign(key: &Key, message: impl AsRef<[u8]>) -> Result<String, SignError> {
    let signature = key.sign_compact(&message_hash(message))?;
    Ok(encode_base64(&signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash256;
    use crate::params::MAIN;

    const SIGNATURE: &str =
        "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk=";

    /// `message_sign` (`core:src/test/util_tests.cpp:1511-1545`).
    #[test]
    fn core_message_sign() {
        let private = [
            0xD9, 0x7F, 0x51, 0x08, 0xF1, 0x1C, 0xDA, 0x6E, 0xEE, 0xBA, 0xAA, 0x42, 0x0F, 0xEF,
            0x07, 0x26, 0xB1, 0xF8, 0x98, 0x06, 0x0B, 0x98, 0x48, 0x9F, 0xA3, 0x09, 0x84, 0x63,
            0xC0, 0x03, 0x28, 0x66,
        ];
        let key = Key::from_slice(&private, true).unwrap();
        assert_eq!(message_sign(&key, "Trust no one").unwrap(), SIGNATURE);
    }

    /// `message_verify` (`core:src/test/util_tests.cpp:1547-1597`).
    #[test]
    fn core_message_verify() {
        use MessageVerification::*;
        let zeros = format!("{}=", "A".repeat(87));
        for (address, signature, message, expected) in [
            (
                "invalid address",
                "signature should be irrelevant",
                "message too",
                InvalidAddress,
            ),
            (
                "3B5fQsEXEaV8v6U3ejYc8XaKXAkyQj2MjV",
                "signature should be irrelevant",
                "message too",
                AddressNoKey,
            ),
            (
                "1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm",
                "invalid signature, not in base64 encoding",
                "message should be irrelevant",
                MalformedSignature,
            ),
            (
                "1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm",
                zeros.as_str(),
                "message should be irrelevant",
                PubKeyNotRecovered,
            ),
            (
                "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs",
                SIGNATURE,
                "I never signed this",
                NotSigned,
            ),
            (
                "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs",
                SIGNATURE,
                "Trust no one",
                Verified,
            ),
            (
                "11canuhp9X2NocwCq7xNrQYTmUgZAnLK3",
                "IIcaIENoYW5jZWxsb3Igb24gYnJpbmsgb2Ygc2Vjb25kIGJhaWxvdXQgZm9yIGJhbmtzIAaHRtbCeDZINyavx14=",
                "Trust me",
                Verified,
            ),
        ] {
            assert_eq!(
                message_verify(address, signature, message, &MAIN),
                expected,
                "{message}"
            );
        }
    }

    /// `message_hash` (`core:src/test/util_tests.cpp:1599-1614`).
    #[test]
    fn core_message_hash() {
        let mut prefixed = vec![24];
        prefixed.extend_from_slice(MESSAGE_MAGIC.as_bytes());
        prefixed.push(3);
        prefixed.extend_from_slice(b"...");
        assert_eq!(MESSAGE_MAGIC.len(), 24);
        assert_eq!(message_hash("..."), hash256(&prefixed));
        assert_ne!(message_hash("..."), hash256(b"..."));
    }

    /// The length of a long message is three bytes (`core:src/serialize.h:301-324`).
    #[test]
    fn a_long_message_has_a_compact_size() {
        let message = [b'x'; 300];
        let mut prefixed = vec![24];
        prefixed.extend_from_slice(MESSAGE_MAGIC.as_bytes());
        prefixed.extend_from_slice(&[0xfd, 0x2c, 0x01]);
        prefixed.extend_from_slice(&message);
        assert_eq!(message_hash(message), hash256(&prefixed));
    }
}
