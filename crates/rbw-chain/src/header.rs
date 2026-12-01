//! Reading a block header out of what `getblockheader` says.

use rbw_chainlink::{BlockHash, Header, bytes_of_hex};
use rbw_coreutil::is_hex;
use rbw_json::Value;

use crate::error::ChainError;

/// Reads the node's verbose header of `hash`.
pub(crate) fn read_header(
    method: &'static str,
    json: &[u8],
    hash: &BlockHash,
) -> Result<Header, ChainError> {
    Value::read(json)
        .ok()
        .and_then(|value| from_value(&value))
        .ok_or(ChainError::Malformed(method))
        .and_then(|header| {
            if header.hash == *hash && header.is_consistent() {
                Ok(header)
            } else {
                Err(ChainError::WrongHash(method))
            }
        })
}

/// The members, with the hash the node gives, unchecked against each other.
fn from_value(value: &Value) -> Option<Header> {
    let text = |key: &str| value.find_value(key).get_str().ok();
    let absent = |key: &str| value.find_value(key).is_null();
    let number = |key: &str| value.find_value(key).get_int::<u32>().ok();
    let prev = if absent("previousblockhash") {
        None
    } else {
        Some(BlockHash::from_hex(text("previousblockhash")?)?)
    };
    let height = if absent("height") {
        None
    } else {
        Some(number("height")?)
    };
    let named = BlockHash::from_hex(text("hash")?)?;
    let merkle_root = BlockHash::from_hex(text("merkleroot")?)?;
    let bits = text("bits").filter(|bits| bits.len() == 8 && is_hex(bits))?;
    let bits = u32::from_str_radix(bits, 16).ok()?;
    let version = value.find_value("version").get_int::<i32>().ok()?;
    let time = number("time")?;
    let nonce = number("nonce")?;

    let no_parent = [0u8; 32];
    let parent = prev.as_ref().map_or(&no_parent, BlockHash::as_bytes);
    let bytes = [
        &version.to_le_bytes()[..],
        parent,
        merkle_root.as_bytes(),
        &time.to_le_bytes(),
        &bits.to_le_bytes(),
        &nonce.to_le_bytes(),
    ]
    .concat();
    Some(Header {
        hash: named,
        prev,
        height,
        confirmations: value.find_value("confirmations").get_int::<i64>().ok()?,
        time,
        median_time: value.find_value("mediantime").get_int::<i64>().ok()?,
        chain_work: bytes_of_hex(text("chainwork")?)?,
        tx_count: number("nTx")?,
        bytes: bytes.try_into().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::{BlockHash, Header, read_header};
    use crate::error::ChainError;

    const REGTEST_GENESIS: &str =
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

    /// The regtest genesis block (`core:src/kernel/chainparams.cpp`, `CRegTestParams`) as the node would
    /// describe it.
    fn genesis() -> String {
        format!(
            r#"{{"hash":"{REGTEST_GENESIS}","confirmations":1,"height":0,"version":1,
               "versionHex":"00000001",
               "merkleroot":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
               "time":1296688602,"mediantime":1296688602,"nonce":2,"bits":"207fffff",
               "difficulty":4.656542373906925e-10,
               "chainwork":"0000000000000000000000000000000000000000000000000000000000000002",
               "nTx":1}}"#
        )
    }

    fn read(json: &str) -> Result<Header, ChainError> {
        read_header(
            "getblockheader",
            json.as_bytes(),
            &BlockHash::from_hex(REGTEST_GENESIS).unwrap(),
        )
    }

    #[test]
    fn a_header_is_put_together_again_and_hashed() {
        let header = read(&genesis()).unwrap();
        assert_eq!(header.hash.to_hex(), REGTEST_GENESIS);
        assert_eq!((header.prev, header.height), (None, Some(0)));
        assert!(header.is_active());
        assert_eq!(
            (header.time, header.median_time),
            (1_296_688_602, 1_296_688_602)
        );
        assert_eq!((header.chain_work[31], header.tx_count), (2, 1));
        // A block off the active chain, whose height the node does not know.
        let stale = genesis()
            .replace("\"confirmations\":1", "\"confirmations\":-1")
            .replace("\"height\":0,", "");
        let header = read(&stale).unwrap();
        assert!(!header.is_active());
        assert_eq!(header.height, None);
    }

    /// What a reorg between the node's own reads looks like: members of two blocks in one reply.
    #[test]
    fn a_header_of_another_block_is_noticed() {
        for (from, to) in [
            ("\"nonce\":2", "\"nonce\":3"),
            ("\"time\":1296688602", "\"time\":1296688603"),
            ("\"version\":1", "\"version\":-1"),
            ("\"bits\":\"207fffff\"", "\"bits\":\"207ffffe\""),
            ("\"merkleroot\":\"4a", "\"merkleroot\":\"4b"),
            ("\"hash\":\"0f", "\"hash\":\"0e"),
            (
                "\"nTx\":1",
                "\"nTx\":1,\"previousblockhash\":\"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206\"",
            ),
        ] {
            let json = genesis().replace(from, to);
            assert_ne!(json, genesis(), "{from}");
            assert_eq!(
                read(&json),
                Err(ChainError::WrongHash("getblockheader")),
                "{to}"
            );
        }
    }

    #[test]
    fn anything_else_is_malformed() {
        for (from, to) in [
            ("\"nonce\":2", "\"nonce\":-2"),
            ("\"nonce\":2", "\"nonce\":2.0"),
            ("\"time\":1296688602", "\"time\":\"1296688602\""),
            ("\"bits\":\"207fffff\"", "\"bits\":\"+07fffff\""),
            ("\"bits\":\"207fffff\"", "\"bits\":\"207fff\""),
            ("\"height\":0", "\"height\":4294967296"),
            ("\"confirmations\":1", "\"confirmations\":null"),
            ("\"chainwork\":\"00", "\"chainwork\":\""),
            ("\"nTx\":1", "\"nTx\":1,\"previousblockhash\":\"\""),
            ("\"nTx\":1", "\"nTx\":1,\"previousblockhash\":7"),
            ("\"nTx\":1", "\"nTx\":-1"),
            ("\"nTx\":1", "\"ntx\":1"),
            ("\"merkleroot\"", "\"merkle\""),
        ] {
            let json = genesis().replace(from, to);
            assert_ne!(json, genesis(), "{from}");
            assert_eq!(
                read(&json),
                Err(ChainError::Malformed("getblockheader")),
                "{to}"
            );
        }
        for json in ["", "null", "[]", "{", "\"00\""] {
            assert_eq!(read(json), Err(ChainError::Malformed("getblockheader")));
        }
    }
}
