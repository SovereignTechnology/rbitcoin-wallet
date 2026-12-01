//! The queries of wallet processes: the mempool, the node's policy, fees, and handing it a transaction.

use rbw_chainlink::{
    Broadcast, FeeEstimate, Mempool, MempoolEntry, OutPoint, Policy, REASON_MAX, RawTransaction,
    Txid,
};
use rbw_coreutil::{hex_str, parse_fixed_point};
use rbw_json::{VType, Value};
use rbw_nodelink::{LinkError, NodeError, Params, Request, Urgency};

use crate::error::ChainError;
use crate::query::{
    Chain, INVALID_ADDRESS_OR_KEY, absent, raw_transaction_result, transaction_request, value_of,
};

/// The node's code for a mempool it does not show (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:441`, `:430`).
const DOWNLOADING: i32 = -10;

/// All the coins there can be, in the unit of the node's amounts: the limit of `maxburnamount` that limits nothing.
/// Core's wallet has no such limit (`core:src/node/transaction.cpp:32-140`), and the node's is 0 unless one is named.
const ANY_BURN: i64 = 21_000_000;

/// An amount or a rate, in satoshis.
fn amount(value: &Value) -> Option<i64> {
    if value.vtype() != VType::Num {
        return None;
    }
    parse_fixed_point(value.val_str()?, 8)
}

fn txids(value: &Value) -> Option<Vec<Txid>> {
    if !value.is_array() {
        return None;
    }
    value
        .values()
        .iter()
        .map(|id| id.get_str().ok().and_then(Txid::from_hex))
        .collect()
}

fn mempool_of(value: &Value) -> Option<Mempool> {
    Some(Mempool {
        sequence: value.find_value("mempool_sequence").get_int::<u64>().ok()?,
        txids: txids(value.find_value("txids"))?,
    })
}

fn entry_of(value: &Value) -> Option<MempoolEntry> {
    let number = |key: &str| value.find_value(key).get_int::<u64>().ok();
    let fees = value.find_value("fees");
    let fee = |key: &str| amount(fees.find_value(key));
    Some(MempoolEntry {
        size: number("vsize")?,
        fee: fee("base")?,
        modified_fee: fee("modified")?,
        ancestor_count: number("ancestorcount")?,
        ancestor_size: number("ancestorsize")?,
        ancestor_fees: fee("ancestor")?,
        descendant_count: number("descendantcount")?,
        descendant_size: number("descendantsize")?,
        descendant_fees: fee("descendant")?,
        time: value.find_value("time").get_int::<i64>().ok()?,
        replaceable: value.find_value("bip125-replaceable").get_bool().ok()?,
        depends: txids(value.find_value("depends"))?,
        spent_by: txids(value.find_value("spentby"))?,
    })
}

fn cluster_of(value: &Value) -> Option<Vec<Txid>> {
    let chunks = value.find_value("chunks");
    if !chunks.is_array() {
        return None;
    }
    let chunks = chunks
        .values()
        .iter()
        .map(|chunk| txids(chunk.find_value("txs")))
        .collect::<Option<Vec<_>>>()?;
    Some(chunks.concat())
}

fn policy_of(value: &Value) -> Option<Policy> {
    let rate = |key: &str| amount(value.find_value(key));
    let limit = |key: &str| value.find_value(key).get_int::<u64>().ok();
    Some(Policy {
        mempool_min_fee: rate("mempoolminfee")?,
        min_relay_fee: rate("minrelaytxfee")?,
        incremental_relay_fee: rate("incrementalrelayfee")?,
        cluster_count: limit("limitclustercount")?,
        cluster_size: limit("limitclustersize")?,
    })
}

fn estimate_of(value: &Value) -> Option<FeeEstimate> {
    let rate = value.find_value("feerate");
    Some(FeeEstimate {
        rate: if rate.is_null() {
            None
        } else {
            Some(amount(rate)?)
        },
        blocks: value.find_value("blocks").get_int::<u32>().ok()?,
    })
}

/// The spenders, each in the place of the output it spends. An answer of other outputs than those that were asked for is
/// none.
fn spenders_of(value: &Value, outputs: &[OutPoint]) -> Option<Vec<Option<Txid>>> {
    if !value.is_array() || value.values().len() != outputs.len() {
        return None;
    }
    value
        .values()
        .iter()
        .zip(outputs)
        .map(|(row, output)| {
            let txid = Txid::from_hex(row.find_value("txid").get_str().ok()?)?;
            let vout = row.find_value("vout").get_int::<u32>().ok()?;
            if (OutPoint { txid, vout }) != *output {
                return None;
            }
            let spender = row.find_value("spendingtxid");
            if spender.is_null() {
                return Some(None);
            }
            Txid::from_hex(spender.get_str().ok()?).map(Some)
        })
        .collect()
}

fn entry_result(answer: Result<Vec<u8>, NodeError>) -> Result<Option<MempoolEntry>, ChainError> {
    const METHOD: &str = "getmempoolentry";
    match answer {
        Ok(json) => entry_of(&value_of(METHOD, &json)?)
            .map(Some)
            .ok_or(ChainError::Malformed(METHOD)),
        Err(error) => absent(LinkError::Node(error).into(), INVALID_ADDRESS_OR_KEY),
    }
}

/// What the node says of a transaction it does not take: printable and not long.
fn reason_of(error: &NodeError) -> String {
    error
        .message()
        .iter()
        .map(|&c| {
            if (b' '..=b'~').contains(&c) {
                char::from(c)
            } else {
                '?'
            }
        })
        .take(REASON_MAX)
        .collect()
}

impl Chain {
    /// What is in the mempool (`getrawmempool` with the sequence). `None` while the node catches up with transactions in
    /// it that it has not looked at since (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:220-228`).
    pub fn mempool(&self, urgency: Urgency) -> Result<Option<Mempool>, ChainError> {
        const METHOD: &str = "getrawmempool";
        let request = Request::read(METHOD, Params::new().flag(false).flag(true));
        let json = match self.call(&request, urgency) {
            Ok(json) => json,
            Err(error) => return absent(error, DOWNLOADING),
        };
        mempool_of(&value_of(METHOD, &json)?)
            .map(Some)
            .ok_or(ChainError::Malformed(METHOD))
    }

    /// Many of [`Chain::raw_transaction`] in one request.
    pub fn raw_transactions(
        &self,
        txids: &[Txid],
        urgency: Urgency,
    ) -> Result<Vec<Option<RawTransaction>>, ChainError> {
        let requests: Vec<Request> = txids.iter().map(transaction_request).collect();
        self.link()
            .batch(&requests, urgency)?
            .into_iter()
            .zip(txids)
            .map(|(answer, txid)| {
                raw_transaction_result(answer.map_err(|e| LinkError::Node(e).into()), txid)
            })
            .collect()
    }

    /// Mempool entries (`getmempoolentry`) in one request, at most [`rbw_nodelink::Limits::batch_max`]. `None` for what
    /// is not in the mempool.
    pub fn mempool_entries(
        &self,
        txids: &[Txid],
        urgency: Urgency,
    ) -> Result<Vec<Option<MempoolEntry>>, ChainError> {
        let requests: Vec<Request> = txids
            .iter()
            .map(|txid| Request::read("getmempoolentry", Params::new().text(&txid.to_hex())))
            .collect();
        self.link()
            .batch(&requests, urgency)?
            .into_iter()
            .map(entry_result)
            .collect()
    }

    /// The transactions of a cluster (`getmempoolcluster`). `None` when the one asked for is not in the mempool.
    pub fn mempool_cluster(
        &self,
        txid: &Txid,
        urgency: Urgency,
    ) -> Result<Option<Vec<Txid>>, ChainError> {
        const METHOD: &str = "getmempoolcluster";
        let request = Request::read(METHOD, Params::new().text(&txid.to_hex()));
        let json = match self.call(&request, urgency) {
            Ok(json) => json,
            Err(error) => return absent(error, INVALID_ADDRESS_OR_KEY),
        };
        cluster_of(&value_of(METHOD, &json)?)
            .map(Some)
            .ok_or(ChainError::Malformed(METHOD))
    }

    /// The mempool's spenders of some outputs (`gettxspendingprevout`), each in its place.
    pub fn spenders(
        &self,
        outputs: &[OutPoint],
        urgency: Urgency,
    ) -> Result<Vec<Option<Txid>>, ChainError> {
        const METHOD: &str = "gettxspendingprevout";
        if outputs.is_empty() {
            return Ok(Vec::new());
        }
        let params = Params::new().out_points(
            outputs
                .iter()
                .map(|output| (output.txid.to_hex(), output.vout)),
        );
        let json = self.call(&Request::read(METHOD, params), urgency)?;
        spenders_of(&value_of(METHOD, &json)?, outputs).ok_or(ChainError::Malformed(METHOD))
    }

    /// What the node takes into its mempool (`getmempoolinfo`).
    pub fn policy(&self, urgency: Urgency) -> Result<Policy, ChainError> {
        const METHOD: &str = "getmempoolinfo";
        let json = self.call(&Request::read(METHOD, Params::new()), urgency)?;
        policy_of(&value_of(METHOD, &json)?).ok_or(ChainError::Malformed(METHOD))
    }

    /// The node's estimate (`estimatesmartfee`). The mode is passed on; the node's answer does not depend on it
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1376-1411`).
    pub fn fee_estimate(
        &self,
        target: u32,
        conservative: bool,
        urgency: Urgency,
    ) -> Result<FeeEstimate, ChainError> {
        const METHOD: &str = "estimatesmartfee";
        let mode = if conservative {
            "conservative"
        } else {
            "economical"
        };
        let params = Params::new().int(i64::from(target)).text(mode);
        let json = self.call(&Request::read(METHOD, params), urgency)?;
        estimate_of(&value_of(METHOD, &json)?).ok_or(ChainError::Malformed(METHOD))
    }

    /// Hands a transaction to the node (`sendrawtransaction`), at any fee or at no more than the node's own limit, which
    /// is 0.1 BTC for 1000 virtual bytes (`rbitcoin:docs/rpc.md:183`). One that is in the mempool already is accepted. The
    /// call is never made twice.
    pub fn broadcast(
        &self,
        transaction: &RawTransaction,
        any_fee: bool,
        urgency: Urgency,
    ) -> Result<Broadcast, ChainError> {
        const METHOD: &str = "sendrawtransaction";
        let params = Params::new().text(&hex_str(transaction.bytes()));
        let params = if any_fee {
            params.int(0)
        } else {
            params.null()
        };
        let request = Request::write(METHOD, params.int(ANY_BURN));
        match self.call(&request, urgency) {
            Ok(json) => {
                let value = value_of(METHOD, &json)?;
                let id = value.get_str().ok().and_then(Txid::from_hex);
                if id.as_ref() == Some(transaction.txid()) {
                    Ok(Broadcast::Accepted)
                } else {
                    Err(ChainError::WrongHash(METHOD))
                }
            }
            Err(error) if error.is_not_serving() => Err(error),
            Err(ChainError::Link(LinkError::Node(error))) => Ok(Broadcast::Refused {
                code: error.code(),
                reason: reason_of(&error),
            }),
            Err(error) => Err(error),
        }
    }
}
