//! What an address is, as RPC results say it.

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::destination::Destination;

use crate::put;

/// `DescribeAddress` (`core:src/rpc/util.cpp:273-355`), into the members of `result`.
pub fn describe_address(result: &mut Value, destination: &Destination) {
    let mut describe = |is_script: Option<bool>, witness: Option<Option<(u8, &[u8])>>| {
        if let Some(is_script) = is_script {
            put(result, "isscript", Value::bool(is_script));
        }
        put(result, "iswitness", Value::bool(witness.is_some()));
        if let Some(Some((version, program))) = witness {
            put(result, "witness_version", Value::int(version.into()));
            put(result, "witness_program", Value::str(hex_str(program)));
        }
    };
    match destination {
        Destination::None(_) | Destination::PubKey(_) => {}
        Destination::PubKeyHash(_) => describe(Some(false), None),
        Destination::ScriptHash(_) => describe(Some(true), None),
        Destination::WitnessV0KeyHash(hash) => describe(Some(false), Some(Some((0, hash)))),
        Destination::WitnessV0ScriptHash(hash) => describe(Some(true), Some(Some((0, hash)))),
        Destination::WitnessV1Taproot(key) => describe(Some(true), Some(Some((1, &key.0)))),
        Destination::PayToAnchor => describe(Some(true), Some(None)),
        Destination::WitnessUnknown(unknown) => {
            describe(None, Some(Some((unknown.version(), unknown.program()))))
        }
    }
}
