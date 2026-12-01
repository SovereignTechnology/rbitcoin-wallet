//! A PSBT as JSON: what `decodepsbt` answers (`core:src/rpc/rawtransaction.cpp:1119-1620`).

use std::collections::BTreeMap;

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::amount::money_range;
use rbw_keys::base58::encode_base58_check;
use rbw_keys::keypath::write_hd_keypath;
use rbw_keys::signature_data::{MuSig2Participants, MuSig2Shares, TapKeyOrigins};
use rbw_keys::{AddressParams, KeyOriginInfo, PubKey, Script, TxOut, XOnlyPubKey};
use rbw_psbt::{
    PartiallySignedTransaction, ProprietaryRecords, PsbtInput, PsbtOutput, PsbtVersion,
    TxModifiable, UnknownRecords,
};
use rbw_rpc_model::value_from_amount;
use rbw_rpc_util::{put, script_to_asm, script_to_value, sighash_to_str, tx_to_value};

fn hex(bytes: &[u8]) -> Value {
    Value::str(hex_str(bytes))
}

fn list(values: impl IntoIterator<Item = Value>) -> Value {
    let mut out = Value::array();
    let _ = out.push_all(values);
    out
}

fn size(len: usize) -> Value {
    Value::uint(u64::try_from(len).unwrap_or(u64::MAX))
}

/// An object of names and values in hex. No name is there twice.
fn hex_pairs<'a>(pairs: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Value {
    let mut out = Value::object();
    for (key, value) in pairs {
        let _ = out.push_kv_end(hex_str(key), hex(value));
    }
    out
}

fn unknown(records: &UnknownRecords) -> Value {
    hex_pairs(records.iter().map(|(key, value)| (&key[..], &value[..])))
}

fn preimages<const N: usize>(preimages: &BTreeMap<[u8; N], Vec<u8>>) -> Value {
    hex_pairs(preimages.iter().map(|(hash, it)| (&hash[..], &it[..])))
}

fn proprietary(records: &ProprietaryRecords) -> Value {
    list(records.iter().map(|record| {
        let mut out = Value::object();
        put(&mut out, "identifier", hex(&record.identifier));
        put(&mut out, "subtype", Value::uint(record.subtype));
        put(&mut out, "key", hex(&record.key));
        put(&mut out, "value", hex(&record.value));
        out
    }))
}

fn put_origin(out: &mut Value, origin: &KeyOriginInfo) {
    put(out, "master_fingerprint", hex(&origin.fingerprint));
    let path = write_hd_keypath(&origin.path, false);
    put(out, "path", Value::str(path));
}

fn bip32_derivs(keypaths: &BTreeMap<PubKey, KeyOriginInfo>) -> Value {
    list(keypaths.iter().map(|(key, origin)| {
        let mut out = Value::object();
        put(&mut out, "pubkey", hex(key.as_bytes()));
        put_origin(&mut out, origin);
        out
    }))
}

fn taproot_bip32_derivs(paths: &TapKeyOrigins) -> Value {
    list(paths.iter().map(|(key, (leaf_hashes, origin))| {
        let mut out = Value::object();
        put(&mut out, "pubkey", hex(&key.0));
        put_origin(&mut out, origin);
        let hashes = list(leaf_hashes.iter().map(|hash| hex(hash)));
        put(&mut out, "leaf_hashes", hashes);
        out
    }))
}

fn participants(all: &MuSig2Participants) -> Value {
    list(all.iter().map(|(aggregate, keys)| {
        let mut out = Value::object();
        put(&mut out, "aggregate_pubkey", hex(aggregate.as_bytes()));
        let keys = list(keys.iter().map(|key| hex(key.as_bytes())));
        put(&mut out, "participant_pubkeys", keys);
        out
    }))
}

/// Public nonces or partial signatures, each under this name.
fn shares<T: AsRef<[u8]>>(all: &MuSig2Shares<T>, name: &str) -> Value {
    let mut out = Value::array();
    for ((aggregate, leaf_hash), of_key) in all {
        for (participant, share) in of_key {
            let mut info = Value::object();
            put(&mut info, "participant_pubkey", hex(participant.as_bytes()));
            put(&mut info, "aggregate_pubkey", hex(aggregate.as_bytes()));
            if *leaf_hash != [0; 32] {
                put(&mut info, "leaf_hash", hex(leaf_hash));
            }
            put(&mut info, name, hex(share.as_ref()));
            let _ = out.push(info);
        }
    }
    out
}

/// What is in one input or output, as `pushKV` has it if it is not empty.
struct Members {
    out: Value,
    params: &'static AddressParams,
}

impl Members {
    fn put(&mut self, name: &str, value: Value) {
        put(&mut self.out, name, value);
    }

    fn put_if(&mut self, there: bool, name: &str, value: impl FnOnce() -> Value) {
        if there {
            self.put(name, value());
        }
    }

    fn put_script(&mut self, name: &str, script: &Script) {
        let params = self.params;
        self.put_if(!script.is_empty(), name, || {
            script_to_value(script, false, params)
        });
    }

    fn put_internal_key(&mut self, key: &XOnlyPubKey) {
        self.put_if(
            *key != XOnlyPubKey::default(),
            "taproot_internal_key",
            || hex(&key.0),
        );
    }

    fn put_rest(&mut self, own: &ProprietaryRecords, others: &UnknownRecords) {
        self.put_if(!own.is_empty(), "proprietary", || proprietary(own));
        self.put_if(!others.is_empty(), "unknown", || unknown(others));
    }
}

/// The output that is spent, as `decodepsbt` finds it: of the transaction, if that is there.
fn put_utxos(members: &mut Members, input: &PsbtInput) -> Option<TxOut> {
    let mut found = None;
    if !input.witness_utxo.is_null() {
        let utxo = &input.witness_utxo;
        let mut out = Value::object();
        put(&mut out, "amount", value_from_amount(utxo.value));
        let script = script_to_value(&utxo.script_pub_key, true, members.params);
        put(&mut out, "scriptPubKey", script);
        members.put("witness_utxo", out);
        found = Some(utxo.clone());
    }
    if let Some(transaction) = &input.non_witness_utxo {
        let entry = tx_to_value(transaction, members.params, &|_| false);
        members.put("non_witness_utxo", entry);
        // It has that output: one that does not is not read (`core:src/psbt.h:1589-1597`).
        found = usize::try_from(input.prev_out)
            .ok()
            .and_then(|index| transaction.outputs.get(index).cloned());
    }
    found
}

fn put_taproot(members: &mut Members, input: &PsbtInput) {
    members.put_if(
        !input.tap_key_sig.is_empty(),
        "taproot_key_path_sig",
        || hex(&input.tap_key_sig),
    );
    members.put_if(
        !input.tap_script_sigs.is_empty(),
        "taproot_script_path_sigs",
        || {
            list(input.tap_script_sigs.iter().map(|((key, leaf), sig)| {
                let mut out = Value::object();
                put(&mut out, "pubkey", hex(&key.0));
                put(&mut out, "leaf_hash", hex(leaf));
                put(&mut out, "sig", hex(sig));
                out
            }))
        },
    );
    members.put_if(!input.tap_scripts.is_empty(), "taproot_scripts", || {
        list(input.tap_scripts.iter().map(|((script, version), blocks)| {
            let mut out = Value::object();
            put(&mut out, "script", hex(&script.0));
            put(&mut out, "leaf_ver", Value::uint((*version).into()));
            let blocks = list(blocks.iter().map(|block| hex(&block.0)));
            put(&mut out, "control_blocks", blocks);
            out
        }))
    });
    members.put_if(
        !input.tap_bip32_paths.is_empty(),
        "taproot_bip32_derivs",
        || taproot_bip32_derivs(&input.tap_bip32_paths),
    );
    members.put_internal_key(&input.tap_internal_key);
    members.put_if(
        input.tap_merkle_root != [0; 32],
        "taproot_merkle_root",
        || hex(&input.tap_merkle_root),
    );
    members.put_if(
        !input.musig2_participants.is_empty(),
        "musig2_participant_pubkeys",
        || participants(&input.musig2_participants),
    );
    members.put_if(
        !input.musig2_pub_nonces.is_empty(),
        "musig2_pubnonces",
        || shares(&input.musig2_pub_nonces, "pubnonce"),
    );
    members.put_if(
        !input.musig2_partial_sigs.is_empty(),
        "musig2_partial_sigs",
        || shares(&input.musig2_partial_sigs, "partial_sig"),
    );
}

/// An input, and the output that it spends.
fn input_to_value(input: &PsbtInput, params: &'static AddressParams) -> (Value, Option<TxOut>) {
    let mut members = Members {
        out: Value::object(),
        params,
    };
    let utxo = put_utxos(&mut members, input);
    members.put_if(!input.partial_sigs.is_empty(), "partial_signatures", || {
        hex_pairs(
            input
                .partial_sigs
                .values()
                .map(|pair| (pair.pub_key.as_bytes(), &pair.signature[..])),
        )
    });
    if let Some(sighash) = input.sighash_type {
        members.put("sighash", Value::str(sighash_to_str(sighash)));
    }
    members.put_script("redeem_script", &input.redeem_script);
    members.put_script("witness_script", &input.witness_script);
    members.put_if(!input.hd_keypaths.is_empty(), "bip32_derivs", || {
        bip32_derivs(&input.hd_keypaths)
    });
    members.put_if(
        !input.final_script_sig.is_empty(),
        "final_scriptSig",
        || {
            let mut out = Value::object();
            let script = &input.final_script_sig;
            put(&mut out, "asm", Value::str(script_to_asm(script, true)));
            put(&mut out, "hex", hex(script.as_bytes()));
            out
        },
    );
    members.put_if(
        !input.final_script_witness.is_empty(),
        "final_scriptwitness",
        || list(input.final_script_witness.iter().map(|item| hex(item))),
    );
    members.put_if(
        !input.ripemd160_preimages.is_empty(),
        "ripemd160_preimages",
        || preimages(&input.ripemd160_preimages),
    );
    members.put_if(
        !input.sha256_preimages.is_empty(),
        "sha256_preimages",
        || preimages(&input.sha256_preimages),
    );
    members.put_if(
        !input.hash160_preimages.is_empty(),
        "hash160_preimages",
        || preimages(&input.hash160_preimages),
    );
    members.put_if(
        !input.hash256_preimages.is_empty(),
        "hash256_preimages",
        || preimages(&input.hash256_preimages),
    );
    if input.version() == PsbtVersion::V2 {
        let txid = Value::str(input.prev_txid.to_string());
        members.put("previous_txid", txid);
        members.put("previous_vout", Value::uint(input.prev_out.into()));
        for (name, number) in [
            ("sequence", input.sequence),
            ("time_locktime", input.time_locktime),
            ("height_locktime", input.height_locktime),
        ] {
            if let Some(number) = number {
                members.put(name, Value::uint(number.into()));
            }
        }
    }
    put_taproot(&mut members, input);
    members.put_rest(&input.proprietary, &input.unknown);
    (members.out, utxo)
}

fn output_to_value(output: &PsbtOutput, params: &'static AddressParams) -> Value {
    let mut members = Members {
        out: Value::object(),
        params,
    };
    members.put_script("redeem_script", &output.redeem_script);
    members.put_script("witness_script", &output.witness_script);
    members.put_if(!output.hd_keypaths.is_empty(), "bip32_derivs", || {
        bip32_derivs(&output.hd_keypaths)
    });
    if output.version() == PsbtVersion::V2 {
        members.put("amount", value_from_amount(output.amount));
        let script = script_to_value(&output.script, true, params);
        members.put("script", script);
    }
    members.put_internal_key(&output.tap_internal_key);
    members.put_if(!output.tap_tree.is_empty(), "taproot_tree", || {
        let leaves = output.tap_tree.leaves().iter();
        list(leaves.map(|(depth, version, script)| {
            let mut out = Value::object();
            put(&mut out, "depth", Value::uint((*depth).into()));
            put(&mut out, "leaf_ver", Value::uint((*version).into()));
            put(&mut out, "script", hex(&script.0));
            out
        }))
    });
    members.put_if(
        !output.tap_bip32_paths.is_empty(),
        "taproot_bip32_derivs",
        || taproot_bip32_derivs(&output.tap_bip32_paths),
    );
    members.put_if(
        !output.musig2_participants.is_empty(),
        "musig2_participant_pubkeys",
        || participants(&output.musig2_participants),
    );
    members.put_rest(&output.proprietary, &output.unknown);
    members.out
}

/// The sum, if it and what is added are amounts.
fn add(sum: Option<i64>, value: i64) -> Option<i64> {
    let added = sum?.checked_add(value)?;
    (money_range(value) && money_range(added)).then_some(added)
}

/// The result of `decodepsbt`.
pub(super) fn psbt_to_value(
    psbt: &PartiallySignedTransaction,
    params: &'static AddressParams,
) -> Value {
    let mut result = Value::object();
    // There is one for every PSBT of version 0.
    if psbt.version() == PsbtVersion::V0
        && let Some(transaction) = psbt.unsigned_tx()
    {
        let transaction = tx_to_value(&transaction, params, &|_| false);
        put(&mut result, "tx", transaction);
    }

    let mut xpubs = Value::array();
    for (origin, keys) in &psbt.xpubs {
        for code in keys
            .iter()
            .filter_map(|key| key.key().encode_with_version())
        {
            let mut out = Value::object();
            put(&mut out, "xpub", Value::str(encode_base58_check(&code)));
            put_origin(&mut out, origin);
            let _ = xpubs.push(out);
        }
    }
    put(&mut result, "global_xpubs", xpubs);

    if psbt.version() == PsbtVersion::V2 {
        put(
            &mut result,
            "tx_version",
            Value::uint(psbt.tx_version.into()),
        );
        if let Some(lock_time) = psbt.fallback_locktime {
            put(
                &mut result,
                "fallback_locktime",
                Value::uint(lock_time.into()),
            );
        }
        put(&mut result, "input_count", size(psbt.inputs.len()));
        put(&mut result, "output_count", size(psbt.outputs.len()));
        if let Some(flags) = psbt.tx_modifiable {
            for (name, flag) in [
                ("inputs_modifiable", TxModifiable::INPUTS),
                ("outputs_modifiable", TxModifiable::OUTPUTS),
                ("has_sighash_single", TxModifiable::SIGHASH_SINGLE),
            ] {
                put(&mut result, name, Value::bool(flags.has(flag)));
            }
        }
    }
    let version = psbt.version().number();
    put(&mut result, "psbt_version", Value::uint(version.into()));
    put(&mut result, "proprietary", proprietary(&psbt.proprietary));
    put(&mut result, "unknown", unknown(&psbt.unknown));

    let mut total_in = Some(0);
    let mut inputs = Value::array();
    for input in &psbt.inputs {
        let (value, utxo) = input_to_value(input, params);
        let _ = inputs.push(value);
        total_in = utxo.and_then(|utxo| add(total_in, utxo.value));
    }
    put(&mut result, "inputs", inputs);

    let mut total_out = Some(0);
    let mut outputs = Value::array();
    for output in &psbt.outputs {
        let _ = outputs.push(output_to_value(output, params));
        total_out = add(total_out, output.amount);
    }
    put(&mut result, "outputs", outputs);
    if let (Some(total_in), Some(total_out)) = (total_in, total_out) {
        let fee = total_in.saturating_sub(total_out);
        put(&mut result, "fee", value_from_amount(fee));
    }
    result
}
