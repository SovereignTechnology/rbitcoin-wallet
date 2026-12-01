//! What a scriptPubKey is: `Solver` (`core:src/script/solver.h`, `core:src/script/solver.cpp`).

use crate::opcode::{
    OP_1, OP_16, OP_CHECKMULTISIG, OP_CHECKSIG, OP_CHECKSIGADD, OP_DUP, OP_EQUALVERIFY, OP_FALSE,
    OP_HASH160, OP_NUMEQUAL, OP_PUSHDATA4, OP_RETURN,
};
use crate::pubkey::{COMPRESSED_SIZE, PubKey, SIZE};
use crate::script::{
    MAX_PUBKEYS_PER_MULTI_A, MAX_PUBKEYS_PER_MULTISIG, Ops, Script, check_minimal_push,
    decode_op_n, script_num_from_bytes,
};

/// The kind of a scriptPubKey: `TxoutType` (`core:src/script/solver.h:22-35`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TxoutType {
    /// None of the others.
    NonStandard,
    /// Pay to anchor.
    Anchor,
    /// A public key and `OP_CHECKSIG`.
    PubKey,
    /// P2PKH.
    PubKeyHash,
    /// P2SH.
    ScriptHash,
    /// A bare multisig.
    Multisig,
    /// `OP_RETURN` with pushes.
    NullData,
    /// P2WSH.
    WitnessV0ScriptHash,
    /// P2WPKH.
    WitnessV0KeyHash,
    /// P2TR.
    WitnessV1Taproot,
    /// A witness program of another version or size.
    WitnessUnknown,
}

impl TxoutType {
    /// `GetTxnOutputType` (`core:src/script/solver.cpp:18-34`): the name in RPC answers.
    pub fn name(self) -> &'static str {
        match self {
            Self::NonStandard => "nonstandard",
            Self::PubKey => "pubkey",
            Self::PubKeyHash => "pubkeyhash",
            Self::ScriptHash => "scripthash",
            Self::Multisig => "multisig",
            Self::NullData => "nulldata",
            Self::Anchor => "anchor",
            Self::WitnessV0KeyHash => "witness_v0_keyhash",
            Self::WitnessV0ScriptHash => "witness_v0_scripthash",
            Self::WitnessV1Taproot => "witness_v1_taproot",
            Self::WitnessUnknown => "witness_unknown",
        }
    }
}

/// `MatchPayToPubkey` (`core:src/script/solver.cpp:36-47`).
fn match_pay_to_pubkey(script: &[u8]) -> Option<&[u8]> {
    let [size, key @ .., OP_CHECKSIG] = script else {
        return None;
    };
    ((key.len() == SIZE || key.len() == COMPRESSED_SIZE)
        && usize::from(*size) == key.len()
        && PubKey::valid_size(key))
    .then_some(key)
}

/// `MatchPayToPubkeyHash` (`core:src/script/solver.cpp:49-56`).
fn match_pay_to_pubkey_hash(script: &[u8]) -> Option<&[u8]> {
    match script {
        [
            OP_DUP,
            OP_HASH160,
            20,
            hash @ ..,
            OP_EQUALVERIFY,
            OP_CHECKSIG,
        ] => (hash.len() == 20).then_some(hash),
        _ => None,
    }
}

/// `IsPushdataOp` (`core:src/script/solver.h:40-43`).
pub fn is_pushdata_op(opcode: u8) -> bool {
    opcode > OP_FALSE && opcode <= OP_PUSHDATA4
}

/// `GetScriptNumber` (`core:src/script/solver.cpp:66-83`): a minimally encoded number from `min` to `max`, as `OP_N` or as a
/// push.
fn script_number(opcode: u8, data: &[u8], min: i32, max: i32) -> Option<i32> {
    let count = match opcode {
        // `IsSmallInteger` (`core:src/script/solver.cpp:59-62`).
        OP_1..=OP_16 => i32::from(decode_op_n(opcode)?),
        _ if is_pushdata_op(opcode) => {
            if !check_minimal_push(data, opcode) {
                return None;
            }
            // At most 4 bytes, of which one bit is the sign.
            i32::try_from(script_num_from_bytes(data, true).ok()?).ok()?
        }
        _ => return None,
    };
    (min..=max).contains(&count).then_some(count)
}

/// `MatchMultisig` (`core:src/script/solver.cpp:85-105`): the number of signatures and the keys.
fn match_multisig(script: &[u8]) -> Option<(i32, Vec<&[u8]>)> {
    if script.last() != Some(&OP_CHECKMULTISIG) {
        return None;
    }
    let mut ops = Ops::new(script);
    let (opcode, data) = ops.get_op()?;
    let required = script_number(opcode, data, 1, MAX_PUBKEYS_PER_MULTISIG)?;
    let mut keys = Vec::new();
    // Core's loop ends at the first element that is not a key, or when nothing can be read; that leaves an opcode which
    // is no number.
    let (opcode, data) = loop {
        let (opcode, data) = ops.get_op()?;
        if !PubKey::valid_size(data) {
            break (opcode, data);
        }
        keys.push(data);
    };
    let count = script_number(opcode, data, required, MAX_PUBKEYS_PER_MULTISIG)?;
    (usize::try_from(count).ok() == Some(keys.len()) && ops.rest().len() == 1)
        .then_some((required, keys))
}

/// `MatchMultiA` (`core:src/script/solver.cpp:107-139`): the threshold and the keys of a `multi_a` tapscript.
pub fn match_multi_a(script: &Script) -> Option<(i32, Vec<[u8; 32]>)> {
    let bytes = script.as_bytes();
    if bytes.first() != Some(&32) || bytes.last() != Some(&OP_NUMEQUAL) {
        return None;
    }
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut rest = bytes;
    while let Some((element, tail)) = rest.split_first_chunk::<34>() {
        let [32, key @ .., opcode] = element else {
            return None;
        };
        let expected = if keys.is_empty() {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGADD
        };
        if *opcode != expected {
            return None;
        }
        keys.push(*key);
        rest = tail;
    }
    if keys.is_empty() || keys.len() > MAX_PUBKEYS_PER_MULTI_A {
        return None;
    }
    let mut ops = Ops::new(rest);
    let (opcode, data) = ops.get_op()?;
    if ops.rest() != [OP_NUMEQUAL] {
        return None;
    }
    let max = i32::try_from(keys.len()).ok()?;
    Some((script_number(opcode, data, 1, max)?, keys))
}

/// `Solver` (`core:src/script/solver.cpp:141-211`): the kind of a script and the parts it was recognized by:
///
/// * `PubKey`: the key. `PubKeyHash`, `ScriptHash`, `WitnessV0*`, `WitnessV1Taproot`: the hash or output key.
/// * `Multisig`: the number of signatures in one byte, the keys, the number of keys in one byte.
/// * `WitnessUnknown`: the version in one byte, and the program.
/// * `Anchor`, `NullData`, `NonStandard`: none.
pub fn solve(script: &Script) -> (TxoutType, Vec<Vec<u8>>) {
    let bytes = script.as_bytes();
    if script.is_pay_to_script_hash() {
        let hash = bytes.get(2..22).unwrap_or_default();
        return (TxoutType::ScriptHash, vec![hash.to_vec()]);
    }
    if let Some((version, program)) = script.witness_program() {
        return match (version, program.len()) {
            (0, 20) => (TxoutType::WitnessV0KeyHash, vec![program.to_vec()]),
            (0, 32) => (TxoutType::WitnessV0ScriptHash, vec![program.to_vec()]),
            (1, 32) => (TxoutType::WitnessV1Taproot, vec![program.to_vec()]),
            _ if script.is_pay_to_anchor() => (TxoutType::Anchor, Vec::new()),
            (0, _) => (TxoutType::NonStandard, Vec::new()),
            _ => (
                TxoutType::WitnessUnknown,
                vec![vec![version], program.to_vec()],
            ),
        };
    }
    // "Provably prunable, data-carrying output": what is pushed does not matter.
    if let [OP_RETURN, rest @ ..] = bytes
        && Ops::new(rest).is_push_only()
    {
        return (TxoutType::NullData, Vec::new());
    }
    if let Some(key) = match_pay_to_pubkey(bytes) {
        return (TxoutType::PubKey, vec![key.to_vec()]);
    }
    if let Some(hash) = match_pay_to_pubkey_hash(bytes) {
        return (TxoutType::PubKeyHash, vec![hash.to_vec()]);
    }
    if let Some((required, keys)) = match_multisig(bytes) {
        // Both are from 1 to 20.
        let byte = |n: i32| vec![u8::try_from(n).unwrap_or(0)];
        let count = i32::try_from(keys.len()).unwrap_or(0);
        let mut solutions = Vec::with_capacity(keys.len().saturating_add(2));
        solutions.push(byte(required));
        solutions.extend(keys.into_iter().map(<[u8]>::to_vec));
        solutions.push(byte(count));
        return (TxoutType::Multisig, solutions);
    }
    (TxoutType::NonStandard, Vec::new())
}

/// `GetScriptForRawPubKey` (`core:src/script/solver.cpp:213-216`).
pub fn script_for_raw_pub_key(key: &PubKey) -> Script {
    Script::new().data(key.as_bytes()).op(OP_CHECKSIG)
}

/// `GetScriptForMultisig` (`core:src/script/solver.cpp:218-228`).
pub fn script_for_multisig(required: i32, keys: &[PubKey]) -> Script {
    let script = keys
        .iter()
        .fold(Script::new().int(i64::from(required)), |script, key| {
            script.data(key.as_bytes())
        });
    script
        .int(i64::try_from(keys.len()).unwrap_or(i64::MAX))
        .op(OP_CHECKMULTISIG)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pubkey::XOnlyPubKey;

    #[test]
    fn multi_a() {
        let key = |n: u8| [n; 32];
        let build = |threshold: i64, keys: u8| {
            let mut script = Script::new();
            for n in 0..keys {
                script = script
                    .data(&key(n))
                    .op(if n == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
            }
            script.int(threshold).op(OP_NUMEQUAL)
        };
        for keys in 1..40u8 {
            for threshold in 1..=i64::from(keys) {
                let expected: Vec<[u8; 32]> = (0..keys).map(key).collect();
                let (found, found_keys) = match_multi_a(&build(threshold, keys)).unwrap();
                assert_eq!((i64::from(found), found_keys), (threshold, expected));
            }
            assert!(match_multi_a(&build(0, keys)).is_none());
            assert!(match_multi_a(&build(i64::from(keys) + 1, keys)).is_none());
        }
        assert!(match_multi_a(&build(1, 0)).is_none());
        // The last opcode, the opcode between, a byte too many, a threshold that is not minimal.
        let good = build(2, 3).into_bytes();
        for (index, value) in [
            (good.len() - 1, OP_CHECKSIG),
            (33, OP_CHECKSIGADD),
            (67, OP_CHECKSIG),
            (34, 33),
        ] {
            let mut bad = good.clone();
            bad[index] = value;
            assert!(match_multi_a(&Script::from(bad)).is_none());
        }
        let long = Script::new()
            .data(&key(0))
            .op(OP_CHECKSIG)
            .op(1)
            .op(1)
            .op(OP_NUMEQUAL);
        assert!(match_multi_a(&long).is_none());
        let long = Script::new()
            .data(&key(0))
            .op(OP_CHECKSIG)
            .int(1)
            .op(OP_NUMEQUAL)
            .op(OP_NUMEQUAL);
        assert!(match_multi_a(&long).is_none());
    }

    #[test]
    fn multisig_limits() {
        let keys = |n: usize| vec![XOnlyPubKey([7; 32]).even_pub_key(); n];
        for n in 1..=20usize {
            let (kind, solutions) = solve(&script_for_multisig(1, &keys(n)));
            assert_eq!((kind, solutions.len()), (TxoutType::Multisig, n + 2));
            assert_eq!(solutions[n + 1], [u8::try_from(n).unwrap()]);
        }
        for (required, count) in [(1, 21), (0, 1), (2, 1), (1, 0), (21, 21), (-1, 2)] {
            let script = script_for_multisig(required, &keys(count));
            assert_eq!(solve(&script).0, TxoutType::NonStandard);
        }
        // 17 as a push is a number; 16 as a push is not minimal.
        let script = script_for_multisig(17, &keys(17));
        assert_eq!(solve(&script).0, TxoutType::Multisig);
        let mut bytes = vec![1, 16];
        bytes.extend_from_slice(&script_for_multisig(16, &keys(16)).as_bytes()[1..]);
        assert_eq!(solve(&Script::from(bytes)).0, TxoutType::NonStandard);
    }

    #[test]
    fn names() {
        assert_eq!(TxoutType::NonStandard.name(), "nonstandard");
        assert_eq!(TxoutType::WitnessV1Taproot.name(), "witness_v1_taproot");
    }
}
