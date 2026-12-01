//! Scripts as bytes: `CScript`, `CScriptNum` and the reader of opcodes (`core:src/script/script.h`,
//! `core:src/script/script.cpp`). Nothing here runs a script.

use std::cmp::Ordering;
use std::fmt;

use crate::hash::{hash160, sha256};
use crate::opcode::{
    MAX_OPCODE, OP_0, OP_1, OP_16, OP_EQUAL, OP_HASH160, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4,
    OP_RETURN,
};

/// `MAX_SCRIPT_ELEMENT_SIZE` (`core:src/script/script.h:29`).
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;

/// `MAX_PUBKEYS_PER_MULTISIG` (`core:src/script/script.h:35`).
pub const MAX_PUBKEYS_PER_MULTISIG: i32 = 20;

/// `MAX_PUBKEYS_PER_MULTI_A` (`core:src/script/script.h:38`).
pub const MAX_PUBKEYS_PER_MULTI_A: usize = 999;

/// `MAX_SCRIPT_SIZE` (`core:src/script/script.h:41`).
pub const MAX_SCRIPT_SIZE: usize = 10_000;

/// `ANNEX_TAG` (`core:src/script/script.h:59`): the first byte of an annex.
pub const ANNEX_TAG: u8 = 0x50;

/// A script: `CScript` (`core:src/script/script.h:405-575`).
///
/// Any bytes are a script. `Debug` shows only how many there are: a script holds keys and hashes of keys.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Script(Vec<u8>);

impl fmt::Debug for Script {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Script(<{} bytes>)", self.0.len())
    }
}

impl Ord for Script {
    /// The order of a `prevector` (`core:src/prevector.h:433-454`): the shorter one first, and then by bytes.
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Script {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<Vec<u8>> for Script {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<&[u8]> for Script {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl Script {
    /// An empty script.
    pub fn new() -> Self {
        Self::default()
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `operator<<(opcodetype)` (`core:src/script/script.h:470-476`): appends an opcode.
    #[must_use]
    pub fn op(mut self, opcode: u8) -> Self {
        self.0.push(opcode);
        self
    }

    /// `operator<<(int64_t)` (`core:src/script/script.h:468`, `push_int64` at `:434-449`): appends a number, as `OP_N` from
    /// -1 to 16 and as a push otherwise.
    #[must_use]
    pub fn int(mut self, n: i64) -> Self {
        match u8::try_from(n.saturating_add(i64::from(OP_1) - 1)) {
            Ok(byte) if n == -1 || (1..=16).contains(&n) => {
                self.0.push(byte);
                self
            }
            _ if n == 0 => self.op(OP_0),
            _ => self.data(&script_num_to_bytes(n)),
        }
    }

    /// `operator<<(std::span)` (`core:src/script/script.h:484-489`, `AppendDataSize` at `:408-426`): appends a push of the
    /// bytes. The size is always said with as few bytes as its length needs; a single byte is pushed as itself and never
    /// as `OP_N`.
    #[must_use]
    pub fn data(mut self, data: &[u8]) -> Self {
        let len = data.len();
        if let Ok(byte) = u8::try_from(len) {
            if byte >= OP_PUSHDATA1 {
                self.0.push(OP_PUSHDATA1);
            }
            self.0.push(byte);
        } else if let Ok(short) = u16::try_from(len) {
            self.0.push(OP_PUSHDATA2);
            self.0.extend_from_slice(&short.to_le_bytes());
        } else {
            // Core's size is a `uint32_t`; nothing pushes 4 GiB.
            self.0.push(OP_PUSHDATA4);
            let size = u32::try_from(len).unwrap_or(u32::MAX);
            self.0.extend_from_slice(&size.to_le_bytes());
        }
        self.0.extend_from_slice(data);
        self
    }

    /// `CScriptID` (`core:src/script/script.cpp:17`): the [`hash160`] of the script, for P2SH.
    pub fn id(&self) -> [u8; 20] {
        hash160(&self.0)
    }

    /// The SHA-256 of the script, for P2WSH (`WitnessV0ScriptHash(const CScript&)`, `core:src/addresstype.cpp:44-47`).
    pub fn witness_id(&self) -> [u8; 32] {
        sha256(&self.0)
    }

    /// A reader at the first opcode.
    pub fn ops(&self) -> Ops<'_> {
        Ops::new(&self.0)
    }

    /// `IsPayToAnchor` (`core:src/script/script.cpp:207-214`).
    pub fn is_pay_to_anchor(&self) -> bool {
        self.0 == [OP_1, 0x02, 0x4e, 0x73]
    }

    /// `IsPayToScriptHash` (`core:src/script/script.cpp:224-231`).
    pub fn is_pay_to_script_hash(&self) -> bool {
        self.0.len() == 23 && matches!(self.0.as_slice(), [OP_HASH160, 0x14, .., OP_EQUAL])
    }

    /// `IsPayToWitnessScriptHash` (`core:src/script/script.cpp:233-239`).
    pub fn is_pay_to_witness_script_hash(&self) -> bool {
        self.0.len() == 34 && self.0.starts_with(&[OP_0, 0x20])
    }

    /// `IsPayToTaproot` (`core:src/script/script.cpp:241-246`).
    pub fn is_pay_to_taproot(&self) -> bool {
        self.0.len() == 34 && self.0.starts_with(&[OP_1, 0x20])
    }

    /// `IsWitnessProgram` (`core:src/script/script.cpp:250-264`): the witness version, 0 to 16, and a program of 2 to 40
    /// bytes.
    pub fn witness_program(&self) -> Option<(u8, &[u8])> {
        let [opcode, size, program @ ..] = self.0.as_slice() else {
            return None;
        };
        if !(4..=42).contains(&self.0.len()) || usize::from(*size) != program.len() {
            return None;
        }
        Some((decode_op_n(*opcode)?, program))
    }

    /// `IsPushOnly` (`core:src/script/script.cpp:266-286`): whether every opcode is at most `OP_16`.
    pub fn is_push_only(&self) -> bool {
        self.ops().is_push_only()
    }

    /// `HasValidOps` (`core:src/script/script.cpp:300-311`): whether every opcode is known and no push is above 520 bytes.
    pub fn has_valid_ops(&self) -> bool {
        let mut ops = self.ops();
        while !ops.is_at_end() {
            match ops.get_op() {
                Some((opcode, data))
                    if opcode <= MAX_OPCODE && data.len() <= MAX_SCRIPT_ELEMENT_SIZE => {}
                _ => return false,
            }
        }
        true
    }

    /// `IsUnspendable` (`core:src/script/script.h:564-567`).
    pub fn is_unspendable(&self) -> bool {
        self.0.first() == Some(&OP_RETURN) || self.0.len() > MAX_SCRIPT_SIZE
    }
}

/// `DecodeOP_N` (`core:src/script/script.h:508-514`): the number of `OP_0` or `OP_1` to `OP_16`, `None` where Core asserts.
pub fn decode_op_n(opcode: u8) -> Option<u8> {
    match opcode {
        OP_0 => Some(0),
        OP_1..=OP_16 => Some(opcode - (OP_1 - 1)),
        _ => None,
    }
}

/// `EncodeOP_N` (`core:src/script/script.h:515-521`): the opcode of a number up to 16, `None` where Core asserts.
pub fn encode_op_n(n: u8) -> Option<u8> {
    match n {
        0 => Some(OP_0),
        1..=16 => Some(OP_1 - 1 + n),
        _ => None,
    }
}

/// A position in a script: an iterator and the end, as `GetScriptOp` takes them.
#[derive(Clone)]
pub struct Ops<'a> {
    script: &'a [u8],
    position: usize,
}

impl<'a> Ops<'a> {
    /// A reader at the start of a script's bytes.
    pub fn new(script: &'a [u8]) -> Self {
        Self {
            script,
            position: 0,
        }
    }

    /// How many bytes have been read. After a failure this is past the parts of the opcode that could be read, as Core
    /// leaves its iterator (`core:src/script/script.cpp:324`, `:338`, `:345`, `:352`).
    pub fn position(&self) -> usize {
        self.position
    }

    /// Whether the position is the end.
    pub fn is_at_end(&self) -> bool {
        self.position >= self.script.len()
    }

    /// The bytes not read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.script.get(self.position..).unwrap_or_default()
    }

    /// Reads `len` bytes, or leaves the position as it is.
    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let head = self.rest().get(..len)?;
        self.position = self.position.saturating_add(len);
        Some(head)
    }

    /// A little-endian number of `len` bytes.
    fn number(&mut self, len: usize) -> Option<usize> {
        let bytes = self.take(len)?;
        bytes.iter().rev().try_fold(0usize, |n, &byte| {
            n.checked_mul(256)?.checked_add(usize::from(byte))
        })
    }

    /// `GetScriptOp` (`core:src/script/script.cpp:313-363`): the next opcode and the bytes it pushes. `None` at the end, and
    /// for a push of more bytes than there are.
    pub fn get_op(&mut self) -> Option<(u8, &'a [u8])> {
        let opcode = match self.take(1)? {
            [opcode] => *opcode,
            _ => return None,
        };
        let size = match opcode {
            0..OP_PUSHDATA1 => usize::from(opcode),
            OP_PUSHDATA1 => self.number(1)?,
            OP_PUSHDATA2 => self.number(2)?,
            OP_PUSHDATA4 => self.number(4)?,
            _ => 0,
        };
        Some((opcode, self.take(size)?))
    }

    /// `IsPushOnly` from here (`core:src/script/script.cpp:266-281`).
    pub fn is_push_only(mut self) -> bool {
        while !self.is_at_end() {
            match self.get_op() {
                Some((opcode, _)) if opcode <= OP_16 => {}
                _ => return false,
            }
        }
        true
    }
}

/// `IsOpSuccess` (`core:src/script/script.cpp:365-371`): the opcodes that make a tapscript succeed.
pub fn is_op_success(opcode: u8) -> bool {
    matches!(
        opcode,
        80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254
    )
}

/// `CheckMinimalPush` (`core:src/script/script.cpp:373-396`): whether `opcode` is the shortest way to push the bytes. Core
/// asserts that the opcode is at most `OP_PUSHDATA4`; another one is never minimal here.
pub fn check_minimal_push(data: &[u8], opcode: u8) -> bool {
    if opcode > OP_PUSHDATA4 {
        return false;
    }
    match data {
        [] => opcode == OP_0,
        // Should have used `OP_1` to `OP_16`, or `OP_1NEGATE`.
        [1..=16 | 0x81] => false,
        _ if data.len() <= 75 => usize::from(opcode) == data.len(),
        _ if data.len() <= 255 => opcode == OP_PUSHDATA1,
        _ if data.len() <= 65535 => opcode == OP_PUSHDATA2,
        _ => true,
    }
}

/// `CScriptNum::serialize` (`core:src/script/script.h:342-373`): little-endian, with the sign in the last byte's highest
/// bit, and no bytes for 0.
pub fn script_num_to_bytes(value: i64) -> Vec<u8> {
    let mut out: Vec<u8> = value.unsigned_abs().to_le_bytes().to_vec();
    while out.last() == Some(&0) {
        out.pop();
    }
    let sign = if value < 0 { 0x80 } else { 0 };
    match out.last_mut() {
        None => {}
        Some(last) if *last & 0x80 != 0 => out.push(sign),
        Some(last) => *last |= sign,
    }
    out
}

/// Why bytes are not a script number. `Display` is the text of Core's exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptNumError {
    /// More bytes than allowed (`core:src/script/script.h:250`).
    Overflow,
    /// Not the shortest form (`core:src/script/script.h:266`).
    NonMinimal,
}

impl fmt::Display for ScriptNumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Overflow => "script number overflow",
            Self::NonMinimal => "non-minimally encoded script number",
        })
    }
}

impl std::error::Error for ScriptNumError {}

/// `CScriptNum(vch, fRequireMinimal)` with its default limit of 4 bytes (`core:src/script/script.h:244-271`, `set_vch` at
/// `:376-391`).
pub fn script_num_from_bytes(bytes: &[u8], require_minimal: bool) -> Result<i64, ScriptNumError> {
    if bytes.len() > 4 {
        return Err(ScriptNumError::Overflow);
    }
    let Some((&last, rest)) = bytes.split_last() else {
        return Ok(0);
    };
    // The last byte's bits other than the sign must not be zero, unless the sign bit could not be in the byte before.
    if require_minimal && last & 0x7f == 0 && rest.last().is_none_or(|before| before & 0x80 == 0) {
        return Err(ScriptNumError::NonMinimal);
    }
    let magnitude = rest.iter().rev().fold(i64::from(last & 0x7f), |n, &byte| {
        (n << 8) | i64::from(byte)
    });
    Ok(if last & 0x80 != 0 {
        -magnitude
    } else {
        magnitude
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::{OP_1NEGATE, OP_CHECKSIG, OP_DUP, OP_INVALIDOPCODE, OP_NOP10};

    #[test]
    fn numbers_round_trip() {
        for (value, bytes) in [
            (0, &[][..]),
            (1, &[1]),
            (-1, &[0x81]),
            (127, &[0x7f]),
            (-127, &[0xff]),
            (128, &[0x80, 0]),
            (-128, &[0x80, 0x80]),
            (255, &[0xff, 0]),
            (256, &[0, 1]),
            (-256, &[0, 0x81]),
            (0x7fff_ffff, &[0xff, 0xff, 0xff, 0x7f]),
            (-0x7fff_ffff, &[0xff, 0xff, 0xff, 0xff]),
        ] {
            assert_eq!(script_num_to_bytes(value), bytes);
            assert_eq!(script_num_from_bytes(bytes, true), Ok(value));
        }
        assert_eq!(script_num_to_bytes(0x8000_0000), [0, 0, 0, 0x80, 0]);
        assert_eq!(
            script_num_to_bytes(i64::MIN),
            [0, 0, 0, 0, 0, 0, 0, 0x80, 0x80]
        );
        assert_eq!(
            script_num_from_bytes(&[0; 5], false),
            Err(ScriptNumError::Overflow)
        );
        for bytes in [&[0][..], &[0x80], &[1, 0], &[1, 0x80]] {
            assert_eq!(
                script_num_from_bytes(bytes, true),
                Err(ScriptNumError::NonMinimal)
            );
            assert!(script_num_from_bytes(bytes, false).is_ok());
        }
    }

    #[test]
    fn pushes_by_size() {
        for (len, head) in [
            (0usize, &[0][..]),
            (1, &[1]),
            (75, &[75]),
            (76, &[0x4c, 76]),
            (255, &[0x4c, 255]),
            (256, &[0x4d, 0, 1]),
            (65535, &[0x4d, 0xff, 0xff]),
            (65536, &[0x4e, 0, 0, 1, 0]),
        ] {
            // Not a byte that has an opcode of its own.
            let data = vec![0x77; len];
            let script = Script::new().data(&data);
            assert!(script.as_bytes().starts_with(head));
            assert_eq!(script.len(), head.len() + len);
            let mut ops = script.ops();
            let (opcode, pushed) = ops.get_op().unwrap();
            assert_eq!(pushed, data);
            assert!(check_minimal_push(pushed, opcode));
            assert!(ops.is_at_end());
            assert_eq!(ops.get_op(), None);
        }
        assert_eq!(
            Script::new()
                .int(-1)
                .int(0)
                .int(1)
                .int(16)
                .int(17)
                .as_bytes(),
            [OP_1NEGATE, 0, 0x51, 0x60, 1, 17]
        );
        assert_eq!(Script::new().int(-2).as_bytes(), [1, 0x82]);
        assert_eq!(Script::new().int(i64::MAX).len(), 9);
        assert_eq!(Script::new().int(i64::MIN).len(), 10);
    }

    #[test]
    fn a_failed_read_advances_like_core() {
        for (bytes, position) in [
            (&[][..], 0),
            (&[2, 1], 1),
            (&[0x4c], 1),
            (&[0x4c, 2, 1], 2),
            (&[0x4d, 1], 1),
            (&[0x4d, 1, 0], 3),
            (&[0x4e, 1, 0, 0], 1),
            (&[0x4e, 0xff, 0xff, 0xff, 0xff], 5),
        ] {
            let mut ops = Ops::new(bytes);
            assert_eq!(ops.get_op(), None);
            assert_eq!(ops.position(), position);
            assert!(bytes.is_empty() || !Script::from(bytes).has_valid_ops());
        }
    }

    #[test]
    fn order_is_by_length_first() {
        let mut scripts = [&[2][..], &[1, 1], &[0, 3], &[], &[1]].map(Script::from);
        scripts.sort();
        assert_eq!(
            scripts.map(Script::into_bytes),
            [vec![], vec![1], vec![2], vec![0, 3], vec![1, 1]]
        );
    }

    #[test]
    fn op_n() {
        for n in 0..=16 {
            assert_eq!(encode_op_n(n).and_then(decode_op_n), Some(n));
        }
        assert_eq!(encode_op_n(17), None);
        for opcode in [1, OP_1NEGATE, 0x50, 0x61, 0xff] {
            assert_eq!(decode_op_n(opcode), None);
        }
    }

    #[test]
    fn valid_ops_and_push_only() {
        assert!(Script::from(&[OP_DUP, OP_NOP10][..]).has_valid_ops());
        assert!(!Script::from(&[OP_INVALIDOPCODE][..]).has_valid_ops());
        assert!(!Script::from(&[OP_NOP10 + 1][..]).has_valid_ops());
        assert!(Script::new().data(&[0; 520]).has_valid_ops());
        assert!(!Script::new().data(&[0; 521]).has_valid_ops());
        assert!(Script::from(&[0x50, 0x60, 1, 0xff][..]).is_push_only());
        assert!(!Script::from(&[0x61][..]).is_push_only());
        assert!(!Script::from(&[2, 0][..]).is_push_only());
        assert!(Script::new().is_push_only());
        assert!(Script::from(&[OP_RETURN][..]).is_unspendable());
        assert!(!Script::from(&[OP_CHECKSIG; 10_000][..]).is_unspendable());
        assert!(Script::from(&[OP_CHECKSIG; 10_001][..]).is_unspendable());
        assert_eq!(
            format!("{:?}", Script::new().data(&[0xab; 33])),
            "Script(<34 bytes>)"
        );
    }
}
