//! `core:src/test/script_segwit_tests.cpp`. The functions are in `rbw-keys`; the interpreter is built on them.

use rbw_keys::Script;
use rbw_keys::opcode::{
    OP_0, OP_1, OP_1NEGATE, OP_5, OP_16, OP_NOP, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4,
};

/// The bytes and 32 zero bytes.
fn with_hash(start: &[u8]) -> Script {
    let mut bytes = start.to_vec();
    bytes.extend_from_slice(&[0; 32]);
    Script::from(bytes)
}

const PUSHDATA: [&[u8]; 3] = [
    &[OP_0, OP_PUSHDATA1, 32],
    &[OP_0, OP_PUSHDATA2, 32, 0],
    &[OP_0, OP_PUSHDATA4, 32, 0, 0, 0],
];

#[test]
fn is_pay_to_witness_script_hash() {
    let is = |script: Script| script.is_pay_to_witness_script_hash();
    assert!(is(Script::new().op(OP_0).data(&[0; 32])));
    assert!(is(with_hash(&[OP_0, 32])));
    assert!(!is(Script::new().op(OP_1).data(&[0; 32])));
    assert!(!is(Script::new().op(OP_0).data(&[0; 20])));
    assert!(!is(Script::new().op(OP_0).op(OP_NOP).data(&[0; 32])));
    assert!(!is(Script::new()));
    for start in PUSHDATA {
        assert!(!is(with_hash(start)));
    }
}

#[test]
fn is_witness_program() {
    let mut program = vec![42, 18];
    let script = Script::new().op(OP_0).data(&program);
    assert_eq!(script.witness_program(), Some((0, program.as_slice())));
    program.resize(40, 0);
    let script = Script::new().op(OP_16).data(&program);
    assert_eq!(script.witness_program(), Some((16, program.as_slice())));
    assert_eq!(
        with_hash(&[OP_5, 32]).witness_program(),
        Some((5, &[0; 32][..]))
    );
    for script in [
        Script::new().op(OP_1NEGATE).data(&[0; 10]),
        Script::new().op(OP_0).data(&[0; 1]),
        Script::new().op(OP_0).data(&[0; 41]),
        Script::new().op(OP_0).op(OP_NOP).data(&[0; 10]),
        Script::new(),
    ]
    .into_iter()
    .chain(PUSHDATA.map(with_hash))
    {
        assert!(script.witness_program().is_none());
    }
}
