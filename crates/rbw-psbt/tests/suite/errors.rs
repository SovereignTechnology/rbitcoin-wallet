//! Every text of an error, and which of two comes first.

use rbw_coreutil::{encode_base64, hex_str};
use rbw_keys::serialize::DeserializeError;
use rbw_psbt::{DecodeError, ParseError, PsbtError, decode_base64_psbt, decode_raw_psbt};

use crate::bytes::{
    compact, global_v0, global_v2, input_v2, map, no_point, output_v2, psbt, pub_key, raw, record,
    signature, transaction,
};

const END: &str = "SpanReader::read(): end of data";
const SIZE: &str = "Size of value was not the stated size";
const NON_CANONICAL: &str = "non-canonical ReadCompactSize()";
const TOO_LARGE: &str = "ReadCompactSize(): size too large";

/// What is said of these bytes, without what libstdc++ adds.
fn refusal(bytes: &[u8]) -> String {
    let error = decode_raw_psbt(bytes).expect_err("not a PSBT");
    let text = error.to_string();
    let DecodeError::Parse(parse) = error else {
        panic!("{text}");
    };
    assert_eq!(text, format!("{parse}: iostream error"));
    parse.to_string()
}

fn accepted(bytes: &[u8]) {
    if let Err(error) = decode_raw_psbt(bytes) {
        panic!("{error}");
    }
}

/// A global map, and nothing after it.
fn global(records: &[Vec<u8>]) -> String {
    refusal(&psbt(&[map(records)]))
}

fn input_v0(records: &[Vec<u8>]) -> Vec<u8> {
    psbt(&[map(&global_v0()), map(records), map(&[])])
}

/// What is said of an input in version 0, and of the same records in version 2.
fn input(records: &[Vec<u8>]) -> String {
    let zero = refusal(&input_v0(records));
    let mut two = input_v2();
    two.extend_from_slice(records);
    assert_eq!(refusal(&psbt(&[map(&global_v2(1, 0)), map(&two)])), zero);
    zero
}

fn input_two(records: &[Vec<u8>]) -> String {
    refusal(&psbt(&[map(&global_v2(1, 0)), map(records)]))
}

fn output_v0(records: &[Vec<u8>]) -> Vec<u8> {
    psbt(&[map(&global_v0()), map(&[]), map(records)])
}

fn output(records: &[Vec<u8>]) -> String {
    let zero = refusal(&output_v0(records));
    let mut two = output_v2();
    two.extend_from_slice(records);
    assert_eq!(refusal(&psbt(&[map(&global_v2(0, 1)), map(&two)])), zero);
    zero
}

fn output_two(records: &[Vec<u8>]) -> String {
    refusal(&psbt(&[map(&global_v2(0, 1)), map(records)]))
}

#[test]
fn decoding() {
    for text in ["!", "cHNidP8", "cHNi dP8=", "unknown_param_data=more_data="] {
        let error = decode_base64_psbt(text).unwrap_err();
        assert_eq!(error, DecodeError::InvalidBase64);
        assert_eq!(error.to_string(), "invalid base64");
    }
    let good = psbt(&[map(&global_v2(0, 0))]);
    accepted(&good);
    assert!(decode_base64_psbt(&encode_base64(&good)).is_ok());
    for more in [&[0][..], &[1], &[0; 100]] {
        let error = decode_raw_psbt(&[&good, more].concat()).unwrap_err();
        assert_eq!(error, DecodeError::ExtraData);
        assert_eq!(error.to_string(), "extra data after PSBT");
    }
    // The empty text is base64 of nothing.
    assert_eq!(
        decode_base64_psbt("").unwrap_err().to_string(),
        "SpanReader::read(): end of data: iostream error"
    );
}

#[test]
fn magic_bytes() {
    for len in 0..5 {
        assert_eq!(refusal(&b"psbt\xff"[..len]), END);
        // Also of something else.
        assert_eq!(refusal(&b"other"[..len]), END);
    }
    for bytes in [&b"other"[..], b"PSBT\xff", b"psbt\xfe\x00", b"psbt\x00"] {
        assert_eq!(refusal(bytes), "Invalid PSBT magic bytes");
    }
    assert_eq!(
        refusal(b"psbt\xff"),
        "Separator is missing at the end of the global map"
    );
}

#[test]
fn keys_and_values() {
    // A key that is not all there, a value that is not there and one that is not all there.
    let cut = |bytes: &[u8]| refusal(&[&b"psbt\xff"[..], bytes].concat());
    assert_eq!(cut(&[2, 1]), END);
    assert_eq!(cut(&[1, 0x77]), END);
    assert_eq!(cut(&[1, 0x77, 3, 0, 0]), END);
    assert_eq!(cut(&[253, 1]), END);
    // The length of a key.
    assert_eq!(cut(&[253, 1, 0, 0x77, 0]), NON_CANONICAL);
    assert_eq!(cut(&[254, 1, 0, 0, 2]), TOO_LARGE);
    assert_eq!(cut(&[255, 0, 0, 0, 0, 1, 0, 0, 0]), TOO_LARGE);
    // The largest length there is, with nothing behind it.
    assert_eq!(cut(&[254, 0, 0, 0, 2]), END);
    // The type.
    assert_eq!(global(&[raw(&[253, 1, 0], &[])]), NON_CANONICAL);
    assert_eq!(global(&[raw(&[253, 1], &[])]), END);
    assert_eq!(global(&[raw(&[254, 1, 0, 0, 2], &[])]), TOO_LARGE);
    assert_eq!(input(&[raw(&[253, 1, 0], &[])]), NON_CANONICAL);
    assert_eq!(output(&[raw(&[255], &[])]), END);
    // The length of a value.
    assert_eq!(cut(&[1, 0x77, 253, 1, 0]), NON_CANONICAL);
    assert_eq!(cut(&[1, 0x77, 254, 1, 0, 0, 2]), TOO_LARGE);
    // Proprietary: the identifier and the subtype are in the key, and the value is read after both.
    for at in [global, input, output] {
        assert_eq!(at(&[raw(&[0xfc], &[])]), END);
        assert_eq!(at(&[raw(&[0xfc, 2, 1], &[])]), END);
        assert_eq!(at(&[raw(&[0xfc, 2, 1, 2], &[])]), END);
        assert_eq!(at(&[raw(&[0xfc, 0, 253, 1, 0], &[])]), NON_CANONICAL);
    }
}

#[test]
fn duplicate_keys() {
    let one = record(0x77, &[&[0xab, 0xcd]], &[1]);
    let two = record(0x77, &[&[0xab, 0xcd]], &[2]);
    let records = [one, two];
    assert_eq!(
        global(&records),
        "Duplicate Key, global key \"77abcd\" already provided"
    );
    assert_eq!(
        input(&records),
        "Duplicate Key, input key \"77abcd\" already provided"
    );
    assert_eq!(
        output(&records),
        "Duplicate Key, output key \"77abcd\" already provided"
    );
    // A key that is in use is a duplicate before its size is looked at, and a key is one only in its own map.
    let xpub = record(0x00, &[], &transaction().to_bytes_without_witness());
    assert_eq!(
        global(&[xpub.clone(), xpub]),
        "Duplicate Key, global key \"00\" already provided"
    );
    let record = record(0x77, &[], &[]);
    accepted(&psbt(&[
        map(&[global_v0(), vec![record.clone()]].concat()),
        map(std::slice::from_ref(&record)),
        map(&[record]),
    ]));
}

#[test]
fn key_sizes() {
    let long = |kind: u8| vec![record(kind, &[&[0]], &[])];
    let text = |size: usize, name: &str| format!("Size of key was not {size} for the type {name}");
    for (kind, size, name) in [
        (0x00, 1, "Global Unsigned TX"),
        (0x01, 79, "Global XPUB"),
        (0x02, 1, "Global Transaction Version"),
        (0x03, 1, "Global Fallback Locktime"),
        (0x04, 1, "Global Input Count"),
        (0x05, 1, "Global Output Count"),
        (0x06, 1, "Global TX Modifiable Flags"),
        (0xfb, 1, "Global PSBT Version"),
    ] {
        assert_eq!(global(&long(kind)), text(size, name));
    }
    for (kind, size, name) in [
        (0x00, 1, "Input Non-witness UTXO"),
        (0x01, 1, "Input Witness UTXO"),
        (0x03, 1, "Input Sighash Type"),
        (0x04, 1, "Input redeemScript"),
        (0x05, 1, "Input witnessScript"),
        (0x07, 1, "Input Final scriptSig"),
        (0x08, 1, "Input Final scriptWitness"),
        (0x0a, 21, "Input RIPEMD160 Preimage"),
        (0x0b, 33, "Input SHA256 Preimage"),
        (0x0c, 21, "Input Hash160 Preimage"),
        (0x0d, 33, "Input Hash256 Preimage"),
        (0x0e, 1, "Input Previous TXID"),
        (0x0f, 1, "Input Previous Output's Index"),
        (0x10, 1, "Input Sequence"),
        (0x11, 1, "Input Required Time Based Locktime"),
        (0x12, 1, "Input Required Height Based Locktime"),
        (0x13, 1, "Input Taproot Key Path Signature"),
        (0x14, 65, "Input Taproot Script Path Signature"),
        (0x16, 33, "Input Taproot BIP32 Keypath"),
        (0x17, 1, "Input Taproot Internal Key"),
        (0x18, 1, "Input Taproot Merkle Root"),
        (0x1a, 34, "Input MuSig2 Participants Pubkeys"),
    ] {
        assert_eq!(input(&long(kind)), text(size, name));
        if size > 1 {
            for wrong in [size - 2, size] {
                let records = [record(kind, &[&vec![1; wrong]], &[])];
                assert_eq!(input(&records), text(size, name));
            }
        }
    }
    for (kind, size, name) in [
        (0x00, 1, "Output redeemScript"),
        (0x01, 1, "Output witnessScript"),
        (0x03, 1, "Output Amount"),
        (0x04, 1, "Output Script"),
        (0x05, 1, "Output Taproot Internal Key"),
        (0x06, 1, "Output Taproot Tree Key"),
        (0x07, 33, "Output Taproot BIP32 Keypath"),
        (0x08, 34, "Output MuSig2 Participants Pubkeys"),
    ] {
        assert_eq!(output(&long(kind)), text(size, name));
    }
    // Those of keys that come in two sizes.
    for len in [0, 1, 32, 34, 64, 66] {
        let data = vec![2; len];
        assert_eq!(
            input(&[record(0x02, &[&data], &[])]),
            "Size of key was not the expected size for the type partial signature pubkey"
        );
        let text = "Size of key was not the expected size for the type BIP32 keypath";
        assert_eq!(input(&[record(0x06, &[&data], &[])]), text);
        assert_eq!(output(&[record(0x02, &[&data], &[])]), text);
    }
    for len in [0, 33, 65, 67, 97, 99] {
        let data = vec![2; len];
        assert_eq!(
            input(&[record(0x1b, &[&data], &[])]),
            "Input musig2 pubnonce key is not expected size of 67 or 99 bytes"
        );
        assert_eq!(
            input(&[record(0x1c, &[&data], &[])]),
            "Input musig2 partial sig key is not expected size of 67 or 99 bytes"
        );
    }
    for len in [0, 32] {
        assert_eq!(
            input(&[record(0x15, &[&vec![2; len]], &[])]),
            "Input Taproot leaf script key is not at least 34 bytes"
        );
    }
    for len in [34, 64, 66] {
        assert_eq!(
            input(&[record(0x15, &[&vec![2; len]], &[])]),
            "Input Taproot leaf script key's control block size is not valid"
        );
    }
}

/// A value that is an object of a known size says so in its length (`core:src/psbt.h:126-137`).
#[test]
fn sizes_of_values() {
    for (kind, size) in [
        (0x02, 4usize),
        (0x03, 4),
        (0x06, 1),
        (0xfb, 4),
        // A count is one byte, if it is below 253.
        (0x04, 1),
        (0x05, 1),
    ] {
        for wrong in [0, size - 1, size + 1, 60] {
            let mut records = vec![record(kind, &[], &vec![0; wrong])];
            // There is enough behind it.
            records.push(record(0x77, &[], &[0; 80]));
            assert_eq!(global(&records), SIZE, "{kind} {wrong}");
        }
    }
    // The object is read before its length is looked at, so the end of the data comes first.
    assert_eq!(refusal(b"psbt\xff\x01\x02\x63\x00\x00\x00"), END);
    assert_eq!(refusal(b"psbt\xff\x01\x02\x03\x00\x00\x00\x00"), SIZE);
    // A count has to be canonical.
    assert_eq!(global(&[record(0x04, &[], &[253, 1, 0])]), NON_CANONICAL);
    assert_eq!(global(&[record(0x05, &[], &[254, 1, 0, 0, 2])]), TOO_LARGE);

    let filler = record(0x77, &[], &[0; 80]);
    for (kind, size) in [(0x03, 4usize), (0x17, 32), (0x18, 32)] {
        for wrong in [0, size - 1, size + 1, 70] {
            let records = [record(kind, &[], &vec![0; wrong]), filler.clone()];
            assert_eq!(input(&records), SIZE, "{kind} {wrong}");
        }
    }
    for (kind, size) in [(0x0e, 32usize), (0x0f, 4), (0x10, 4), (0x11, 4), (0x12, 4)] {
        for wrong in [0, size - 1, size + 1, 70] {
            let records = [record(kind, &[], &vec![0; wrong]), filler.clone()];
            assert_eq!(input_two(&records), SIZE, "{kind} {wrong}");
        }
    }
    for wrong in [0, 31, 33] {
        let key = [pub_key(1).as_bytes(), pub_key(2).as_bytes()].concat();
        let records = [record(0x1c, &[&key], &vec![0; wrong]), filler.clone()];
        assert_eq!(input(&records), SIZE);
        let records = [record(0x05, &[], &vec![0; wrong]), filler.clone()];
        assert_eq!(output(&records), SIZE);
    }
    for wrong in [0, 7, 9] {
        let records = [record(0x03, &[], &vec![0; wrong]), filler.clone()];
        assert_eq!(output_two(&records), SIZE);
    }
    // An output, a transaction and a witness stack with something behind it.
    let utxo = [&[0; 8][..], &[1, 0x51, 0]].concat();
    assert_eq!(input(&[record(0x01, &[], &utxo), filler.clone()]), SIZE);
    let mut tx = transaction().to_bytes();
    tx.push(0);
    assert_eq!(input(&[record(0x00, &[], &tx), filler.clone()]), SIZE);
    assert_eq!(global(&[record(0x00, &[], &tx), filler.clone()]), SIZE);
    assert_eq!(
        input(&[record(0x08, &[], &[1, 1, 9, 9]), filler.clone()]),
        SIZE
    );
    // One that says it is longer than the rest of the data.
    assert_eq!(input(&[record(0x08, &[], &[254, 0, 0, 0, 2]), filler]), END);
}

#[test]
fn transactions() {
    // What a transaction's own reader refuses: a witness flag without a witness, and another flag.
    let mut superfluous = transaction().to_bytes();
    superfluous.splice(4..4, [0, 1]);
    let len = superfluous.len();
    superfluous.splice(len - 4..len - 4, [0]);
    assert_eq!(
        input(&[record(0x00, &[], &superfluous)]),
        "Superfluous witness record"
    );
    let mut unknown = transaction().to_bytes();
    unknown.splice(4..4, [0, 2]);
    assert_eq!(
        input(&[record(0x00, &[], &unknown)]),
        "Unknown transaction optional data"
    );

    // The unsigned transaction has no witnesses and is read without: the two bytes are no inputs and one output.
    let mut tx = transaction();
    tx.inputs[0].script_sig = vec![0x51].into();
    assert_eq!(
        global(&[record(0x00, &[], &tx.to_bytes())]),
        "Unsigned tx does not have empty scriptSigs and scriptWitnesses."
    );

    // The previous transaction is the one that is spent, and it has the output.
    let previous = transaction();
    let text = "Non-witness UTXO does not match outpoint hash";
    let records = [record(0x00, &[], &previous.to_bytes())];
    assert_eq!(input(&records), text);
    // Output 3 of one that has one output: in version 2 the records say what is spent.
    let spends = |txid: &[u8], index: u8| {
        input_two(&[
            record(0x00, &[], &previous.to_bytes()),
            record(0x0e, &[], txid),
            record(0x0f, &[], &[index, 0, 0, 0]),
        ])
    };
    let index_text = "Input specifies output index that does not exist";
    assert_eq!(spends(&previous.txid().0, 1), index_text);
    assert_eq!(spends(&[1; 32], 1), text);
    // The same in version 0.
    let mut spending = transaction();
    spending.inputs[0].prevout.txid = previous.txid();
    let global = vec![record(0x00, &[], &spending.to_bytes())];
    let whole = psbt(&[map(&global), map(&records), map(&[])]);
    assert_eq!(refusal(&whole), index_text);
    // It is looked at before the next input is read, and after its own map has been.
    let whole = psbt(&[map(&global_v0()), map(&records)]);
    assert_eq!(refusal(&whole), text);
    let whole = psbt(&[map(&global_v0()), records.concat()]);
    assert_eq!(
        refusal(&whole),
        "Separator is missing at the end of an input map"
    );
}

#[test]
fn extended_keys() {
    let xpub = |change: fn(&mut [u8; 78])| {
        let mut bytes = [0; 78];
        bytes[..4].copy_from_slice(&[4, 0x88, 0xb2, 0x1e]);
        bytes[13..45].fill(7);
        bytes[45..].copy_from_slice(pub_key(1).as_bytes());
        change(&mut bytes);
        bytes
    };
    let with =
        |change: fn(&mut [u8; 78]), value: &[u8]| global(&[record(0x01, &[&xpub(change)], value)]);
    // No point; the header of a key of 65 bytes; a child number or a parent at depth 0.
    let changes: [fn(&mut [u8; 78]); 4] = [
        |bytes| bytes[45..].copy_from_slice(&no_point()),
        |bytes| bytes[45] = 4,
        |bytes| bytes[12] = 1,
        |bytes| bytes[5] = 1,
    ];
    for change in changes {
        // Before the value is read.
        assert_eq!(with(change, &[]), "Invalid pubkey");
    }
    let path = "Invalid length for HD key path";
    for len in [0, 1, 3, 5, 6, 7] {
        assert_eq!(with(|_| {}, &vec![0; len]), path);
    }
    let mut records = vec![record(0x01, &[&xpub(|_| {})], &[0; 8])];
    records.extend(global_v2(0, 0));
    accepted(&psbt(&[map(&records)]));
    // Any version, and at another depth a parent.
    records[0] = record(
        0x01,
        &[&xpub(|bytes| {
            bytes[..4].fill(0);
            bytes[4] = 1;
            bytes[5] = 1;
            bytes[12] = 1;
        })],
        &[0; 4],
    );
    accepted(&psbt(&[map(&records)]));
}

#[test]
fn versions() {
    let version = |number: u8| record(0xfb, &[], &[number, 0, 0, 0]);
    assert_eq!(global(&[version(3)]), "Unsupported version number");
    assert_eq!(
        global(&[record(0xfb, &[], &[0xff; 4])]),
        "Unsupported version number"
    );
    // While the map is read, before anything that comes later.
    assert_eq!(
        refusal(&[&b"psbt\xff"[..], &version(3)].concat()),
        "Unsupported version number"
    );
    assert_eq!(global(&[version(1)]), "There is no PSBT version 1");
    let mut records = global_v0();
    records.push(version(1));
    assert_eq!(global(&records), "There is no PSBT version 1");

    assert_eq!(global(&[]), "No unsigned transaction was provided");
    assert_eq!(
        global(&[version(0)]),
        "No unsigned transaction was provided"
    );
    // Version 0 refuses the fields of version 2, in this order.
    let fields = [
        (record(0x02, &[], &[2, 0, 0, 0]), "PSBT_GLOBAL_TX_VERSION"),
        (
            record(0x03, &[], &[2, 0, 0, 0]),
            "PSBT_GLOBAL_FALLBACK_LOCKTIME",
        ),
        (record(0x04, &[], &[1]), "PSBT_GLOBAL_INPUT_COUNT"),
        (record(0x05, &[], &[1]), "PSBT_GLOBAL_OUTPUT_COUNT"),
        (record(0x06, &[], &[1]), "PSBT_GLOBAL_TX_MODIFIABLE"),
    ];
    for (index, (_, name)) in fields.iter().enumerate() {
        let later: Vec<Vec<u8>> = fields[index..]
            .iter()
            .rev()
            .map(|(record, _)| record.clone())
            .collect();
        assert_eq!(
            global(&[global_v0(), later.clone()].concat()),
            format!("{name} is not allowed in PSBTv0")
        );
        // Without a transaction, that comes first.
        assert_eq!(global(&later), "No unsigned transaction was provided");
    }
    // Version 2 needs three of them, in this order, and no transaction, and that last.
    let transaction = global_v0().remove(0);
    let [tx_version, _, inputs, outputs, _] = fields.map(|(record, _)| record);
    for (records, text) in [
        (vec![], "PSBT_GLOBAL_TX_VERSION is required in PSBTv2"),
        (
            vec![&inputs, &outputs, &transaction],
            "PSBT_GLOBAL_TX_VERSION is required in PSBTv2",
        ),
        (
            vec![&tx_version, &transaction],
            "PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2",
        ),
        (
            vec![&tx_version, &inputs, &transaction],
            "PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2",
        ),
        (
            vec![&tx_version, &inputs, &outputs, &transaction],
            "PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2",
        ),
    ] {
        let mut records: Vec<Vec<u8>> = records.into_iter().cloned().collect();
        records.push(version(2));
        assert_eq!(global(&records), text);
    }
}

#[test]
fn numbers_of_inputs_and_outputs() {
    let inputs = "Inputs provided does not match the number of inputs in transaction.";
    let outputs = "Outputs provided does not match the number of outputs in transaction.";
    assert_eq!(refusal(&psbt(&[map(&global_v0())])), inputs);
    assert_eq!(refusal(&psbt(&[map(&global_v0()), map(&[])])), outputs);
    accepted(&psbt(&[map(&global_v0()), map(&[]), map(&[])]));

    let input = map(&input_v2());
    let output = map(&output_v2());
    let whole = psbt(&[map(&global_v2(2, 1)), input.clone()]);
    assert_eq!(refusal(&whole), inputs);
    let whole = psbt(&[map(&global_v2(1, 1)), input.clone()]);
    assert_eq!(refusal(&whole), outputs);
    accepted(&psbt(&[
        map(&global_v2(1, 1)),
        input.clone(),
        output.clone(),
    ]));
    // The maps have no mark of what they are: an output where an input is due is read as one.
    let whole = psbt(&[map(&global_v2(2, 0)), input.clone(), output]);
    assert_eq!(refusal(&whole), SIZE);
    // As many as a number can say, and none there. Nothing is kept for them.
    let mut many = global_v2(0, 0);
    many[1] = record(0x04, &[], &compact(0x0200_0000));
    assert_eq!(refusal(&psbt(&[map(&many)])), inputs);
    assert_eq!(refusal(&psbt(&[map(&many), input])), inputs);
    many[1] = record(0x04, &[], &[0]);
    many[2] = record(0x05, &[], &compact(0x0200_0000));
    assert_eq!(refusal(&psbt(&[map(&many)])), outputs);
}

#[test]
fn separators() {
    for (bytes, name) in [
        (psbt(&[global_v0().concat()]), "the global map"),
        (
            psbt(&[map(&global_v0()), record(0x77, &[], &[])]),
            "an input map",
        ),
        (
            psbt(&[map(&global_v0()), map(&[]), record(0x77, &[], &[])]),
            "an output map",
        ),
    ] {
        assert_eq!(
            refusal(&bytes),
            format!("Separator is missing at the end of {name}")
        );
    }
}

#[test]
fn inputs_of_version_2() {
    let txid = "Previous TXID is required in PSBTv2";
    let index = "Previous output's index is required in PSBTv2";
    let [first, second] = input_v2().try_into().unwrap();
    assert_eq!(input_two(&[]), txid);
    assert_eq!(input_two(std::slice::from_ref(&second)), txid);
    assert_eq!(input_two(std::slice::from_ref(&first)), index);

    let time = |number: u32| record(0x11, &[], &number.to_le_bytes());
    let height = |number: u32| record(0x12, &[], &number.to_le_bytes());
    let two = |record: Vec<u8>| input_two(&[first.clone(), second.clone(), record]);
    for number in [0, 1, 499_999_999] {
        assert_eq!(
            two(time(number)),
            "Required time based locktime is invalid (less than 500000000)"
        );
    }
    for number in [500_000_000, u32::MAX] {
        assert_eq!(
            two(height(number)),
            "Required height based locktime is invalid (greater than or equal to 500000000)"
        );
    }
    assert_eq!(
        two(height(0)),
        "Required height based locktime is invalid (0)"
    );
    for good in [time(500_000_000), height(1), height(499_999_999)] {
        let records = [first.clone(), second.clone(), good];
        accepted(&psbt(&[map(&global_v2(1, 0)), map(&records)]));
    }

    // Version 0 has none of them. Their values are not read.
    for (kind, text) in [
        (0x0e, "Previous txid is not allowed in PSBTv0"),
        (0x0f, "Previous output's index is not allowed in PSBTv0"),
        (0x10, "Sequence is not allowed in PSBTv0"),
        (
            0x11,
            "Required time based locktime is not allowed in PSBTv0",
        ),
        (
            0x12,
            "Required height based locktime is not allowed in PSBTv0",
        ),
    ] {
        assert_eq!(refusal(&input_v0(&[record(kind, &[], &[])])), text);
        // The size of the key is looked at first.
        assert!(
            refusal(&input_v0(&[record(kind, &[&[0]], &[])])).starts_with("Size of key was not 1")
        );
    }
}

#[test]
fn outputs_of_version_2() {
    let [amount, script] = output_v2().try_into().unwrap();
    assert_eq!(output_two(&[]), "Output amount is required in PSBTv2");
    assert_eq!(output_two(&[script]), "Output amount is required in PSBTv2");
    assert_eq!(output_two(&[amount]), "Output script is required in PSBTv2");
    for (kind, text) in [
        (0x03, "Output amount is not allowed in PSBTv0"),
        (0x04, "Output script is not allowed in PSBTv0"),
    ] {
        assert_eq!(refusal(&output_v0(&[record(kind, &[], &[])])), text);
        assert!(
            refusal(&output_v0(&[record(kind, &[&[0]], &[])])).starts_with("Size of key was not 1")
        );
    }
}

#[test]
fn signatures() {
    let key = pub_key(1);
    let with = |key: &[u8], signature: &[u8]| input(&[record(0x02, &[key], signature)]);
    let text = "Signature is not a valid encoding";
    let good = signature(1);
    let mut strange_type = good.clone();
    *strange_type.last_mut().unwrap() = 0;
    let mut other_type = good.clone();
    *other_type.last_mut().unwrap() = 4;
    for bad in [
        &[][..],
        &[1],
        &good[..good.len() - 1],
        &good[1..],
        &strange_type,
        &other_type,
        &[0x30; 80],
    ] {
        assert_eq!(with(key.as_bytes(), bad), text);
    }
    // The key comes first, and before the value is there.
    assert_eq!(with(&no_point(), &[]), "Invalid pubkey");
    assert_eq!(with(&[2; 65], &[]), "Invalid pubkey");
    assert_eq!(
        refusal(&[&b"psbt\xff"[..], &map(&global_v0()), &[34, 2], &no_point()].concat()),
        "Invalid pubkey"
    );
    accepted(&input_v0(&[record(0x02, &[key.as_bytes()], &good)]));
    for hash_type in [1, 2, 3, 0x81, 0x82, 0x83] {
        let mut typed = good.clone();
        *typed.last_mut().unwrap() = hash_type;
        accepted(&input_v0(&[record(0x02, &[key.as_bytes()], &typed)]));
    }
    // A high S is no concern of the parser's (`core:src/psbt.h:622`).
    let mut high = vec![0x30, 0x26, 2, 1, 1, 2, 0x21, 0];
    high.extend_from_slice(&[0xff; 32]);
    high.push(1);
    accepted(&input_v0(&[record(0x02, &[key.as_bytes()], &high)]));
}

#[test]
fn key_paths() {
    let key = pub_key(1);
    let path = "Invalid length for HD key path";
    for len in [0, 1, 2, 3, 5, 9, 11] {
        assert_eq!(
            input(&[record(0x06, &[key.as_bytes()], &vec![0; len])]),
            path
        );
        assert_eq!(
            output(&[record(0x02, &[key.as_bytes()], &vec![0; len])]),
            path
        );
    }
    assert_eq!(
        input(&[record(0x06, &[&no_point()], &[])]),
        "Invalid pubkey"
    );
    assert_eq!(
        output(&[record(0x02, &[&no_point()], &[])]),
        "Invalid pubkey"
    );
    // The length is stated and the path is not all there.
    let cut = [
        &b"psbt\xff"[..],
        &map(&global_v0()),
        &[34, 6],
        key.as_bytes(),
    ]
    .concat();
    assert_eq!(refusal(&[&cut[..], &[254, 0, 0, 0, 2]].concat()), END);
    assert_eq!(refusal(&[&cut[..], &[8, 1, 2, 3, 4, 5]].concat()), END);
}

#[test]
fn taproot_inputs() {
    let key_path = |len: usize| input(&[record(0x13, &[], &vec![1; len])]);
    let script_path = |len: usize| input(&[record(0x14, &[&[1; 64]], &vec![1; len])]);
    for len in [0, 1, 63] {
        assert_eq!(
            key_path(len),
            "Input Taproot key path signature is shorter than 64 bytes"
        );
        assert_eq!(
            script_path(len),
            "Input Taproot script path signature is shorter than 64 bytes"
        );
    }
    for len in [66, 200, 300] {
        assert_eq!(
            key_path(len),
            "Input Taproot key path signature is longer than 65 bytes"
        );
        assert_eq!(
            script_path(len),
            "Input Taproot script path signature is longer than 65 bytes"
        );
    }
    for len in [64, 65] {
        accepted(&input_v0(&[
            record(0x13, &[], &vec![1; len]),
            record(0x14, &[&[1; 64]], &vec![1; len]),
        ]));
    }
    assert_eq!(
        input(&[record(0x15, &[&[1; 33]], &[])]),
        "Input Taproot leaf script must be at least 1 byte"
    );
    // Only the length of a control block is looked at: 129 nodes and more are taken.
    accepted(&input_v0(&[
        record(0x15, &[&[1; 33]], &[0]),
        record(0x15, &[&vec![1; 33 + 32 * 200]], &[1, 2]),
    ]));
}

#[test]
fn taproot_key_paths() {
    let value = |count: usize, hashes: usize, origin: usize| {
        let mut value = compact(count);
        value.extend_from_slice(&vec![7; hashes * 32]);
        value.extend_from_slice(&vec![9; origin]);
        value
    };
    let filler = record(0x77, &[], &[0; 100]);
    type At = fn(&[Vec<u8>]) -> String;
    for (kind, side, at) in [(0x16, "Input", input as At), (0x07, "Output", output as At)] {
        let with = |value: &[u8]| at(&[record(kind, &[&[1; 32]], value), filler.clone()]);
        let path = "Invalid length for HD key path";
        assert_eq!(with(&value(0, 0, 0)), path);
        assert_eq!(with(&value(2, 2, 0)), path);
        assert_eq!(with(&value(1, 1, 3)), path);
        assert_eq!(with(&value(1, 1, 5)), path);
        // More hashes than the value holds. They are read from what follows.
        assert_eq!(
            with(&value(2, 1, 4)),
            format!("{side} Taproot BIP32 keypath has an invalid length")
        );
        assert_eq!(with(&value(40, 1, 4)), END);
        // The empty value, whose first hash count is the next record's.
        assert_eq!(
            with(&[]),
            format!("{side} Taproot BIP32 keypath has an invalid length")
        );
        assert_eq!(with(&[253, 1, 0]), NON_CANONICAL);
    }
}

#[test]
fn taproot_trees() {
    let tree = |value: &[u8]| output(&[record(0x06, &[], value)]);
    assert_eq!(tree(&[]), "Output Taproot tree must not be empty");
    let malformed = "Output Taproot tree is malformed";
    assert_eq!(tree(&[1, 0xc0, 0]), malformed);
    assert_eq!(tree(&[0, 0xc0, 0, 0, 0xc0, 0]), malformed);
    assert_eq!(tree(&[2, 0xc0, 0, 1, 0xc0, 0, 2, 0xc0, 0]), malformed);
    let version = "Output Taproot tree has a leaf with an invalid leaf version";
    assert_eq!(tree(&[0, 0xc1, 0]), version);
    let depth = "Output Taproot tree has as leaf greater than Taproot maximum depth";
    assert_eq!(tree(&[129, 0xc0, 0]), depth);
    assert_eq!(tree(&[255, 0xc1, 0]), depth);
    // The end of the value in a leaf, and that before anything that is wrong with the leaf or the tree.
    assert_eq!(tree(&[0]), END);
    assert_eq!(tree(&[200, 0xc1]), END);
    assert_eq!(tree(&[200, 0xc1, 1]), END);
    assert_eq!(tree(&[0, 0xc0, 0, 0, 0xc0, 0, 0]), END);
    assert_eq!(tree(&[0, 0xc0, 253, 1, 0]), NON_CANONICAL);
    // A leaf's fault before a later one's.
    assert_eq!(tree(&[0, 0xc1, 0, 129, 0xc0, 0]), version);
    assert_eq!(tree(&[0, 0xc0, 0, 0, 0xc0, 0, 129, 0xc0, 0]), depth);
    // 128 is deep enough for anyone.
    let mut comb = Vec::new();
    for level in (1..=128).chain([128]) {
        comb.extend_from_slice(&[level, 0xc0, 0]);
    }
    accepted(&output_v0(&[record(0x06, &[], &comb)]));
}

#[test]
fn musig2() {
    let key = pub_key(1);
    let other = pub_key(2);
    let bad = no_point();
    type At = fn(&[Vec<u8>]) -> String;
    for (kind, side, at) in [(0x1a, "Input", input as At), (0x08, "Output", output as At)] {
        let with = |aggregate: &[u8], value: &[u8]| at(&[record(kind, &[aggregate], value)]);
        assert_eq!(
            with(&bad, &[1]),
            format!("{side} musig2 aggregate pubkey is invalid")
        );
        let size = format!("{side} musig2 participants pubkeys value size is not a multiple of 33");
        assert_eq!(with(key.as_bytes(), &[1]), size);
        assert_eq!(with(key.as_bytes(), &other.as_bytes()[..32]), size);
        let longer = [other.as_bytes(), &[2]].concat();
        assert_eq!(with(key.as_bytes(), &longer), size);
        // A key that is none comes first.
        let text = format!("{side} musig2 participant pubkey is invalid");
        assert_eq!(with(key.as_bytes(), &bad), text);
        assert_eq!(with(key.as_bytes(), &[&bad[..], &[2]].concat()), text);
        assert_eq!(
            with(key.as_bytes(), &[other.as_bytes(), &bad].concat()),
            text
        );
        // No participants at all are well.
        let none = record(kind, &[key.as_bytes()], &[]);
        accepted(&match side {
            "Input" => input_v0(&[none]),
            _ => output_v0(&[none]),
        });
    }
    for kind in [0x1b, 0x1c] {
        let with = |participant: &[u8], aggregate: &[u8], leaf: &[u8]| {
            input(&[record(kind, &[participant, aggregate, leaf], &[])])
        };
        for leaf in [&[][..], &[3; 32]] {
            assert_eq!(
                with(&bad, key.as_bytes(), leaf),
                "musig2 participant pubkey is invalid"
            );
            // The aggregate key is second in the bytes and first to be looked at.
            for participant in [key.as_bytes(), &bad] {
                assert_eq!(
                    with(participant, &bad, leaf),
                    "musig2 aggregate pubkey is invalid"
                );
            }
        }
    }
    for len in [0, 65, 67] {
        assert_eq!(
            input(&[record(
                0x1b,
                &[key.as_bytes(), other.as_bytes()],
                &vec![2; len]
            )]),
            "Input musig2 pubnonce value is not 66 bytes"
        );
    }
    // Whether a nonce is two points is not looked at.
    accepted(&input_v0(&[record(
        0x1b,
        &[key.as_bytes(), other.as_bytes()],
        &[0; 66],
    )]));
}

#[test]
fn texts_of_the_other_errors() {
    for (error, text) in [
        (PsbtError::MissingInputs, "Inputs missing or spent"),
        (
            PsbtError::SighashMismatch,
            "Specified sighash value does not match value stored in PSBT",
        ),
        (
            PsbtError::ExternalSignerNotFound,
            "External signer not found",
        ),
        (
            PsbtError::ExternalSignerFailed,
            "External signer failed to sign",
        ),
        (PsbtError::Unsupported, "Signer does not support PSBT"),
        (
            PsbtError::Incomplete,
            "Input needs additional signatures or other data",
        ),
        (PsbtError::InvalidTx, "The transaction cannot be valid"),
    ] {
        assert_eq!(error.to_string(), text);
    }
    assert_eq!(
        ParseError::from(DeserializeError::EndOfData).to_string(),
        END
    );
    let error = ParseError::DuplicateKey {
        map: rbw_psbt::MapKind::Input,
        key: vec![0xab; 3],
    };
    assert!(error.to_string().contains(&hex_str(&[0xab; 3])));
}
