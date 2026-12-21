//! KNOWN: where rust-bitcoin 0.32 is not Core, so it is no reference there. Each entry names the spec section that
//! records it, Core's source and the crate's. Where a check of an entry finds the crate agreeing with Core after all,
//! the entry is stale and the run fails (`Area::confirm`).

use std::collections::BTreeMap;

use crate::report::Area;

pub struct Known {
    pub id: &'static str,
    /// The spec section that records the difference.
    pub spec: &'static str,
    /// What differs, with Core's source and the crate's.
    pub what: &'static str,
    /// Whether the cases are generated and left uncompared (and some confirmed), or not generated at all.
    pub generated: bool,
}

pub const TX_ZERO_INPUTS: &str = "tx-zero-inputs";
pub const LEGACY_SCRIPT_CODE: &str = "legacy-unreadable-script-code";
pub const LEAF_VERSION_ANNEX: &str = "leaf-version-0x50";
pub const BASE58_SPACES: &str = "base58-spaces";
pub const XKEY_MASTER_NONZERO: &str = "xkey-master-nonzero";
pub const XPRV_PAD_BYTE: &str = "xprv-pad-byte";
pub const MESSAGE_NON_UTF8: &str = "message-non-utf8";
pub const COMPACT_HEADER_LOW: &str = "compact-header-below-27";
pub const PSBT_TRAILING_DATA: &str = "psbt-trailing-data";
pub const PSBT_UTXO_MISMATCH: &str = "psbt-utxo-mismatch";
pub const PSBT_RECORD_ORDER: &str = "psbt-record-order";
pub const PSBT_TAP_TREE_ORDER: &str = "psbt-tap-tree-order";
pub const PSBT_PREIMAGE_CHECKED: &str = "psbt-preimage-checked";

pub const LIST: &[Known] = &[
    Known {
        id: TX_ZERO_INPUTS,
        spec: "03a section 2",
        what: "A transaction without inputs is written with the marker and flag by the crate \
               (crate:bitcoin-0.32.103/src/blockdata/transaction.rs:1139-1146), and without them by Core when it has \
               no witness (core:src/primitives/transaction.h:241-269); so are its bytes and wtxid. Its txid agrees.",
        generated: true,
    },
    Known {
        id: LEGACY_SCRIPT_CODE,
        spec: "03a section 2",
        what: "The crate's legacy signature hash writes the script code as given \
               (crate:bitcoin-0.32.103/src/crypto/sighash.rs:1024-1027). Core removes OP_CODESEPARATOR, and at \
               an opcode it cannot read stops writing after the opcode and the size bytes it read, still with the \
               length of the script less its separators (core:src/script/interpreter.cpp:1282-1302, \
               core:src/script/script.cpp:313-358). \
               Scripts are compared with their separators removed first; those where Core stops before their end \
               are not compared.",
        generated: true,
    },
    Known {
        id: LEAF_VERSION_ANNEX,
        spec: "03a section 2",
        what: "The crate has no leaf version 0x50 (crate:bitcoin-0.32.103/src/taproot/mod.rs:1236-1249); Core's \
               TaprootBuilder takes any even version (core:src/script/signingprovider.cpp:439-450).",
        generated: true,
    },
    Known {
        id: BASE58_SPACES,
        spec: "03a section 2",
        what: "Core's DecodeBase58 skips white space before and after (core:src/base58.cpp:40-87); the crate's \
               base58 rejects it (crate:base58ck-0.1.101/src/lib.rs:65-96).",
        generated: true,
    },
    Known {
        id: XKEY_MASTER_NONZERO,
        spec: "03a section 2",
        what: "Core rejects an extended key of depth 0 with a parent fingerprint or child number \
               (core:src/pubkey.cpp:394-401, core:src/key.cpp:414-421); the crate takes it \
               (crate:bitcoin-0.32.103/src/bip32.rs:659-685, 791-817).",
        generated: true,
    },
    Known {
        id: XPRV_PAD_BYTE,
        spec: "03a section 2",
        what: "Core rejects an extended private key whose byte before the key is not zero (core:src/key.cpp:414-421); \
               the crate ignores that byte (crate:bitcoin-0.32.103/src/bip32.rs:683).",
        generated: true,
    },
    Known {
        id: MESSAGE_NON_UTF8,
        spec: "03a section 2",
        what: "The crate's signed_msg_hash takes text (crate:bitcoin-0.32.103/src/sign_message.rs:204); Core's \
               MessageHash takes any bytes (core:src/common/signmessage.cpp:73-79). Messages that are not UTF-8 are \
               not compared.",
        generated: true,
    },
    Known {
        id: COMPACT_HEADER_LOW,
        spec: "03a section 2 (message signing)",
        what: "MessageSignature::from_slice rejects a header byte below 27 \
               (crate:bitcoin-0.32.103/src/sign_message.rs:116-129); Core takes any header byte \
               (core:src/pubkey.cpp:300-318).",
        generated: true,
    },
    Known {
        id: PSBT_TRAILING_DATA,
        spec: "03a section 7.8",
        what: "Psbt::deserialize leaves what follows the PSBT unread \
               (crate:bitcoin-0.32.103/src/psbt/serialize.rs:79-129); Core's DecodeRawPSBT rejects it \
               (core:src/psbt.cpp:871-883).",
        generated: true,
    },
    Known {
        id: PSBT_UTXO_MISMATCH,
        spec: "03a section 7.8",
        what: "Psbt::deserialize does not check that a non-witness UTXO is the transaction the input spends, nor that \
               it has the output (crate:bitcoin-0.32.103/src/psbt/serialize.rs:79-129); Core does \
               (core:src/psbt.h:1573-1591).",
        generated: true,
    },
    Known {
        id: PSBT_RECORD_ORDER,
        spec: "03a section 7.8",
        what: "The crate writes a map's records in its own order. PSBTs are compared record by record, and byte for \
               byte only where the crate reads back our bytes and we read back its.",
        generated: true,
    },
    Known {
        id: PSBT_PREIMAGE_CHECKED,
        spec: "03a section 7.8",
        what: "The crate refuses a preimage record whose value does not hash to its key \
               (crate:bitcoin-0.32.103/src/psbt/map/input.rs:500-527); Core keeps it unchecked \
               (core:src/psbt.h:665-724).",
        generated: true,
    },
    Known {
        id: PSBT_TAP_TREE_ORDER,
        spec: "03a section 7.8",
        what: "The crate writes an output's taproot tree in its builder's order, the leaf added last first at each \
               node (crate:bitcoin-0.32.103/src/psbt/serialize.rs:354-376, src/taproot/mod.rs:850-863); Core writes \
               the leaves as it read them (core:src/psbt.h:1145-1175, :983-1063). Trees are compared with their \
               leaves sorted.",
        generated: true,
    },
    Known {
        id: "psbt-not-generated",
        spec: "03a section 7.8",
        what: "Not generated, as the crate cannot hold them as Core does: versions other than 0, the v2 and MuSig2 \
               fields, BIP32 keys that are not compressed (written compressed), hybrid keys (written uncompressed), \
               a 65-byte taproot signature with type 0 or an undefined type, a proprietary subtype of more than one \
               byte, a global xpub of another version, x-only keys that are not points, a non-witness UTXO with a \
               witness, and the partial data of a finalized input, which Core does not write \
               (crate:bitcoin-0.32.103/src/psbt/map/input.rs, output.rs, global.rs, raw.rs:166).",
        generated: false,
    },
];

/// The KNOWN list, with how often each entry was left out and confirmed in this run.
pub fn print_summary(areas: &[Area]) {
    let mut skipped: BTreeMap<&str, u64> = BTreeMap::new();
    let mut confirmed: BTreeMap<&str, u64> = BTreeMap::new();
    for area in areas {
        for (id, n) in &area.skipped {
            *skipped.entry(id).or_default() += n;
        }
        for (id, n) in &area.confirmed {
            *confirmed.entry(id).or_default() += n;
        }
    }
    println!("KNOWN (rust-bitcoin is not Core here; not compared):");
    for known in LIST {
        if known.generated {
            println!(
                "  {:<30} {:>7} left out {:>5} confirmed  [spec {}]",
                known.id,
                skipped.get(known.id).copied().unwrap_or(0),
                confirmed.get(known.id).copied().unwrap_or(0),
                known.spec
            );
        } else {
            println!(
                "  {:<30} {:>7} (not generated)           [spec {}]",
                known.id, "", known.spec
            );
        }
    }
    for id in skipped.keys().chain(confirmed.keys()) {
        if !LIST.iter().any(|known| known.id == *id) {
            println!("  {id}: NOT IN THE LIST");
        }
    }
}

/// The full text of the list, for `--known`.
pub fn print_list() {
    for known in LIST {
        println!("{} [spec {}]\n  {}\n", known.id, known.spec, known.what);
    }
}
