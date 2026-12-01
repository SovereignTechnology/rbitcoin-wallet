//! The script opcodes: `opcodetype` (`core:src/script/script.h:74-214`).
//!
//! An opcode is a plain byte here, as it is in a script; Core's enumeration is cast from any byte.

/// `OP_0` (`core:src/script/script.h:77`).
pub const OP_0: u8 = 0x00;
/// `OP_FALSE` (`core:src/script/script.h:78`).
pub const OP_FALSE: u8 = 0x00;
/// `OP_PUSHDATA1` (`core:src/script/script.h:79`).
pub const OP_PUSHDATA1: u8 = 0x4c;
/// `OP_PUSHDATA2` (`core:src/script/script.h:80`).
pub const OP_PUSHDATA2: u8 = 0x4d;
/// `OP_PUSHDATA4` (`core:src/script/script.h:81`).
pub const OP_PUSHDATA4: u8 = 0x4e;
/// `OP_1NEGATE` (`core:src/script/script.h:82`).
pub const OP_1NEGATE: u8 = 0x4f;
/// `OP_RESERVED` (`core:src/script/script.h:83`).
pub const OP_RESERVED: u8 = 0x50;
/// `OP_1` (`core:src/script/script.h:84`).
pub const OP_1: u8 = 0x51;
/// `OP_TRUE` (`core:src/script/script.h:85`).
pub const OP_TRUE: u8 = OP_1;
/// `OP_2` (`core:src/script/script.h:86`).
pub const OP_2: u8 = 0x52;
/// `OP_3` (`core:src/script/script.h:87`).
pub const OP_3: u8 = 0x53;
/// `OP_4` (`core:src/script/script.h:88`).
pub const OP_4: u8 = 0x54;
/// `OP_5` (`core:src/script/script.h:89`).
pub const OP_5: u8 = 0x55;
/// `OP_6` (`core:src/script/script.h:90`).
pub const OP_6: u8 = 0x56;
/// `OP_7` (`core:src/script/script.h:91`).
pub const OP_7: u8 = 0x57;
/// `OP_8` (`core:src/script/script.h:92`).
pub const OP_8: u8 = 0x58;
/// `OP_9` (`core:src/script/script.h:93`).
pub const OP_9: u8 = 0x59;
/// `OP_10` (`core:src/script/script.h:94`).
pub const OP_10: u8 = 0x5a;
/// `OP_11` (`core:src/script/script.h:95`).
pub const OP_11: u8 = 0x5b;
/// `OP_12` (`core:src/script/script.h:96`).
pub const OP_12: u8 = 0x5c;
/// `OP_13` (`core:src/script/script.h:97`).
pub const OP_13: u8 = 0x5d;
/// `OP_14` (`core:src/script/script.h:98`).
pub const OP_14: u8 = 0x5e;
/// `OP_15` (`core:src/script/script.h:99`).
pub const OP_15: u8 = 0x5f;
/// `OP_16` (`core:src/script/script.h:100`).
pub const OP_16: u8 = 0x60;
/// `OP_NOP` (`core:src/script/script.h:103`).
pub const OP_NOP: u8 = 0x61;
/// `OP_VER` (`core:src/script/script.h:104`).
pub const OP_VER: u8 = 0x62;
/// `OP_IF` (`core:src/script/script.h:105`).
pub const OP_IF: u8 = 0x63;
/// `OP_NOTIF` (`core:src/script/script.h:106`).
pub const OP_NOTIF: u8 = 0x64;
/// `OP_VERIF` (`core:src/script/script.h:107`).
pub const OP_VERIF: u8 = 0x65;
/// `OP_VERNOTIF` (`core:src/script/script.h:108`).
pub const OP_VERNOTIF: u8 = 0x66;
/// `OP_ELSE` (`core:src/script/script.h:109`).
pub const OP_ELSE: u8 = 0x67;
/// `OP_ENDIF` (`core:src/script/script.h:110`).
pub const OP_ENDIF: u8 = 0x68;
/// `OP_VERIFY` (`core:src/script/script.h:111`).
pub const OP_VERIFY: u8 = 0x69;
/// `OP_RETURN` (`core:src/script/script.h:112`).
pub const OP_RETURN: u8 = 0x6a;
/// `OP_TOALTSTACK` (`core:src/script/script.h:115`).
pub const OP_TOALTSTACK: u8 = 0x6b;
/// `OP_FROMALTSTACK` (`core:src/script/script.h:116`).
pub const OP_FROMALTSTACK: u8 = 0x6c;
/// `OP_2DROP` (`core:src/script/script.h:117`).
pub const OP_2DROP: u8 = 0x6d;
/// `OP_2DUP` (`core:src/script/script.h:118`).
pub const OP_2DUP: u8 = 0x6e;
/// `OP_3DUP` (`core:src/script/script.h:119`).
pub const OP_3DUP: u8 = 0x6f;
/// `OP_2OVER` (`core:src/script/script.h:120`).
pub const OP_2OVER: u8 = 0x70;
/// `OP_2ROT` (`core:src/script/script.h:121`).
pub const OP_2ROT: u8 = 0x71;
/// `OP_2SWAP` (`core:src/script/script.h:122`).
pub const OP_2SWAP: u8 = 0x72;
/// `OP_IFDUP` (`core:src/script/script.h:123`).
pub const OP_IFDUP: u8 = 0x73;
/// `OP_DEPTH` (`core:src/script/script.h:124`).
pub const OP_DEPTH: u8 = 0x74;
/// `OP_DROP` (`core:src/script/script.h:125`).
pub const OP_DROP: u8 = 0x75;
/// `OP_DUP` (`core:src/script/script.h:126`).
pub const OP_DUP: u8 = 0x76;
/// `OP_NIP` (`core:src/script/script.h:127`).
pub const OP_NIP: u8 = 0x77;
/// `OP_OVER` (`core:src/script/script.h:128`).
pub const OP_OVER: u8 = 0x78;
/// `OP_PICK` (`core:src/script/script.h:129`).
pub const OP_PICK: u8 = 0x79;
/// `OP_ROLL` (`core:src/script/script.h:130`).
pub const OP_ROLL: u8 = 0x7a;
/// `OP_ROT` (`core:src/script/script.h:131`).
pub const OP_ROT: u8 = 0x7b;
/// `OP_SWAP` (`core:src/script/script.h:132`).
pub const OP_SWAP: u8 = 0x7c;
/// `OP_TUCK` (`core:src/script/script.h:133`).
pub const OP_TUCK: u8 = 0x7d;
/// `OP_CAT` (`core:src/script/script.h:136`).
pub const OP_CAT: u8 = 0x7e;
/// `OP_SUBSTR` (`core:src/script/script.h:137`).
pub const OP_SUBSTR: u8 = 0x7f;
/// `OP_LEFT` (`core:src/script/script.h:138`).
pub const OP_LEFT: u8 = 0x80;
/// `OP_RIGHT` (`core:src/script/script.h:139`).
pub const OP_RIGHT: u8 = 0x81;
/// `OP_SIZE` (`core:src/script/script.h:140`).
pub const OP_SIZE: u8 = 0x82;
/// `OP_INVERT` (`core:src/script/script.h:143`).
pub const OP_INVERT: u8 = 0x83;
/// `OP_AND` (`core:src/script/script.h:144`).
pub const OP_AND: u8 = 0x84;
/// `OP_OR` (`core:src/script/script.h:145`).
pub const OP_OR: u8 = 0x85;
/// `OP_XOR` (`core:src/script/script.h:146`).
pub const OP_XOR: u8 = 0x86;
/// `OP_EQUAL` (`core:src/script/script.h:147`).
pub const OP_EQUAL: u8 = 0x87;
/// `OP_EQUALVERIFY` (`core:src/script/script.h:148`).
pub const OP_EQUALVERIFY: u8 = 0x88;
/// `OP_RESERVED1` (`core:src/script/script.h:149`).
pub const OP_RESERVED1: u8 = 0x89;
/// `OP_RESERVED2` (`core:src/script/script.h:150`).
pub const OP_RESERVED2: u8 = 0x8a;
/// `OP_1ADD` (`core:src/script/script.h:153`).
pub const OP_1ADD: u8 = 0x8b;
/// `OP_1SUB` (`core:src/script/script.h:154`).
pub const OP_1SUB: u8 = 0x8c;
/// `OP_2MUL` (`core:src/script/script.h:155`).
pub const OP_2MUL: u8 = 0x8d;
/// `OP_2DIV` (`core:src/script/script.h:156`).
pub const OP_2DIV: u8 = 0x8e;
/// `OP_NEGATE` (`core:src/script/script.h:157`).
pub const OP_NEGATE: u8 = 0x8f;
/// `OP_ABS` (`core:src/script/script.h:158`).
pub const OP_ABS: u8 = 0x90;
/// `OP_NOT` (`core:src/script/script.h:159`).
pub const OP_NOT: u8 = 0x91;
/// `OP_0NOTEQUAL` (`core:src/script/script.h:160`).
pub const OP_0NOTEQUAL: u8 = 0x92;
/// `OP_ADD` (`core:src/script/script.h:162`).
pub const OP_ADD: u8 = 0x93;
/// `OP_SUB` (`core:src/script/script.h:163`).
pub const OP_SUB: u8 = 0x94;
/// `OP_MUL` (`core:src/script/script.h:164`).
pub const OP_MUL: u8 = 0x95;
/// `OP_DIV` (`core:src/script/script.h:165`).
pub const OP_DIV: u8 = 0x96;
/// `OP_MOD` (`core:src/script/script.h:166`).
pub const OP_MOD: u8 = 0x97;
/// `OP_LSHIFT` (`core:src/script/script.h:167`).
pub const OP_LSHIFT: u8 = 0x98;
/// `OP_RSHIFT` (`core:src/script/script.h:168`).
pub const OP_RSHIFT: u8 = 0x99;
/// `OP_BOOLAND` (`core:src/script/script.h:170`).
pub const OP_BOOLAND: u8 = 0x9a;
/// `OP_BOOLOR` (`core:src/script/script.h:171`).
pub const OP_BOOLOR: u8 = 0x9b;
/// `OP_NUMEQUAL` (`core:src/script/script.h:172`).
pub const OP_NUMEQUAL: u8 = 0x9c;
/// `OP_NUMEQUALVERIFY` (`core:src/script/script.h:173`).
pub const OP_NUMEQUALVERIFY: u8 = 0x9d;
/// `OP_NUMNOTEQUAL` (`core:src/script/script.h:174`).
pub const OP_NUMNOTEQUAL: u8 = 0x9e;
/// `OP_LESSTHAN` (`core:src/script/script.h:175`).
pub const OP_LESSTHAN: u8 = 0x9f;
/// `OP_GREATERTHAN` (`core:src/script/script.h:176`).
pub const OP_GREATERTHAN: u8 = 0xa0;
/// `OP_LESSTHANOREQUAL` (`core:src/script/script.h:177`).
pub const OP_LESSTHANOREQUAL: u8 = 0xa1;
/// `OP_GREATERTHANOREQUAL` (`core:src/script/script.h:178`).
pub const OP_GREATERTHANOREQUAL: u8 = 0xa2;
/// `OP_MIN` (`core:src/script/script.h:179`).
pub const OP_MIN: u8 = 0xa3;
/// `OP_MAX` (`core:src/script/script.h:180`).
pub const OP_MAX: u8 = 0xa4;
/// `OP_WITHIN` (`core:src/script/script.h:182`).
pub const OP_WITHIN: u8 = 0xa5;
/// `OP_RIPEMD160` (`core:src/script/script.h:185`).
pub const OP_RIPEMD160: u8 = 0xa6;
/// `OP_SHA1` (`core:src/script/script.h:186`).
pub const OP_SHA1: u8 = 0xa7;
/// `OP_SHA256` (`core:src/script/script.h:187`).
pub const OP_SHA256: u8 = 0xa8;
/// `OP_HASH160` (`core:src/script/script.h:188`).
pub const OP_HASH160: u8 = 0xa9;
/// `OP_HASH256` (`core:src/script/script.h:189`).
pub const OP_HASH256: u8 = 0xaa;
/// `OP_CODESEPARATOR` (`core:src/script/script.h:190`).
pub const OP_CODESEPARATOR: u8 = 0xab;
/// `OP_CHECKSIG` (`core:src/script/script.h:191`).
pub const OP_CHECKSIG: u8 = 0xac;
/// `OP_CHECKSIGVERIFY` (`core:src/script/script.h:192`).
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
/// `OP_CHECKMULTISIG` (`core:src/script/script.h:193`).
pub const OP_CHECKMULTISIG: u8 = 0xae;
/// `OP_CHECKMULTISIGVERIFY` (`core:src/script/script.h:194`).
pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
/// `OP_NOP1` (`core:src/script/script.h:197`).
pub const OP_NOP1: u8 = 0xb0;
/// `OP_CHECKLOCKTIMEVERIFY` (`core:src/script/script.h:198`).
pub const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
/// `OP_NOP2` (`core:src/script/script.h:199`).
pub const OP_NOP2: u8 = 0xb1;
/// `OP_CHECKSEQUENCEVERIFY` (`core:src/script/script.h:200`).
pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
/// `OP_NOP3` (`core:src/script/script.h:201`).
pub const OP_NOP3: u8 = 0xb2;
/// `OP_NOP4` (`core:src/script/script.h:202`).
pub const OP_NOP4: u8 = 0xb3;
/// `OP_NOP5` (`core:src/script/script.h:203`).
pub const OP_NOP5: u8 = 0xb4;
/// `OP_NOP6` (`core:src/script/script.h:204`).
pub const OP_NOP6: u8 = 0xb5;
/// `OP_NOP7` (`core:src/script/script.h:205`).
pub const OP_NOP7: u8 = 0xb6;
/// `OP_NOP8` (`core:src/script/script.h:206`).
pub const OP_NOP8: u8 = 0xb7;
/// `OP_NOP9` (`core:src/script/script.h:207`).
pub const OP_NOP9: u8 = 0xb8;
/// `OP_NOP10` (`core:src/script/script.h:208`).
pub const OP_NOP10: u8 = 0xb9;
/// `OP_CHECKSIGADD` (`core:src/script/script.h:211`).
pub const OP_CHECKSIGADD: u8 = 0xba;
/// `OP_INVALIDOPCODE` (`core:src/script/script.h:213`).
pub const OP_INVALIDOPCODE: u8 = 0xff;

/// `MAX_OPCODE` (`core:src/script/script.h:217`): the highest opcode `HasValidOps` accepts.
pub const MAX_OPCODE: u8 = OP_NOP10;

/// `GetOpName` (`core:src/script/script.cpp:19-157`): the name in an `asm` text.
pub fn op_name(opcode: u8) -> &'static str {
    match opcode {
        OP_0 => "0",
        OP_PUSHDATA1 => "OP_PUSHDATA1",
        OP_PUSHDATA2 => "OP_PUSHDATA2",
        OP_PUSHDATA4 => "OP_PUSHDATA4",
        OP_1NEGATE => "-1",
        OP_RESERVED => "OP_RESERVED",
        OP_1 => "1",
        OP_2 => "2",
        OP_3 => "3",
        OP_4 => "4",
        OP_5 => "5",
        OP_6 => "6",
        OP_7 => "7",
        OP_8 => "8",
        OP_9 => "9",
        OP_10 => "10",
        OP_11 => "11",
        OP_12 => "12",
        OP_13 => "13",
        OP_14 => "14",
        OP_15 => "15",
        OP_16 => "16",
        OP_NOP => "OP_NOP",
        OP_VER => "OP_VER",
        OP_IF => "OP_IF",
        OP_NOTIF => "OP_NOTIF",
        OP_VERIF => "OP_VERIF",
        OP_VERNOTIF => "OP_VERNOTIF",
        OP_ELSE => "OP_ELSE",
        OP_ENDIF => "OP_ENDIF",
        OP_VERIFY => "OP_VERIFY",
        OP_RETURN => "OP_RETURN",
        OP_TOALTSTACK => "OP_TOALTSTACK",
        OP_FROMALTSTACK => "OP_FROMALTSTACK",
        OP_2DROP => "OP_2DROP",
        OP_2DUP => "OP_2DUP",
        OP_3DUP => "OP_3DUP",
        OP_2OVER => "OP_2OVER",
        OP_2ROT => "OP_2ROT",
        OP_2SWAP => "OP_2SWAP",
        OP_IFDUP => "OP_IFDUP",
        OP_DEPTH => "OP_DEPTH",
        OP_DROP => "OP_DROP",
        OP_DUP => "OP_DUP",
        OP_NIP => "OP_NIP",
        OP_OVER => "OP_OVER",
        OP_PICK => "OP_PICK",
        OP_ROLL => "OP_ROLL",
        OP_ROT => "OP_ROT",
        OP_SWAP => "OP_SWAP",
        OP_TUCK => "OP_TUCK",
        OP_CAT => "OP_CAT",
        OP_SUBSTR => "OP_SUBSTR",
        OP_LEFT => "OP_LEFT",
        OP_RIGHT => "OP_RIGHT",
        OP_SIZE => "OP_SIZE",
        OP_INVERT => "OP_INVERT",
        OP_AND => "OP_AND",
        OP_OR => "OP_OR",
        OP_XOR => "OP_XOR",
        OP_EQUAL => "OP_EQUAL",
        OP_EQUALVERIFY => "OP_EQUALVERIFY",
        OP_RESERVED1 => "OP_RESERVED1",
        OP_RESERVED2 => "OP_RESERVED2",
        OP_1ADD => "OP_1ADD",
        OP_1SUB => "OP_1SUB",
        OP_2MUL => "OP_2MUL",
        OP_2DIV => "OP_2DIV",
        OP_NEGATE => "OP_NEGATE",
        OP_ABS => "OP_ABS",
        OP_NOT => "OP_NOT",
        OP_0NOTEQUAL => "OP_0NOTEQUAL",
        OP_ADD => "OP_ADD",
        OP_SUB => "OP_SUB",
        OP_MUL => "OP_MUL",
        OP_DIV => "OP_DIV",
        OP_MOD => "OP_MOD",
        OP_LSHIFT => "OP_LSHIFT",
        OP_RSHIFT => "OP_RSHIFT",
        OP_BOOLAND => "OP_BOOLAND",
        OP_BOOLOR => "OP_BOOLOR",
        OP_NUMEQUAL => "OP_NUMEQUAL",
        OP_NUMEQUALVERIFY => "OP_NUMEQUALVERIFY",
        OP_NUMNOTEQUAL => "OP_NUMNOTEQUAL",
        OP_LESSTHAN => "OP_LESSTHAN",
        OP_GREATERTHAN => "OP_GREATERTHAN",
        OP_LESSTHANOREQUAL => "OP_LESSTHANOREQUAL",
        OP_GREATERTHANOREQUAL => "OP_GREATERTHANOREQUAL",
        OP_MIN => "OP_MIN",
        OP_MAX => "OP_MAX",
        OP_WITHIN => "OP_WITHIN",
        OP_RIPEMD160 => "OP_RIPEMD160",
        OP_SHA1 => "OP_SHA1",
        OP_SHA256 => "OP_SHA256",
        OP_HASH160 => "OP_HASH160",
        OP_HASH256 => "OP_HASH256",
        OP_CODESEPARATOR => "OP_CODESEPARATOR",
        OP_CHECKSIG => "OP_CHECKSIG",
        OP_CHECKSIGVERIFY => "OP_CHECKSIGVERIFY",
        OP_CHECKMULTISIG => "OP_CHECKMULTISIG",
        OP_CHECKMULTISIGVERIFY => "OP_CHECKMULTISIGVERIFY",
        OP_NOP1 => "OP_NOP1",
        OP_CHECKLOCKTIMEVERIFY => "OP_CHECKLOCKTIMEVERIFY",
        OP_CHECKSEQUENCEVERIFY => "OP_CHECKSEQUENCEVERIFY",
        OP_NOP4 => "OP_NOP4",
        OP_NOP5 => "OP_NOP5",
        OP_NOP6 => "OP_NOP6",
        OP_NOP7 => "OP_NOP7",
        OP_NOP8 => "OP_NOP8",
        OP_NOP9 => "OP_NOP9",
        OP_NOP10 => "OP_NOP10",
        OP_CHECKSIGADD => "OP_CHECKSIGADD",
        OP_INVALIDOPCODE => "OP_INVALIDOPCODE",
        _ => "OP_UNKNOWN",
    }
}
