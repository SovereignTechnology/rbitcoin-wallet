//! The frame codec: every message there and back, the documented bytes, every way a frame can be wrong,
//! every way a stream can be cut, and what `Debug` shows.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use rbw_ipc::{
    AuthEntry, BlockHashText, CHILD_FRAME_LIMIT, Chain, ChainConfig, DecodeError, Decoder,
    EdgeConfig, EncodeError, FileAccess, FileStage, HEADER_LEN, Hello, HelloMismatch, Limits,
    LogCategory, LogLevel, MAX_FRAME_LEN, Message, NodeLink, PROTOCOL_VERSION, Problem, Role,
    Secret, Subnet, TxidText, UtilConfig, WalletConfig, WalletDirEntry, WalletOption, WalletPlace,
    WalletPurpose, WalletStatus, WhitelistEntry,
};

/// Texts that stand for secrets in the samples. None of them, plain or as hex, may show in `{:?}`.
const SECRETS: [&str; 5] = [
    "sEcReT-uSeR",
    "sEcReT-sAlT",
    "sEcReT-hAsH",
    "sEcReT-gUi-sAlT",
    "sEcReT-gUi-hAsH",
];

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A configuration that uses every field, the unix node link and bytes that are not UTF-8.
fn full_config() -> EdgeConfig {
    EdgeConfig {
        chain: Chain::Regtest,
        client_name: "rbitcoin-wallet".into(),
        binds: vec![addr("127.0.0.1:18443"), addr("[::1]:18443")],
        allow: vec![
            Subnet {
                addr: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            },
            Subnet {
                addr: "fd00::".parse().unwrap(),
                prefix: 128,
            },
        ],
        auth: vec![AuthEntry {
            user: Secret::new(SECRETS[0]),
            salt: Secret::new(SECRETS[1]),
            hash: Secret::new(SECRETS[2]),
        }],
        gui: Some(AuthEntry {
            user: Secret::new("__gui__"),
            salt: Secret::new(SECRETS[3]),
            hash: Secret::new(SECRETS[4]),
        }),
        whitelist: vec![
            WhitelistEntry {
                user: b"alice".to_vec(),
                methods: vec![b"getblockcount".to_vec(), b"\xff\x00odd".to_vec()],
            },
            WhitelistEntry {
                user: b"nobody".to_vec(),
                methods: Vec::new(),
            },
        ],
        whitelist_default: true,
        limits: Limits {
            rpc_threads: 16,
            rpc_work_queue: 64,
            rpc_server_timeout: 30,
            rpc_max_connections: u32::MAX,
        },
        node: NodeLink::Unix {
            path: PathBuf::from(std::ffi::OsString::from(
                "/data/regtest/rbitcoin/rpc.sock \u{20bf}",
            )),
        },
        node_health: Some(addr("127.0.0.1:40001")),
        util: true,
        wallets: true,
        log: vec![
            LogCategory {
                name: "http".into(),
                level: LogLevel::Debug,
            },
            LogCategory {
                name: "rpc".into(),
                level: LogLevel::Trace,
            },
            // On, and writes no debug line (since version 13).
            LogCategory {
                name: "net".into(),
                level: LogLevel::Info,
            },
        ],
        log_path: PathBuf::from(std::ffi::OsString::from("/data/regtest/debug.log \u{20bf}")),
        log_ips: true,
        mock_time: Some(9_223_372_036),
        add_nodes: vec!["node.example".into(), "[2001:db8::1]:18444".into()],
    }
}

/// A configuration with everything optional absent or empty, and the TCP node link.
fn bare_config() -> EdgeConfig {
    EdgeConfig {
        chain: Chain::Main,
        client_name: String::new(),
        binds: Vec::new(),
        allow: Vec::new(),
        auth: Vec::new(),
        gui: None,
        whitelist: Vec::new(),
        whitelist_default: false,
        limits: Limits {
            rpc_threads: 1,
            rpc_work_queue: 1,
            rpc_server_timeout: 0,
            rpc_max_connections: 1,
        },
        node: NodeLink::Tcp {
            addr: addr("127.0.0.1:8332"),
            token_file: PathBuf::from("/node/rpc.token"),
        },
        node_health: None,
        util: false,
        wallets: false,
        log: Vec::new(),
        log_path: PathBuf::from("/d/debug.log"),
        log_ips: false,
        mock_time: None,
        add_nodes: Vec::new(),
    }
}

fn full_util_config() -> UtilConfig {
    UtilConfig {
        chain: Chain::Signet,
        threads: 16,
        tx_index: true,
        signer: true,
    }
}

const HASH: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

fn tip(height: u32, initial_download: bool) -> Message {
    Message::ChainTip {
        hash: BlockHashText::new(HASH).unwrap(),
        height,
        initial_download,
    }
}

fn chain_config(node: NodeLink) -> Message {
    Message::ChainConfig(ChainConfig {
        chain: Chain::Testnet4,
        node,
    })
}

/// At least one message of every type.
fn samples() -> Vec<Message> {
    let mut all = vec![
        Message::Hello(Hello::new(Role::Launcher, "0.0.1+abc")),
        Message::EdgeConfig(Box::new(full_config())),
        Message::EdgeConfig(Box::new(bare_config())),
        Message::UtilConfig(full_util_config()),
        Message::UtilConfig(UtilConfig {
            chain: Chain::Regtest,
            threads: 0,
            tx_index: false,
            signer: false,
        }),
        chain_config(NodeLink::Unix {
            path: PathBuf::from("/run/rpc.sock"),
        }),
        chain_config(NodeLink::Tcp {
            addr: addr("[::1]:8332"),
            token_file: PathBuf::from("/node/rpc.token"),
        }),
        tip(0, true),
        tip(u32::MAX, false),
        Message::ChainWarning {
            text: "Unknown new rules activated (versionbit 28)\n'\"%s".into(),
        },
        Message::WorkerLink { peer: Role::Util },
        Message::WorkerLink { peer: Role::Edge },
        Message::WorkerLink { peer: Role::Wallet },
        Message::WalletConfig(Box::new(WalletConfig {
            chain: Chain::Regtest,
            magic: [0xfa, 0xbf, 0xb5, 0xda],
            client_name: "Bitcoin Core".into(),
            wallet: b"w \xff/1".to_vec(),
            purpose: WalletPurpose::Create,
            place: WalletPlace::Folder("/d/regtest/wallets/w".into()),
            restore_to: None,
            net_datadir: "/d/regtest".into(),
            allow_network_fs: true,
            allow_fs: false,
            force_journal: false,
            threads: 16,
            signer: true,
            signer_any_transaction: true,
            options: vec![WalletOption {
                name: "-fallbackfee".into(),
                value: b"0.0002".to_vec(),
            }],
            deprecated_rpc: vec![b"bip125".to_vec()],
            log: Vec::new(),
        })),
        Message::WalletConfig(Box::new(WalletConfig {
            chain: Chain::Main,
            magic: [0xf9, 0xbe, 0xb4, 0xd9],
            client_name: String::new(),
            wallet: Vec::new(),
            purpose: WalletPurpose::Startup,
            place: WalletPlace::Refused {
                status: WalletStatus::NotFound,
                text: "Failed to load database path '/d'. Path does not exist.".into(),
            },
            restore_to: None,
            net_datadir: "/d".into(),
            allow_network_fs: false,
            allow_fs: false,
            force_journal: true,
            threads: 1,
            signer: false,
            signer_any_transaction: false,
            options: Vec::new(),
            deprecated_rpc: Vec::new(),
            log: Vec::new(),
        })),
        Message::WalletConfig(Box::new(WalletConfig {
            chain: Chain::Signet,
            magic: [0x0a, 0x03, 0xcf, 0x40],
            client_name: "Bitcoin Core".into(),
            wallet: b"./w\xff".to_vec(),
            purpose: WalletPurpose::Restore,
            place: WalletPlace::Refused {
                status: WalletStatus::BadPath,
                text: "Wallet name given as a path must be normalized".into(),
            },
            restore_to: Some(std::ffi::OsStr::from_bytes(b"/d/signet/wallets/./w\xff").into()),
            net_datadir: "/d/signet".into(),
            allow_network_fs: false,
            allow_fs: false,
            force_journal: false,
            threads: 1,
            signer: true,
            signer_any_transaction: false,
            options: Vec::new(),
            deprecated_rpc: Vec::new(),
            log: Vec::new(),
        })),
        Message::WalletStart {
            id: u64::MAX,
            wallet: b"w".to_vec(),
            purpose: WalletPurpose::Load,
            file: None,
        },
        Message::WalletStart {
            id: 8,
            wallet: b"w".to_vec(),
            purpose: WalletPurpose::Restore,
            file: Some(b"/backups/w\xff.bak".to_vec()),
        },
        Message::WalletStart {
            id: 9,
            wallet: b"w".to_vec(),
            purpose: WalletPurpose::Restore,
            file: Some(Vec::new()),
        },
        Message::FileOpen {
            id: 1,
            wallet: b"w \xff".to_vec(),
            path: b"../x\xff.bak".to_vec(),
            access: FileAccess::Write,
        },
        Message::FileOpen {
            id: u64::MAX,
            wallet: Vec::new(),
            path: Vec::new(),
            access: FileAccess::Create,
        },
        Message::FileOpen {
            id: 2,
            wallet: b"w".to_vec(),
            path: b"/b".to_vec(),
            access: FileAccess::Read,
        },
        Message::FileHandle { id: 3 },
        Message::FileRefused {
            id: 3,
            errno: 2,
            stage: FileStage::Status,
        },
        Message::FileRefused {
            id: u64::MAX,
            errno: u32::MAX,
            stage: FileStage::Open,
        },
        Message::FileReady { id: 3 },
        Message::FileClose {
            id: 3,
            remove: true,
        },
        Message::FileClose {
            id: 4,
            remove: false,
        },
        Message::WalletStarted {
            id: 0,
            wallet: Vec::new(),
        },
        Message::WalletStartFailed {
            id: 7,
            text: "Unable to start rbw-walletd".into(),
        },
        Message::WalletGone {
            wallet: b"\x00".to_vec(),
        },
        Message::WalletDirQuery { id: 1 },
        Message::WalletDirAnswer {
            id: 1,
            wallets: vec![
                WalletDirEntry {
                    name: Vec::new(),
                    legacy: true,
                },
                WalletDirEntry {
                    name: b"a/b".to_vec(),
                    legacy: false,
                },
            ],
        },
        Message::WalletDirAnswer {
            id: 2,
            wallets: Vec::new(),
        },
        Message::WarmupFinished,
        Message::WarmupEnded,
        Message::WalletOpened {
            load_on_startup: None,
        },
        Message::WalletOpened {
            load_on_startup: Some(false),
        },
        Message::WalletClosed {
            load_on_startup: Some(true),
        },
        Message::WalletTransaction {
            txid: TxidText::new(HASH).unwrap(),
            block: None,
        },
        Message::WalletTransaction {
            txid: TxidText::new(HASH).unwrap(),
            block: Some((BlockHashText::new(HASH).unwrap(), 840_000)),
        },
        Message::SettingsUpdated { ok: true },
        Message::SettingsUpdated { ok: false },
        Message::LogSync { seq: 1 },
        Message::LogSynced { seq: u64::MAX },
        Message::Shutdown,
        Message::Listener {
            addr: addr("127.0.0.1:8332"),
        },
        Message::Listener {
            addr: addr("[::1]:18443"),
        },
        Message::ListenersBound {
            addrs: vec![addr("127.0.0.1:8332"), addr("[::1]:8332")],
        },
        Message::ListenersBound { addrs: Vec::new() },
        Message::InitError {
            text: "Unable to bind any endpoint for RPC server".into(),
        },
        Message::NodeServing,
        Message::StopRequested,
        Message::Warning {
            text: "quote \" backslash \\ newline \n tab \t del \u{7f} \u{20bf}".into(),
        },
    ];
    for role in [Role::Edge, Role::Chain, Role::Util, Role::Wallet] {
        all.push(Message::Hello(Hello::new(role, "")));
    }
    for chain in [Chain::Test, Chain::Testnet4, Chain::Signet] {
        let mut config = bare_config();
        config.chain = chain;
        all.push(Message::EdgeConfig(Box::new(config)));
    }
    all
}

/// A frame around any payload.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// What `payload` in a frame decodes to.
fn decode(payload: &str) -> Result<Message, DecodeError> {
    Message::decode(&frame(payload.as_bytes()))
}

#[track_caller]
fn error_of(payload: &str) -> DecodeError {
    decode(payload).expect_err(payload)
}

fn field(field: &'static str, problem: Problem) -> DecodeError {
    DecodeError::Field { field, problem }
}

/// Everything a decoder holds after `bytes`, fed in the given pieces.
fn decode_stream(pieces: &[&[u8]]) -> Result<Vec<Message>, DecodeError> {
    let mut decoder = Decoder::new(MAX_FRAME_LEN);
    let mut out = Vec::new();
    for piece in pieces {
        decoder.feed(piece);
        while let Some(message) = decoder.next_message()? {
            out.push(message);
        }
    }
    decoder.end_of_stream()?;
    Ok(out)
}

#[test]
fn every_message_type_has_a_sample() {
    let samples = samples();
    for tag in Message::TAGS {
        assert!(
            samples.iter().any(|m| m.tag() == tag),
            "no sample for {tag}"
        );
    }
    for sample in &samples {
        assert!(Message::TAGS.contains(&sample.tag()));
    }
}

#[test]
fn every_message_round_trips() {
    for message in samples() {
        let bytes = message.encode().unwrap();
        assert_eq!(Message::decode(&bytes), Ok(message.clone()), "{message:?}");
        assert_eq!(decode_stream(&[&bytes]), Ok(vec![message]));
    }
}

#[test]
fn the_bytes_are_the_documented_ones() {
    let bound = Message::ListenersBound {
        addrs: vec![addr("127.0.0.1:8332"), addr("[::1]:8332")],
    };
    let payload = br#"{"type":"listeners_bound","addrs":["127.0.0.1:8332","[::1]:8332"]}"#;
    assert_eq!(bound.encode().unwrap(), frame(payload));
    assert_eq!(HEADER_LEN, 4);
    assert_eq!(&bound.encode().unwrap()[..4], &[0, 0, 0, 66]);
    let listener = Message::Listener {
        addr: addr("[::1]:18443"),
    };
    assert_eq!(
        listener.encode().unwrap(),
        frame(br#"{"type":"listener","addr":"[::1]:18443"}"#)
    );

    let open = Message::FileOpen {
        id: 5,
        wallet: b"w".to_vec(),
        path: b"/b".to_vec(),
        access: FileAccess::Create,
    };
    assert_eq!(
        open.encode().unwrap(),
        frame(br#"{"type":"file_open","id":5,"wallet":"77","path":"2f62","access":"create"}"#)
    );
    let refused = Message::FileRefused {
        id: 5,
        errno: 17,
        stage: FileStage::Status,
    };
    assert_eq!(
        refused.encode().unwrap(),
        frame(br#"{"type":"file_refused","id":5,"errno":17,"stage":"status"}"#)
    );
    let start = Message::WalletStart {
        id: 6,
        wallet: b"w".to_vec(),
        purpose: WalletPurpose::Restore,
        file: Some(b"b".to_vec()),
    };
    assert_eq!(
        start.encode().unwrap(),
        frame(br#"{"type":"wallet_start","id":6,"wallet":"77","purpose":"restore","file":"62"}"#)
    );

    let hello = Message::Hello(Hello::new(Role::Edge, "b1"));
    assert_eq!(
        hello.encode().unwrap(),
        frame(br#"{"type":"hello","protocol":16,"role":"edge","build":"b1"}"#)
    );
    assert_eq!(
        Message::UtilConfig(full_util_config()).encode().unwrap(),
        frame(br#"{"type":"util_config","chain":"signet","threads":16,"tx_index":true,"signer":true}"#)
    );
    assert_eq!(
        chain_config(NodeLink::Unix {
            path: PathBuf::from("/s")
        })
        .encode()
        .unwrap(),
        frame(
            br#"{"type":"chain_config","chain":"testnet4","node":{"kind":"unix","path":"2f73"}}"#
        )
    );
    assert_eq!(
        tip(7, false).encode().unwrap(),
        frame(
            format!(
                r#"{{"type":"chain_tip","hash":"{HASH}","height":7,"initial_download":false}}"#
            )
            .as_bytes()
        )
    );
    assert_eq!(
        Message::WorkerLink { peer: Role::Util }.encode().unwrap(),
        frame(br#"{"type":"worker_link","peer":"util"}"#)
    );
    assert_eq!(
        Message::Shutdown.encode().unwrap(),
        frame(br#"{"type":"shutdown"}"#)
    );

    // Bytes travel as hex, text as text, an absent option as null.
    let config = String::from_utf8(
        Message::EdgeConfig(Box::new(bare_config()))
            .encode()
            .unwrap()[4..]
            .to_vec(),
    )
    .unwrap();
    assert_eq!(
        config,
        concat!(
            r#"{"type":"edge_config","chain":"main","client_name":"","binds":[],"allow":[],"#,
            r#""auth":[],"gui":null,"whitelist":[],"whitelist_default":false,"#,
            r#""limits":{"rpc_threads":1,"rpc_work_queue":1,"rpc_server_timeout":0,"#,
            r#""rpc_max_connections":1},"#,
            r#""node":{"kind":"tcp","addr":"127.0.0.1:8332","token_file":"2f6e6f64652f7270632e746f6b656e"},"#,
            r#""node_health":null,"util":false,"wallets":false,"log":[],"log_path":"2f642f64656275672e6c6f67","log_ips":false,"#,
            r#""mock_time":null,"add_nodes":[]}"#
        )
    );
}

#[test]
fn a_stream_cut_anywhere_decodes_the_same() {
    let samples = samples();
    let stream: Vec<u8> = samples.iter().flat_map(|m| m.encode().unwrap()).collect();
    assert_eq!(decode_stream(&[&stream]), Ok(samples.clone()));

    for cut in 0..=stream.len() {
        let (a, b) = stream.split_at(cut);
        assert_eq!(decode_stream(&[a, b]), Ok(samples.clone()), "cut at {cut}");
    }

    let single: Vec<&[u8]> = stream.chunks(1).collect();
    assert_eq!(decode_stream(&single), Ok(samples.clone()));
    let sevens: Vec<&[u8]> = stream.chunks(7).collect();
    assert_eq!(decode_stream(&sevens), Ok(samples));
}

#[test]
fn a_short_prefix_or_payload_is_truncated() {
    let bytes = Message::NodeServing.encode().unwrap();
    for have in 0..bytes.len() {
        let part = &bytes[..have];
        assert_eq!(
            Message::decode(part),
            Err(DecodeError::Truncated { have }),
            "{have} bytes"
        );

        // A stream may still deliver the rest, so the decoder only asks for more; the end of the
        // stream is what makes it an error.
        let mut decoder = Decoder::new(MAX_FRAME_LEN);
        decoder.feed(part);
        assert_eq!(decoder.next_message(), Ok(None));
        assert_eq!(decoder.buffered(), have);
        let expected = if have == 0 {
            Ok(())
        } else {
            Err(DecodeError::Truncated { have })
        };
        assert_eq!(decoder.end_of_stream(), expected);
    }
}

#[test]
fn an_oversize_length_is_refused_before_its_payload() {
    let over = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
    let too_large = DecodeError::FrameTooLarge {
        len: u64::try_from(MAX_FRAME_LEN + 1).unwrap(),
        max: MAX_FRAME_LEN,
    };
    assert_eq!(Message::decode(&over), Err(too_large.clone()));
    assert_eq!(decode_stream(&[&over]), Err(too_large));
    assert_eq!(
        Message::decode(&[0xff, 0xff, 0xff, 0xff]),
        Err(DecodeError::FrameTooLarge {
            len: 0xffff_ffff,
            max: MAX_FRAME_LEN
        })
    );

    // The launcher's lower limit: one byte over is refused with only the prefix in hand, the limit
    // itself is a frame to wait for.
    let mut decoder = Decoder::new(CHILD_FRAME_LIMIT);
    decoder.feed(&u32::try_from(CHILD_FRAME_LIMIT).unwrap().to_be_bytes());
    assert_eq!(decoder.next_message(), Ok(None));
    let mut decoder = Decoder::new(CHILD_FRAME_LIMIT);
    decoder.feed(&u32::try_from(CHILD_FRAME_LIMIT + 1).unwrap().to_be_bytes());
    let refused = DecodeError::FrameTooLarge {
        len: u64::try_from(CHILD_FRAME_LIMIT + 1).unwrap(),
        max: CHILD_FRAME_LIMIT,
    };
    assert_eq!(decoder.next_message(), Err(refused.clone()));

    // The error is final, and what is fed after it is dropped.
    decoder.feed(&Message::Shutdown.encode().unwrap());
    assert_eq!(decoder.buffered(), 0);
    assert_eq!(decoder.next_message(), Err(refused.clone()));
    assert_eq!(decoder.end_of_stream(), Err(refused));

    // A limit above the format's own is the format's.
    let mut decoder = Decoder::new(usize::MAX);
    decoder.feed(&over);
    assert!(matches!(
        decoder.next_message(),
        Err(DecodeError::FrameTooLarge {
            max: MAX_FRAME_LEN,
            ..
        })
    ));
}

#[test]
fn a_message_over_the_limit_is_not_encoded() {
    let mut config = bare_config();
    config.whitelist.push(WhitelistEntry {
        user: vec![b'u'; MAX_FRAME_LEN / 2 + 1],
        methods: Vec::new(),
    });
    let result = Message::EdgeConfig(Box::new(config)).encode();
    assert!(
        matches!(result, Err(EncodeError::TooLarge { len, max: MAX_FRAME_LEN }) if len > MAX_FRAME_LEN),
        "{:?}",
        result.map(|bytes| bytes.len())
    );
}

#[test]
fn a_payload_that_is_not_json_is_refused() {
    assert_eq!(error_of(""), DecodeError::NotJson { offset: 0 });
    assert!(matches!(
        error_of(r#"{"type":"#),
        DecodeError::NotJson { .. }
    ));
    assert!(matches!(error_of("hello"), DecodeError::NotJson { .. }));
    assert!(matches!(
        error_of(r#"{"type":"shutdown"}}"#),
        DecodeError::NotJson { .. }
    ));
    assert!(matches!(
        error_of(r#"{"type":"shutdown"}{"type":"shutdown"}"#),
        DecodeError::NotJson { .. }
    ));
    // A byte that is no UTF-8 inside a string: `rbw-json` refuses the document.
    assert!(matches!(
        Message::decode(&frame(b"{\"type\":\"warning\",\"text\":\"\xff\"}")),
        Err(DecodeError::NotJson { .. })
    ));
}

#[test]
fn a_payload_that_is_not_an_object_is_refused() {
    for payload in [
        "[]",
        r#"[{"type":"shutdown"}]"#,
        r#""shutdown""#,
        "1",
        "true",
        "null",
    ] {
        assert_eq!(error_of(payload), DecodeError::NotAnObject, "{payload}");
    }
}

#[test]
fn an_unknown_or_unreadable_type_is_refused() {
    assert_eq!(
        error_of(r#"{"type":"reboot"}"#),
        DecodeError::UnknownType("reboot".into())
    );
    assert_eq!(
        error_of(r#"{"type":""}"#),
        DecodeError::UnknownType(String::new())
    );
    assert_eq!(
        error_of(r#"{"type":"Shutdown"}"#),
        DecodeError::UnknownType("Shutdown".into())
    );
    let long = format!(r#"{{"type":"{}"}}"#, "x".repeat(500));
    assert_eq!(error_of(&long), DecodeError::UnknownType("x".repeat(64)));

    assert_eq!(error_of("{}"), field("type", Problem::Missing));
    assert_eq!(
        error_of(r#"{"kind":"shutdown"}"#),
        field("type", Problem::Missing)
    );
    for payload in [
        r#"{"type":1}"#,
        r#"{"type":null}"#,
        r#"{"type":["shutdown"]}"#,
    ] {
        assert_eq!(
            error_of(payload),
            field("type", Problem::WrongType),
            "{payload}"
        );
    }
}

#[test]
fn a_missing_field_is_refused() {
    assert_eq!(
        error_of(r#"{"type":"hello","role":"edge","build":"b"}"#),
        field("protocol", Problem::Missing)
    );
    assert_eq!(
        error_of(r#"{"type":"hello","protocol":1,"build":"b"}"#),
        field("role", Problem::Missing)
    );
    assert_eq!(
        error_of(r#"{"type":"hello","protocol":1,"role":"edge"}"#),
        field("build", Problem::Missing)
    );
    assert_eq!(
        error_of(r#"{"type":"listeners_bound"}"#),
        field("addrs", Problem::Missing)
    );
    assert_eq!(
        error_of(r#"{"type":"init_error"}"#),
        field("text", Problem::Missing)
    );
    assert_eq!(
        error_of(r#"{"type":"warning"}"#),
        field("text", Problem::Missing)
    );
    assert_eq!(
        error_of(r#"{"type":"worker_link"}"#),
        field("peer", Problem::Missing)
    );
    for (payload, name) in [
        (
            r#"{"type":"util_config","threads":1,"tx_index":true,"signer":true}"#,
            "chain",
        ),
        (
            r#"{"type":"util_config","chain":"main","tx_index":true,"signer":true}"#,
            "threads",
        ),
        (
            r#"{"type":"util_config","chain":"main","threads":1,"signer":true}"#,
            "tx_index",
        ),
        (
            r#"{"type":"util_config","chain":"main","threads":1,"tx_index":true}"#,
            "signer",
        ),
        (
            r#"{"type":"chain_config","node":{"kind":"unix","path":"2f"}}"#,
            "chain",
        ),
        (r#"{"type":"chain_config","chain":"main"}"#, "node"),
        (
            r#"{"type":"chain_config","chain":"main","node":{"kind":"unix"}}"#,
            "path",
        ),
        (
            r#"{"type":"chain_tip","height":1,"initial_download":true}"#,
            "hash",
        ),
        (r#"{"type":"chain_warning"}"#, "text"),
    ] {
        assert_eq!(error_of(payload), field(name, Problem::Missing));
    }

    // Each member of the configuration in turn, at every level.
    let config = String::from_utf8(
        Message::EdgeConfig(Box::new(full_config()))
            .encode()
            .unwrap()[4..]
            .to_vec(),
    )
    .unwrap();
    let fields = [
        "chain",
        "client_name",
        "binds",
        "allow",
        "auth",
        "gui",
        "whitelist",
        "whitelist_default",
        "limits",
        "node",
        "node_health",
        "util",
        "log",
        "log_path",
        "log_ips",
        "mock_time",
        "add_nodes",
        "addr",
        "prefix",
        "user",
        "salt",
        "hash",
        "methods",
        "rpc_threads",
        "rpc_work_queue",
        "rpc_server_timeout",
        "rpc_max_connections",
        "kind",
        "path",
        "name",
        "level",
    ];
    for name in fields {
        // Renaming a member makes the right name missing; which error comes first depends on the
        // order of reading, so both are fine, and nothing else is.
        let renamed = config.replacen(&format!("\"{name}\":"), &format!("\"{name}_\":"), 1);
        assert_ne!(renamed, config, "{name} not in the sample");
        let error = error_of(&renamed);
        assert!(
            error == field(name, Problem::Missing)
                || error == DecodeError::UnexpectedField(format!("{name}_")),
            "{name}: {error:?}"
        );
    }
}

#[test]
fn a_mistyped_field_is_refused() {
    let wrong = [
        (
            r#"{"type":"hello","protocol":"1","role":"edge","build":"b"}"#,
            "protocol",
        ),
        (
            r#"{"type":"hello","protocol":true,"role":"edge","build":"b"}"#,
            "protocol",
        ),
        (
            r#"{"type":"hello","protocol":1,"role":1,"build":"b"}"#,
            "role",
        ),
        (
            r#"{"type":"hello","protocol":1,"role":"edge","build":null}"#,
            "build",
        ),
        (
            r#"{"type":"hello","protocol":1,"role":"edge","build":["b"]}"#,
            "build",
        ),
        (
            r#"{"type":"listeners_bound","addrs":"127.0.0.1:1"}"#,
            "addrs",
        ),
        (r#"{"type":"listeners_bound","addrs":{}}"#, "addrs"),
        (r#"{"type":"listeners_bound","addrs":[1]}"#, "addrs"),
        (r#"{"type":"listeners_bound","addrs":[null]}"#, "addrs"),
        (r#"{"type":"init_error","text":1}"#, "text"),
        (r#"{"type":"warning","text":{"text":"x"}}"#, "text"),
        (r#"{"type":"worker_link","peer":4}"#, "peer"),
        (
            r#"{"type":"util_config","chain":1,"threads":1,"tx_index":true,"signer":true}"#,
            "chain",
        ),
        (
            r#"{"type":"util_config","chain":"main","threads":"1","tx_index":true,"signer":true}"#,
            "threads",
        ),
        (
            r#"{"type":"util_config","chain":"main","threads":1,"tx_index":1,"signer":true}"#,
            "tx_index",
        ),
        (
            r#"{"type":"util_config","chain":"main","threads":1,"tx_index":true,"signer":"a"}"#,
            "signer",
        ),
        (
            r#"{"type":"chain_config","chain":"main","node":"2f"}"#,
            "node",
        ),
        (
            r#"{"type":"chain_tip","hash":7,"height":1,"initial_download":true}"#,
            "hash",
        ),
    ];
    for (payload, name) in wrong {
        assert_eq!(
            error_of(payload),
            field(name, Problem::WrongType),
            "{payload}"
        );
    }

    let config = String::from_utf8(
        Message::EdgeConfig(Box::new(full_config()))
            .encode()
            .unwrap()[4..]
            .to_vec(),
    )
    .unwrap();
    let swaps = [
        (
            r#""whitelist_default":true"#,
            r#""whitelist_default":1"#,
            "whitelist_default",
        ),
        (
            r#""rpc_threads":16"#,
            r#""rpc_threads":"16""#,
            "rpc_threads",
        ),
        (r#""limits":{"#, r#""limits":[],"limits_":{"#, "limits"),
        (r#""gui":{"#, r#""gui":7,"x":{"#, "gui"),
        (r#""prefix":8"#, r#""prefix":"8""#, "prefix"),
        (r#""binds":["#, r#""binds":[[],"#, "binds"),
        (r#""auth":[{"#, r#""auth":[1,{"#, "auth"),
        (r#""methods":["#, r#""methods":[1,"#, "methods"),
        (
            r#""node_health":"127.0.0.1:40001""#,
            r#""node_health":40001"#,
            "node_health",
        ),
        (r#""util":true"#, r#""util":1"#, "util"),
        (r#""level":"debug""#, r#""level":0"#, "level"),
        (r#""log_ips":true"#, r#""log_ips":"true""#, "log_ips"),
        (r#""log_path":""#, r#""log_path":7,"y":""#, "log_path"),
        (
            r#""mock_time":9223372036"#,
            r#""mock_time":"9223372036""#,
            "mock_time",
        ),
        (r#""add_nodes":["#, r#""add_nodes":[7,"#, "add_nodes"),
    ];
    for (from, to, name) in swaps {
        let changed = config.replacen(from, to, 1);
        assert_ne!(changed, config, "{from} not in the sample");
        assert_eq!(
            error_of(&changed),
            field(name, Problem::WrongType),
            "{name}"
        );
    }
}

#[test]
fn an_unreadable_value_is_refused() {
    let hello = |protocol: &str, role: &str| {
        format!(r#"{{"type":"hello","protocol":{protocol},"role":"{role}","build":"b"}}"#)
    };
    for protocol in ["-1", "1.0", "1e0", "4294967296", "18446744073709551616"] {
        assert_eq!(
            error_of(&hello(protocol, "edge")),
            field("protocol", Problem::BadValue),
            "{protocol}"
        );
    }
    for role in ["", "Edge", "edge ", "node"] {
        assert_eq!(
            error_of(&hello("1", role)),
            field("role", Problem::BadValue),
            "{role}"
        );
    }
    for bad in ["localhost:8332", "127.0.0.1", "127.0.0.1:65536", "::1", ""] {
        let payload = format!(r#"{{"type":"listeners_bound","addrs":["{bad}"]}}"#);
        assert_eq!(
            error_of(&payload),
            field("addrs", Problem::BadValue),
            "{bad}"
        );
        let payload = format!(r#"{{"type":"listener","addr":"{bad}"}}"#);
        assert_eq!(
            error_of(&payload),
            field("addr", Problem::BadValue),
            "{bad}"
        );
    }

    let config = String::from_utf8(
        Message::EdgeConfig(Box::new(full_config()))
            .encode()
            .unwrap()[4..]
            .to_vec(),
    )
    .unwrap();
    let user = hex(SECRETS[0].as_bytes());
    let swaps = [
        (
            r#""chain":"regtest""#.to_string(),
            r#""chain":"regtest2""#.to_string(),
            "chain",
        ),
        // hex: an odd length, an upper-case digit, a character that is no digit
        (
            format!(r#""user":"{user}""#),
            format!(r#""user":"{user}0""#),
            "user",
        ),
        (
            format!(r#""user":"{user}""#),
            format!(r#""user":"{}""#, user.to_uppercase()),
            "user",
        ),
        (
            format!(r#""user":"{user}""#),
            r#""user":"zz""#.to_string(),
            "user",
        ),
        (r#""prefix":8"#.into(), r#""prefix":33"#.into(), "prefix"),
        (r#""prefix":128"#.into(), r#""prefix":129"#.into(), "prefix"),
        (r#""prefix":8"#.into(), r#""prefix":256"#.into(), "prefix"),
        (
            r#""addr":"10.0.0.0""#.into(),
            r#""addr":"10.0.0""#.into(),
            "addr",
        ),
        (
            r#""rpc_threads":16"#.into(),
            r#""rpc_threads":-16"#.into(),
            "rpc_threads",
        ),
        (
            r#""rpc_work_queue":64"#.into(),
            r#""rpc_work_queue":6.4e1"#.into(),
            "rpc_work_queue",
        ),
        (r#""kind":"unix""#.into(), r#""kind":"pipe""#.into(), "kind"),
        (
            r#""level":"trace""#.into(),
            r#""level":"warning""#.into(),
            "level",
        ),
    ];
    for (from, to, name) in swaps {
        let changed = config.replacen(&from, &to, 1);
        assert_ne!(changed, config, "{from} not in the sample");
        assert_eq!(
            error_of(&changed),
            field(name, Problem::BadValue),
            "{from} -> {to}"
        );
    }
}

#[test]
fn an_extra_or_repeated_field_is_refused() {
    assert_eq!(
        error_of(r#"{"type":"shutdown","now":true}"#),
        DecodeError::UnexpectedField("now".into())
    );
    assert_eq!(
        error_of(r#"{"type":"shutdown","type":"shutdown"}"#),
        DecodeError::UnexpectedField("type".into())
    );
    assert_eq!(
        error_of(r#"{"type":"warning","text":"a","text":"b"}"#),
        DecodeError::UnexpectedField("text".into())
    );
    assert_eq!(
        error_of(r#"{"type":"hello","protocol":1,"role":"edge","build":"b","pid":7}"#),
        DecodeError::UnexpectedField("pid".into())
    );
    // The fields of one message are not accepted on another.
    assert_eq!(
        error_of(r#"{"type":"node_serving","text":"x"}"#),
        DecodeError::UnexpectedField("text".into())
    );

    let config = String::from_utf8(
        Message::EdgeConfig(Box::new(full_config()))
            .encode()
            .unwrap()[4..]
            .to_vec(),
    )
    .unwrap();
    for (from, to) in [
        (r#""rpc_threads":16"#, r#""rpc_threads":16,"rpc_extra":1"#),
        (r#""prefix":8"#, r#""prefix":8,"mask":"255.0.0.0""#),
        (r#""kind":"unix""#, r#""kind":"unix","token_file":"00""#),
        (r#""level":"debug""#, r#""level":"debug","always":true"#),
    ] {
        let changed = config.replacen(from, to, 1);
        assert_ne!(changed, config, "{from} not in the sample");
        assert!(
            matches!(error_of(&changed), DecodeError::UnexpectedField(_)),
            "{to}: {:?}",
            error_of(&changed)
        );
    }
}

#[test]
fn only_the_one_encoding_is_accepted() {
    let not_canonical = [
        // whitespace anywhere `rbw-json` allows it
        r#" {"type":"shutdown"}"#,
        "{\"type\":\"shutdown\"}\n",
        r#"{"type": "shutdown"}"#,
        r#"{ "type":"shutdown"}"#,
        // another member order
        r#"{"type":"hello","role":"edge","protocol":1,"build":"b"}"#,
        r#"{"protocol":1,"type":"hello","role":"edge","build":"b"}"#,
        // an escape the writer does not use: the "d" of "shutdown" as a four-digit escape. The
        // backslash and the rest are joined here so that no tool mistakes the text for an escape.
        concat!(r#"{"type":"shut\"#, r#"u0064own"}"#),
        r#"{"type":"warning","text":"\/"}"#,
        // a number or an address in another spelling
        r#"{"type":"hello","protocol":01,"role":"edge","build":"b"}"#,
        r#"{"type":"listeners_bound","addrs":["[0:0:0:0:0:0:0:1]:8332"]}"#,
        r#"{"type":"listeners_bound","addrs":["[::1]:08332"]}"#,
        r#"{"type":"listener","addr":"[0::1]:8332"}"#,
    ];
    for payload in not_canonical {
        let error = error_of(payload);
        assert!(
            matches!(
                error,
                DecodeError::NotCanonical
                    | DecodeError::NotJson { .. }
                    | DecodeError::Field {
                        problem: Problem::BadValue,
                        ..
                    }
            ),
            "{payload}: {error:?}"
        );
    }
    // The ones that read cleanly and differ only in spelling are exactly `NotCanonical`.
    for payload in &not_canonical[..8] {
        assert_eq!(error_of(payload), DecodeError::NotCanonical, "{payload}");
    }
}

#[test]
fn bytes_after_a_frame_are_refused_by_the_one_shot_decoder() {
    let mut bytes = Message::Shutdown.encode().unwrap();
    bytes.push(b'\n');
    assert_eq!(Message::decode(&bytes), Err(DecodeError::TrailingBytes));

    let mut two = Message::Shutdown.encode().unwrap();
    two.extend_from_slice(&Message::NodeServing.encode().unwrap());
    assert_eq!(Message::decode(&two), Err(DecodeError::TrailingBytes));
    // In a stream they are the next frame.
    assert_eq!(
        decode_stream(&[&two]),
        Ok(vec![Message::Shutdown, Message::NodeServing])
    );
    assert_eq!(
        decode_stream(&[&bytes]),
        Err(DecodeError::Truncated { have: 1 })
    );
}

#[test]
fn the_first_error_of_a_stream_is_final() {
    let mut stream = Message::NodeServing.encode().unwrap();
    stream.extend_from_slice(&frame(b"[]"));
    stream.extend_from_slice(&Message::Shutdown.encode().unwrap());

    let mut decoder = Decoder::new(MAX_FRAME_LEN);
    decoder.feed(&stream);
    assert_eq!(decoder.next_message(), Ok(Some(Message::NodeServing)));
    assert_eq!(decoder.next_message(), Err(DecodeError::NotAnObject));
    assert_eq!(decoder.next_message(), Err(DecodeError::NotAnObject));
    decoder.feed(&Message::Shutdown.encode().unwrap());
    assert_eq!(decoder.next_message(), Err(DecodeError::NotAnObject));
    assert_eq!(decoder.end_of_stream(), Err(DecodeError::NotAnObject));
    assert_eq!(decoder.buffered(), 0);
}

/// No input panics, and whatever decodes is byte for byte what would be written for it.
#[test]
fn damaged_frames_never_panic_and_never_decode_loosely() {
    for message in samples() {
        let good = message.encode().unwrap();
        for at in 0..good.len() {
            for mask in [0x01u8, 0x20, 0x80] {
                let mut bad = good.clone();
                bad[at] ^= mask;
                if let Ok(decoded) = Message::decode(&bad) {
                    assert_eq!(decoded.encode().unwrap(), bad, "byte {at} of {message:?}");
                }
            }
            let mut cut = good.clone();
            cut.remove(at);
            if let Ok(decoded) = Message::decode(&cut) {
                assert_eq!(decoded.encode().unwrap(), cut);
            }
        }
    }
    // Deep nesting is `rbw-json`'s to refuse, without recursion.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(matches!(error_of(&deep), DecodeError::NotJson { .. }));
    let deep_field = format!(
        r#"{{"type":"warning","text":{}1{}}}"#,
        "[".repeat(400),
        "]".repeat(400)
    );
    assert_eq!(error_of(&deep_field), field("text", Problem::WrongType));
}

#[test]
fn a_secret_never_shows_in_debug_output() {
    let message = Message::EdgeConfig(Box::new(full_config()));
    let mut shown = vec![format!("{message:?}"), format!("{message:#?}")];
    assert!(shown[0].contains("Secret(<redacted>)"));
    // What is not a secret is there, so the output is of use.
    assert!(shown[0].contains("rbitcoin-wallet"));
    assert!(shown[0].contains("127.0.0.1:18443"));

    shown.push(format!("{:?}", Secret::new(SECRETS[3])));
    shown.push(format!("{:?}", full_config().auth));

    // A decoder with the whole configuration in its buffer, and one that failed on it.
    let bytes = message.encode().unwrap();
    let mut decoder = Decoder::new(MAX_FRAME_LEN);
    decoder.feed(&bytes[..bytes.len() - 1]);
    assert_eq!(decoder.next_message(), Ok(None));
    shown.push(format!("{decoder:?}"));
    let payload = String::from_utf8(bytes[4..].to_vec()).unwrap();
    for (from, to) in [
        (r#""gui":{"user":""#, r#""gui":{"user":"zz"#),
        (r#""salt":""#, r#""salt":7,"x":""#),
        (r#""hash":""#, r#""hash_":""#),
        (
            r#""whitelist_default":true"#,
            r#""whitelist_default":true,"extra":1"#,
        ),
        (r#""type":"edge_config""#, r#""type":"edge_konfig""#),
        (r#""chain":"regtest""#, r#""chain": "regtest""#),
    ] {
        let damaged = payload.replacen(from, to, 1);
        assert_ne!(damaged, payload);
        let error = error_of(&damaged);
        shown.push(format!("{error:?}"));
        shown.push(error.to_string());
        let mut decoder = Decoder::new(MAX_FRAME_LEN);
        decoder.feed(&frame(damaged.as_bytes()));
        assert!(decoder.next_message().is_err());
        shown.push(format!("{decoder:?}"));
    }

    for text in &shown {
        for secret in SECRETS {
            assert!(!text.contains(secret), "{secret} in {text}");
            assert!(
                !text.contains(&hex(secret.as_bytes())),
                "hex of {secret} in {text}"
            );
        }
    }
}

#[test]
fn secrets_compare_by_content() {
    assert_eq!(Secret::new("abc"), Secret::new(b"abc".to_vec()));
    assert_ne!(Secret::new("abc"), Secret::new("abd"));
    assert_ne!(Secret::new("abc"), Secret::new("ab"));
    assert_ne!(Secret::new(""), Secret::new("a"));
    assert_eq!(Secret::new("abc").expose(), b"abc");
}

#[test]
fn a_hello_is_checked_for_version_role_and_build() {
    let hello = Hello::new(Role::Edge, "0.0.1+abc");
    assert_eq!(hello.protocol, PROTOCOL_VERSION);
    assert_eq!(hello.check(Role::Edge, "0.0.1+abc"), Ok(()));
    assert_eq!(
        hello.check(Role::Chain, "0.0.1+abc"),
        Err(HelloMismatch::Role { theirs: Role::Edge })
    );
    assert_eq!(
        hello.check(Role::Edge, "0.0.1+abd"),
        Err(HelloMismatch::Build {
            theirs: "0.0.1+abc".into()
        })
    );
    let newer = Hello {
        protocol: PROTOCOL_VERSION + 1,
        ..hello
    };
    // The version is looked at first: the other fields of another protocol mean nothing.
    assert_eq!(
        newer.check(Role::Chain, "x"),
        Err(HelloMismatch::Protocol {
            theirs: PROTOCOL_VERSION + 1
        })
    );
    assert!(
        !newer
            .check(Role::Edge, "x")
            .unwrap_err()
            .to_string()
            .is_empty()
    );
}

/// `spec/07` LA-121: what goes into an operator's command as a hash is 64 lowercase hex digits and nothing else.
#[test]
fn a_hash_is_64_lowercase_hex_digits() {
    let of = |hash: &str| {
        decode(&format!(
            r#"{{"type":"chain_tip","hash":"{hash}","height":1,"initial_download":false}}"#
        ))
    };
    assert_eq!(of(HASH).unwrap(), tip(1, false));
    for bad in [
        String::new(),
        HASH[1..].to_owned(),
        format!("{HASH}0"),
        HASH.to_uppercase(),
        HASH.replace('f', "g"),
        format!("{}$(id)", &HASH[5..]),
        format!("{} ", &HASH[1..]),
        "\u{e9}".repeat(32),
    ] {
        assert_eq!(BlockHashText::new(&bad), None, "{bad}");
        assert_eq!(
            of(&bad).unwrap_err(),
            field("hash", Problem::BadValue),
            "{bad}"
        );
        assert_eq!(TxidText::new(&bad), None, "{bad}");
        let transaction = |txid: &str, hash: &str| {
            decode(&format!(
                r#"{{"type":"wallet_transaction","txid":"{txid}","block":{{"hash":"{hash}","height":1}}}}"#
            ))
        };
        assert!(transaction(HASH, HASH).is_ok());
        assert_eq!(
            transaction(&bad, HASH).unwrap_err(),
            field("txid", Problem::BadValue),
            "{bad}"
        );
        assert_eq!(
            transaction(HASH, &bad).unwrap_err(),
            field("hash", Problem::BadValue),
            "{bad}"
        );
    }
}
