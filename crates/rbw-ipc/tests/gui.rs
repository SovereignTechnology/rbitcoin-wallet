//! The channel between the launcher and the graphical interface: its messages there and back, in their documented
//! bytes, what is refused, and how the two ends end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use rbw_ipc::gui::{
    Found, GuiChoice, GuiHearer, GuiMessage, GuiNotice, GuiPlace, GuiRequest, GuiSizes, SayError,
    say,
};
use rbw_ipc::{
    CHILD_FRAME_LIMIT, Chain, DecodeError, Hello, MAX_FRAME_LEN, Problem, RecvError, Role, Secret,
};
use rbw_json::Value;

/// A password for one test, made up when the test runs, and its bytes in hex, as a message holds them.
fn password() -> (String, String) {
    let mut bytes = [0_u8; 16];
    let mut random = File::open("/dev/urandom").unwrap();
    random.read_exact(&mut bytes).unwrap();
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    let password = hex(&bytes);
    let written = hex(password.as_bytes());
    (password, written)
}

fn hello(role: Role) -> Hello {
    Hello {
        protocol: 16,
        role,
        build: "b1".to_owned(),
    }
}

/// Every request, with its payload.
fn requests() -> Vec<(GuiRequest, &'static str)> {
    let set = |id, name: &str, value| GuiRequest::SettingSet {
        id,
        name: name.to_owned(),
        value,
    };
    vec![
        (
            GuiRequest::Hello(hello(Role::Gui)),
            r#"{"type":"hello","protocol":16,"role":"gui","build":"b1"}"#,
        ),
        (
            GuiRequest::Look {
                id: 9,
                path: PathBuf::from("/d"),
            },
            r#"{"type":"look","id":9,"path":"2f64"}"#,
        ),
        (
            GuiRequest::Begin {
                datadir: Some(PathBuf::from("/d")),
                prune: Some(true),
            },
            r#"{"type":"begin","datadir":"2f64","prune":true}"#,
        ),
        (
            GuiRequest::Begin {
                datadir: None,
                prune: None,
            },
            r#"{"type":"begin","datadir":null,"prune":null}"#,
        ),
        (
            set(1, "prune", Value::str("1908")),
            r#"{"type":"setting_set","id":1,"name":"prune","value":"1908"}"#,
        ),
        (
            set(2, "listen", Value::bool(false)),
            r#"{"type":"setting_set","id":2,"name":"listen","value":false}"#,
        ),
        (
            set(4_294_967_295, "proxy-prev", Value::NULL),
            r#"{"type":"setting_set","id":4294967295,"name":"proxy-prev","value":null}"#,
        ),
        (
            GuiRequest::SettingsReset { id: 3 },
            r#"{"type":"settings_reset","id":3}"#,
        ),
        (
            GuiRequest::SettingsAnswer { reset: true },
            r#"{"type":"settings_answer","reset":true}"#,
        ),
        (GuiRequest::Stop, r#"{"type":"stop"}"#),
    ]
}

/// Every notice, with its payload.
fn notices() -> Vec<(GuiNotice, String)> {
    let fixed = fixed_notices().into_iter();
    let mut all: Vec<_> = fixed
        .map(|(notice, payload)| (notice, payload.to_owned()))
        .collect();
    let (password, written) = password();
    all.push((
        GuiNotice::Endpoint {
            addr: "127.0.0.1:40000".parse().unwrap(),
            user: "__gui__".to_owned(),
            password: Secret::new(password),
        },
        format!(
            r#"{{"type":"endpoint","addr":"127.0.0.1:40000","user":"__gui__","password":"{written}"}}"#
        ),
    ));
    all
}

/// Every notice but the one that holds a password.
fn fixed_notices() -> Vec<(GuiNotice, &'static str)> {
    let path = PathBuf::from;
    let place = |conf, debug_log| {
        GuiNotice::Place(Box::new(GuiPlace {
            chain: Chain::Regtest,
            datadir: path("/d"),
            datadir_net: path("/d/r"),
            blocks_dir: path("/b"),
            conf,
            debug_log,
            node_conf: path("/n"),
            node_log: path("/l"),
            version: "v0.0.1".to_owned(),
        }))
    };
    vec![
        (
            GuiNotice::Hello(hello(Role::Launcher)),
            r#"{"type":"hello","protocol":16,"role":"launcher","build":"b1"}"#,
        ),
        (
            GuiNotice::Choose(GuiChoice {
                chain: Chain::Main,
                datadir: Some(path("/d")),
                asked: true,
                prune: Some(false),
                sizes: Some(GuiSizes {
                    whole: 818_190_123_008,
                    pruned: 5,
                }),
            }),
            r#"{"type":"choose","chain":"main","datadir":"2f64","asked":true,"prune":false,"sizes":{"whole":818190123008,"pruned":5}}"#,
        ),
        (
            GuiNotice::Choose(GuiChoice {
                chain: Chain::Regtest,
                datadir: None,
                asked: false,
                prune: None,
                sizes: None,
            }),
            r#"{"type":"choose","chain":"regtest","datadir":null,"asked":false,"prune":null,"sizes":null}"#,
        ),
        (
            GuiNotice::Looked {
                id: 9,
                found: Found::NoDirectory,
                free: u64::MAX,
            },
            r#"{"type":"looked","id":9,"found":"no_directory","free":18446744073709551615}"#,
        ),
        (
            GuiNotice::Begun {
                error: Some("no".to_owned()),
            },
            r#"{"type":"begun","error":"no"}"#,
        ),
        (
            GuiNotice::Begun { error: None },
            r#"{"type":"begun","error":null}"#,
        ),
        (
            GuiNotice::Message {
                error: true,
                text: "Cannot obtain a lock\non \"it\"".to_owned(),
            },
            r#"{"type":"message","error":true,"text":"Cannot obtain a lock\non \"it\""}"#,
        ),
        (
            GuiNotice::SettingsError {
                asks: true,
                text: "t".to_owned(),
                details: vec!["a".to_owned(), "b".to_owned()],
            },
            r#"{"type":"settings_error","asks":true,"text":"t","details":["a","b"]}"#,
        ),
        (
            place(Some(path("/c")), None),
            r#"{"type":"place","chain":"regtest","datadir":"2f64","datadir_net":"2f642f72","blocks_dir":"2f62","conf":"2f63","debug_log":null,"node_conf":"2f6e","node_log":"2f6c","version":"v0.0.1"}"#,
        ),
        (
            place(None, Some(path("/g"))),
            r#"{"type":"place","chain":"regtest","datadir":"2f64","datadir_net":"2f642f72","blocks_dir":"2f62","conf":null,"debug_log":"2f67","node_conf":"2f6e","node_log":"2f6c","version":"v0.0.1"}"#,
        ),
        (
            GuiNotice::Overridden {
                options: vec![("prune".to_owned(), "550".to_owned())],
            },
            r#"{"type":"overridden","options":[{"name":"prune","value":"550"}]}"#,
        ),
        (
            GuiNotice::Settings {
                values: vec![
                    ("listen".to_owned(), Value::bool(true)),
                    ("dbcache".to_owned(), Value::str("450")),
                    // What somebody else has written there comes as it is (`spec/08-gui.md` GU-210).
                    ("par".to_owned(), Value::read("[1,{\"a\":2.5}]").unwrap()),
                ],
            },
            r#"{"type":"settings","values":[{"name":"listen","value":true},{"name":"dbcache","value":"450"},{"name":"par","value":[1,{"a":2.5}]}]}"#,
        ),
        (
            GuiNotice::Applied { id: 7, error: None },
            r#"{"type":"applied","id":7,"error":null}"#,
        ),
        (
            GuiNotice::Applied {
                id: 7,
                error: Some("no".to_owned()),
            },
            r#"{"type":"applied","id":7,"error":"no"}"#,
        ),
        (
            GuiNotice::Node {
                version: "0.10.5".to_owned(),
                health: "127.0.0.1:9332".parse().unwrap(),
            },
            r#"{"type":"node","version":"0.10.5","health":"127.0.0.1:9332"}"#,
        ),
        (GuiNotice::Stopping, r#"{"type":"stopping"}"#),
    ]
}

fn frame(payload: &str) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(payload.as_bytes());
    frame
}

fn ends<M: GuiMessage>() -> (UnixStream, GuiHearer<M>) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    (ours, GuiHearer::new(theirs, MAX_FRAME_LEN))
}

/// What is heard of `payload`.
fn of<M: GuiMessage>(payload: &str) -> Result<Option<M>, RecvError> {
    let (mut ours, mut hearer) = ends::<M>();
    ours.write_all(&frame(payload)).unwrap();
    hearer.heard()
}

fn there_and_back<M: GuiMessage + PartialEq + std::fmt::Debug>(
    messages: Vec<(M, impl AsRef<str>)>,
) {
    let (ours, mut hearer) = ends::<M>();
    for (message, payload) in messages {
        assert_eq!(of::<M>(payload.as_ref()).unwrap().as_ref(), Some(&message));
        say(&ours, &message).unwrap();
        assert_eq!(hearer.heard().unwrap(), Some(message));
        assert!(hearer.heard().unwrap().is_none());
    }
}

#[test]
fn every_message_is_heard_as_it_was_said() {
    there_and_back(requests());
    there_and_back(notices());
}

/// What the other side of this channel says is not for this side, and neither is what the other channels say.
#[test]
fn nobody_hears_what_is_not_for_them() {
    let own = |payload: &str| payload.contains(r#""type":"hello""#);
    for (_, payload) in notices() {
        assert_eq!(
            of::<GuiRequest>(&payload).is_ok(),
            own(&payload),
            "{payload}"
        );
    }
    for (_, payload) in requests() {
        assert_eq!(of::<GuiNotice>(payload).is_ok(), own(payload), "{payload}");
    }
    for payload in [
        r#"{"type":"shutdown"}"#,
        r#"{"type":"log_sync","seq":1}"#,
        r#"{"type":"wallet_dir_query","id":1}"#,
    ] {
        for error in [
            of::<GuiRequest>(payload).unwrap_err(),
            of::<GuiNotice>(payload).unwrap_err(),
        ] {
            assert!(
                matches!(error, RecvError::Decode(DecodeError::UnknownType(_))),
                "{payload}: {error:?}"
            );
        }
    }
}

#[test]
fn a_request_is_read_strictly() {
    let refused = |payload: &str| match of::<GuiRequest>(payload) {
        Err(RecvError::Decode(error)) => error,
        other => panic!("{payload}: {other:?}"),
    };
    let field = |field, problem| DecodeError::Field { field, problem };
    for (payload, error) in [
        (
            r#"{"type":"setting_set","id":1,"name":"par","value":4}"#,
            field("value", Problem::WrongType),
        ),
        (
            r#"{"type":"setting_set","id":1,"name":"par","value":["4"]}"#,
            field("value", Problem::WrongType),
        ),
        (
            r#"{"type":"setting_set","id":1,"name":"par"}"#,
            field("value", Problem::Missing),
        ),
        (
            r#"{"type":"setting_set","id":-1,"name":"par","value":"4"}"#,
            field("id", Problem::BadValue),
        ),
        (
            r#"{"type":"settings_reset","id":4294967296}"#,
            field("id", Problem::BadValue),
        ),
        (
            r#"{"type":"settings_reset","id":1,"all":true}"#,
            DecodeError::UnexpectedField("all".to_owned()),
        ),
        (r#"{"type": "stop"}"#, DecodeError::NotCanonical),
        (r#"["stop"]"#, DecodeError::NotAnObject),
        ("stop", DecodeError::NotJson { offset: 0 }),
        ("{}", field("type", Problem::Missing)),
    ] {
        assert_eq!(refused(payload), error, "{payload}");
    }
}

/// An error ends the channel: what comes after it is not looked at.
#[test]
fn after_a_bad_frame_nothing_is_heard() {
    let (mut ours, mut hearer) = ends::<GuiRequest>();
    ours.write_all(&frame(r#"{"type":"stop","now":1}"#))
        .unwrap();
    ours.write_all(&frame(r#"{"type":"stop"}"#)).unwrap();
    for _ in 0..2 {
        assert!(matches!(hearer.heard(), Err(RecvError::Decode(_))));
    }
}

#[test]
fn a_frame_may_come_in_pieces_and_the_end_may_come_at_any_place() {
    let bytes = frame(r#"{"type":"settings_reset","id":3}"#);
    for cut in 0..=bytes.len() {
        let (mut ours, mut hearer) = ends::<GuiRequest>();
        ours.write_all(&bytes[..cut]).unwrap();
        let whole = cut == bytes.len();
        assert_eq!(hearer.heard().unwrap().is_some(), whole, "{cut}");
        ours.shutdown(Shutdown::Write).unwrap();
        let end = hearer.heard().unwrap_err();
        match cut {
            0 => assert!(matches!(end, RecvError::Closed), "{end:?}"),
            _ if whole => assert!(matches!(end, RecvError::Closed), "{end:?}"),
            _ => assert!(
                matches!(end, RecvError::Decode(DecodeError::Truncated { have }) if have == cut),
                "{cut}: {end:?}"
            ),
        }
    }
}

/// The launcher takes little from its interface, and refuses the rest before it has come.
#[test]
fn a_long_request_is_refused_at_its_length() {
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let mut hearer = GuiHearer::<GuiRequest>::new(theirs, CHILD_FRAME_LIMIT);
    let len = u32::try_from(CHILD_FRAME_LIMIT + 1).unwrap();
    ours.write_all(&len.to_be_bytes()).unwrap();
    assert!(matches!(
        hearer.heard(),
        Err(RecvError::Decode(DecodeError::FrameTooLarge { .. }))
    ));
}

#[test]
fn waiting_ends_with_a_message_the_time_or_the_channel() {
    let (ours, mut hearer) = ends::<GuiNotice>();
    let brief = Some(Duration::from_millis(20));
    assert!(matches!(hearer.hear(brief), Err(RecvError::TimedOut)));
    say(&ours, &GuiNotice::Stopping).unwrap();
    assert_eq!(hearer.hear(None).unwrap(), GuiNotice::Stopping);
    drop(ours);
    assert!(matches!(hearer.hear(None), Err(RecvError::Closed)));
}

/// Nobody waits for a side that does not read, and a side that is gone is told from one that is not.
#[test]
fn what_is_said_does_not_wait() {
    let (ours, hearer) = ends::<GuiNotice>();
    let text = "x".repeat(8 * 1024);
    let message = GuiNotice::Message { error: false, text };
    let mut said = 0;
    let error = loop {
        match say(&ours, &message) {
            Ok(()) => said += 1,
            Err(error) => break error,
        }
        assert!(said < 100_000, "the socket takes everything");
    };
    assert!(said > 0);
    assert!(matches!(error, SayError::Full), "{error:?}");

    let (ours, gone) = ends::<GuiNotice>();
    drop(gone);
    let error = say(&ours, &GuiNotice::Stopping).unwrap_err();
    assert!(
        matches!(&error, SayError::Io(error) if error.kind() == std::io::ErrorKind::BrokenPipe),
        "{error:?}"
    );
    drop(hearer);
}

#[test]
fn a_password_is_not_shown() {
    let (password, hex) = password();
    let endpoint = GuiNotice::Endpoint {
        addr: "127.0.0.1:1".parse().unwrap(),
        user: "__gui__".to_owned(),
        password: Secret::new(password.as_str()),
    };
    let shown = format!("{endpoint:?} {endpoint:#?}");
    assert!(shown.contains("__gui__") && shown.contains("<redacted>"));
    assert!(!shown.contains(&password));
    // Nor by what is wrong with a message that holds one.
    for payload in [
        format!(r#"{{"type":"endpoint","addr":"nowhere","user":"u","password":"{hex}"}}"#),
        format!(r#"{{"type":"endpoint","addr":"127.0.0.1:1","user":"u","password":"{hex}z"}}"#),
        format!(r#"{{"type":"endpoint","password":"{hex}"}}"#),
    ] {
        let error = of::<GuiNotice>(&payload).unwrap_err();
        let shown = format!("{error:?} {error}");
        assert!(
            !shown.contains(&password) && !shown.contains(&hex),
            "{shown}"
        );
    }
}
