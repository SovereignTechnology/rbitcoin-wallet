//! `ExternalSigner` (`core:src/external_signer.cpp:27-127`), as the process sees it that asks: what it makes of what a
//! signer wrote. The launcher runs the program (`spec/07` LA-121, LA-125) and reads nothing of it, so that what a signer writes
//! is parsed where a flaw in the parsing reaches least.
//!
//! Every reply is untrusted (`spec/06` SE-033). What is refused beyond what Core refuses: a document of more than
//! [`PARTS_MAX`] parts, which would take many times its size in memory, and a PSBT of another transaction than was
//! sent. A text of the signer's that goes into an error is cut at [`TEXT_MAX`] bytes.

use std::fmt;

use rbw_coreutil::try_parse_hex;
use rbw_json::{TypeError, Value};
use rbw_psbt::PartiallySignedTransaction;
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_signerlink::{AskError, Fingerprint, Reply, Request, Signer};

use crate::args::type_error;
use crate::psbt::decode_psbt;

/// How many parts a document of a signer may have: the members of its objects and arrays, about. The text of a PSBT
/// is one.
const PARTS_MAX: usize = 100_000;

/// What a text of a signer's may take in an error.
const TEXT_MAX: usize = 1024 * 1024;

/// An exception of Core's on the way to a signer and back.
#[derive(Clone, PartialEq, Eq)]
pub enum SignerError {
    /// A `std::runtime_error`: its text, which is bytes.
    Exception(Vec<u8>),
    /// A `UniValue::type_error`.
    Type(TypeError),
}

impl SignerError {
    /// An exception whose text quotes what a signer said. Each part is cut at [`TEXT_MAX`] bytes.
    pub fn exception(parts: &[&[u8]]) -> Self {
        let cut = |part: &&[u8]| part.get(..TEXT_MAX).unwrap_or(part).to_vec();
        Self::Exception(parts.iter().map(cut).collect::<Vec<_>>().concat())
    }

    /// `what()`.
    pub fn what(&self) -> Vec<u8> {
        match self {
            Self::Exception(text) => text.clone(),
            Self::Type(error) => error.to_string().into_bytes(),
        }
    }

    /// What `ExecuteCommand` makes of it where nobody has caught it (`core:src/rpc/server.cpp:889-894`).
    pub fn into_rpc_error(self) -> RpcError {
        match self {
            Self::Exception(text) => RpcError::new(RpcErrorCode::MiscError, text),
            Self::Type(error) => type_error(error),
        }
    }
}

impl fmt::Debug for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exception(_) => "Exception(<redacted>)",
            Self::Type(_) => "Type",
        })
    }
}

impl From<AskError> for SignerError {
    fn from(error: AskError) -> Self {
        Self::Exception(error.to_string().into_bytes())
    }
}

/// Why a signer has not signed. Core's text has the fingerprint and the PSBT in it, or what the signer said, and goes into the
/// log alone (`core:src/wallet/external_signer_scriptpubkeyman.cpp:108-111`). Here it says neither (`spec/06` SE-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignFailure {
    /// No input has a key of the signer's.
    NoMatch,
    /// The signer gave an error.
    Reported,
    /// The signer gave no PSBT.
    Unexpected,
    /// What it gave is none.
    NotDecoded,
    /// It is one of another transaction.
    OtherTransaction,
    /// The lock times that the inputs require do not go together: there is nothing to sign.
    NoTransaction,
}

impl fmt::Display for SignFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoMatch => "Signer fingerprint does not match any of the inputs",
            Self::Reported => "Signer returned an error",
            Self::Unexpected => "Unexpected result from signer",
            Self::NotDecoded => "TX decode failed",
            Self::OtherTransaction => "Signer returned another transaction",
            Self::NoTransaction => "The lock times of the inputs do not go together",
        })
    }
}

/// A signer that is there.
#[derive(Clone)]
pub struct ExternalSigner<'a> {
    link: &'a dyn Signer,
    fingerprint: Fingerprint,
    name: Vec<u8>,
}

impl fmt::Debug for ExternalSigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalSigner(<redacted>)")
    }
}

/// `result_json.read(result)` (`core:src/common/run_command.cpp:39`).
fn parse(line: &[u8]) -> Result<Value, SignerError> {
    let parts = line
        .iter()
        .filter(|byte| matches!(byte, b',' | b'[' | b'{'))
        .count();
    (parts <= PARTS_MAX)
        .then_some(line)
        .and_then(|line| Value::read(line).ok())
        .ok_or_else(|| SignerError::exception(&[b"Unable to parse JSON: ", line]))
}

/// `RunCommandParseJSON`.
fn run(link: &dyn Signer, request: &Request) -> Result<Value, SignerError> {
    match link.ask(request)? {
        Reply::Line(line) | Reply::Enumerated { line, .. } => parse(&line),
        Reply::Failed(text) => Err(SignerError::Exception(text)),
    }
}

impl<'a> ExternalSigner<'a> {
    /// `Enumerate` (`core:src/external_signer.cpp:27-68`).
    pub fn enumerate(link: &'a dyn Signer) -> Result<Vec<Self>, SignerError> {
        let (command, line) = match link.ask(&Request::Enumerate)? {
            Reply::Enumerated { command, line } => (command, line),
            // No client lets this through.
            Reply::Line(_) => return Err(AskError::Gone.into()),
            Reply::Failed(text) => return Err(SignerError::Exception(text)),
        };
        let about = |text: &[u8]| SignerError::exception(&[b"'", &command, b"'", text]);
        let result = parse(&line)?;
        if !result.is_array() {
            return Err(about(
                b" received invalid response, expected array of signers",
            ));
        }
        let mut signers: Vec<Self> = Vec::new();
        for signer in result.values() {
            let error = signer.find_value("error");
            if !error.is_null() {
                return Err(if error.is_str() {
                    let text = error.val_bytes();
                    SignerError::exception(&[b"'", &command, b"' error: ", text])
                } else {
                    about(b" error")
                });
            }
            let fingerprint = signer.find_value("fingerprint");
            if fingerprint.is_null() {
                return Err(about(
                    b" received invalid response, missing signer fingerprint",
                ));
            }
            let text = fingerprint.get_str_bytes().map_err(SignerError::Type)?;
            let fingerprint = Fingerprint::new(text)
                .ok_or_else(|| about(b" received invalid fingerprint, must be 8 hex characters"))?;
            if signers.iter().any(|one| one.fingerprint == fingerprint) {
                continue;
            }
            let model = signer.find_value("model");
            let name = if model.is_str() {
                model.val_bytes().to_vec()
            } else {
                Vec::new()
            };
            signers.push(Self {
                link,
                fingerprint,
                name,
            });
        }
        Ok(signers)
    }

    /// `m_fingerprint`.
    pub fn fingerprint(&self) -> &str {
        self.fingerprint.as_str()
    }

    /// `m_name`: the model, as the signer names it.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// `DisplayAddress` (`core:src/external_signer.cpp:70-73`): what the signer said.
    pub fn display_address(&self, descriptor: &str) -> Result<Value, SignerError> {
        let request = Request::DisplayAddress {
            fingerprint: self.fingerprint,
            descriptor: descriptor.to_owned(),
        };
        run(self.link, &request)
    }

    /// `GetDescriptors` (`core:src/external_signer.cpp:75-78`): what the signer said.
    pub fn get_descriptors(&self, account: u32) -> Result<Value, SignerError> {
        let request = Request::GetDescriptors {
            fingerprint: self.fingerprint,
            account,
        };
        run(self.link, &request)
    }

    /// `SignTransaction` (`core:src/external_signer.cpp:80-127`): the PSBT the signer made of this one. It is of the same
    /// transaction (`spec/06` SE-033), unless `any_transaction` says that this does not matter, which only the conformance
    /// build does. Nothing in it is verified.
    ///
    /// The signer is given version 0, whatever the version here, and what comes back gets the version it had (`spec/03a`
    /// WK-809). Every signer knows it: Core sends version 2 only since release 32. HWI 3.2.0 reads that one too, but makes
    /// the transaction's version 1 and its lock time 0 of it, and has the device sign that.
    pub fn sign_transaction(
        &self,
        psbt: &PartiallySignedTransaction,
        any_transaction: bool,
    ) -> Result<Result<PartiallySignedTransaction, SignFailure>, SignerError> {
        let Some(sent) = psbt.to_version_0() else {
            return Ok(Err(SignFailure::NoTransaction));
        };
        let bytes = sent
            .to_bytes()
            .map_err(|error| SignerError::Exception(format!("{error}: iostream error").into()))?;
        let fingerprint = try_parse_hex(self.fingerprint.as_str()).unwrap_or_default();
        let matches = psbt.inputs.iter().any(|input| {
            let mut keys = input.hd_keypaths.values();
            let mut tap_keys = input.tap_bip32_paths.values();
            keys.any(|origin| *fingerprint == origin.fingerprint)
                || tap_keys.any(|(_, origin)| *fingerprint == origin.fingerprint)
        });
        if !matches {
            return Ok(Err(SignFailure::NoMatch));
        }
        let request = Request::SignTransaction {
            fingerprint: self.fingerprint,
            psbt: bytes,
        };
        let result = run(self.link, &request)?;
        if result.find_value("error").is_str() {
            return Ok(Err(SignFailure::Reported));
        }
        let text = result.find_value("psbt");
        if !text.is_str() {
            return Ok(Err(SignFailure::Unexpected));
        }
        let Some(mut signed) = text.val_str().and_then(|text| decode_psbt(text).ok()) else {
            return Ok(Err(SignFailure::NotDecoded));
        };
        if same_transaction(psbt, &signed) {
            signed.take_version_of(psbt);
        } else if !any_transaction {
            return Ok(Err(SignFailure::OtherTransaction));
        }
        Ok(Ok(signed))
    }
}

/// Whether both are of one transaction.
fn same_transaction(one: &PartiallySignedTransaction, other: &PartiallySignedTransaction) -> bool {
    one.unsigned_tx()
        .is_some_and(|transaction| other.unsigned_tx() == Some(transaction))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rbw_keys::{OutPoint, Transaction, TxIn, TxOut, Txid};
    use rbw_psbt::{PsbtVersion, TxModifiable};

    use super::*;

    /// A signer that writes this whatever it is asked, and what it was asked.
    struct Writes {
        line: Vec<u8>,
        asked: Mutex<Vec<Request>>,
    }

    impl Signer for Writes {
        fn ask(&self, request: &Request) -> Result<Reply, AskError> {
            self.asked.lock().unwrap().push(request.clone());
            let line = self.line.clone();
            Ok(match request {
                Request::Enumerate => Reply::Enumerated {
                    command: b"hw \xffi".to_vec(),
                    line,
                },
                _ => Reply::Line(line),
            })
        }
    }

    fn writes(line: impl Into<Vec<u8>>) -> Writes {
        Writes {
            line: line.into(),
            asked: Mutex::default(),
        }
    }

    /// The fingerprints and names, or what the exception says.
    fn enumerate(line: impl Into<Vec<u8>>) -> Result<Vec<(String, Vec<u8>)>, Vec<u8>> {
        match ExternalSigner::enumerate(&writes(line)) {
            Ok(signers) => Ok(signers
                .iter()
                .map(|signer| (signer.fingerprint().to_owned(), signer.name().to_vec()))
                .collect()),
            Err(error) => Err(error.what()),
        }
    }

    fn one(fingerprint: &str, name: &str) -> (String, Vec<u8>) {
        (fingerprint.to_owned(), name.as_bytes().to_vec())
    }

    #[test]
    fn signers_are_listed() {
        assert_eq!(enumerate("[]"), Ok(vec![]));
        assert_eq!(
            enumerate(
                r#"[{"fingerprint":"00000001","type":"trezor","model":"trezor_t"},
                    {"fingerprint":"00000001","model":"again"},
                    {"fingerprint":"aBcDeF09","model":""},
                    {"fingerprint":"abcdef09","model":7},
                    {"fingerprint":"00000002","error":null}]"#
                    .replace('\n', "")
            ),
            Ok(vec![
                one("00000001", "trezor_t"),
                // Two texts are two signers, as in Core.
                one("aBcDeF09", ""),
                one("abcdef09", ""),
                one("00000002", "")
            ])
        );
    }

    #[test]
    fn what_is_no_list_of_signers() {
        let text = |text: &str| Err([b"'hw \xffi'", text.as_bytes()].concat());
        for line in ["{}", "\"a\"", "1", "null", "true", "{\"signers\":[]}"] {
            assert_eq!(
                enumerate(line),
                text(" received invalid response, expected array of signers"),
                "{line}"
            );
        }
        assert_eq!(
            enumerate(
                r#"[{"fingerprint":"00000001"},{"error":"it's locked","fingerprint":"00000002"}]"#
            ),
            text(" error: it's locked")
        );
        for line in [
            r#"[{"error":1}]"#,
            r#"[{"error":{}}]"#,
            r#"[{"error":false}]"#,
        ] {
            assert_eq!(enumerate(line), text(" error"), "{line}");
        }
        for line in ["[{}]", "[[]]", "[1]", "[null]", r#"[{"fingerprint":null}]"#] {
            assert_eq!(
                enumerate(line),
                text(" received invalid response, missing signer fingerprint"),
                "{line}"
            );
        }
        // Core's test has the first ones (`core:test/functional/rpc_signer.py`).
        for given in [
            "",
            "0000001",
            "000000001",
            "0000000g",
            "zzzzzzzz",
            "0000000 ",
            "0x000000",
            "; reboot",
            "0000000\\u0000",
            "\\u00e9\\u00e9\\u00e9\\u00e9",
        ] {
            assert_eq!(
                enumerate(format!(r#"[{{"fingerprint":"{given}"}}]"#)),
                text(" received invalid fingerprint, must be 8 hex characters"),
                "{given}"
            );
        }
        for (given, of) in [("1", "number"), ("{}", "object"), ("true", "bool")] {
            let error = enumerate(format!(r#"[{{"fingerprint":{given}}}]"#)).unwrap_err();
            let error = String::from_utf8(error).unwrap();
            assert!(
                error.starts_with("JSON value of type ")
                    && error.ends_with(" is not of expected type string")
                    && error.contains(of),
                "{error}"
            );
        }
    }

    #[test]
    fn what_is_no_json() {
        let deep = "[".repeat(100_000);
        let nested = format!("{}{}", "[".repeat(513), "]".repeat(513));
        let lines: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b" ".to_vec(),
            b"nonsense".to_vec(),
            b"{\"invalid json\"}".to_vec(),
            b"[\"\xff\xfe\"]".to_vec(),
            b"[]\0".to_vec(),
            b"[] []".to_vec(),
            b"\xef\xbb\xbf[]".to_vec(),
            deep.into_bytes(),
            nested.into_bytes(),
        ];
        for line in lines {
            let text = [b"Unable to parse JSON: ".as_slice(), &line].concat();
            assert!(enumerate(line.clone()) == Err(text.clone()), "{line:?}");
            let link = writes(line);
            let signer = signer(&link);
            let shown = signer.display_address("raw(00)").unwrap_err();
            assert!(shown == SignerError::Exception(text.clone()));
            let account = signer.get_descriptors(0).unwrap_err();
            assert!(account == SignerError::Exception(text));
        }
    }

    #[test]
    fn a_hostile_document_costs_no_more_than_its_size() {
        // Ten million empty arrays would be a gigabyte.
        let many = format!("[{}]", vec!["[]"; 10_000_000].join(","));
        let error = enumerate(many.clone()).unwrap_err();
        assert_eq!(error.len(), b"Unable to parse JSON: ".len() + TEXT_MAX);
        assert!(many.as_bytes().starts_with(&error[22..]));
        // One long text is no such thing, and is cut where it is shown.
        let long = "x".repeat(5_000_000);
        let error = enumerate(format!(r#"[{{"error":"{long}"}}]"#)).unwrap_err();
        assert_eq!(error.len(), b"'hw \xffi' error: ".len() + TEXT_MAX);
        assert_eq!(
            enumerate(format!(
                r#"[{{"fingerprint":"00000001","other":"{long}"}}]"#
            )),
            Ok(vec![one("00000001", "")])
        );
    }

    #[test]
    fn the_codes_of_an_exception() {
        let error = SignerError::Exception(b"a\xff".to_vec()).into_rpc_error();
        assert_eq!((error.code.code(), error.message), (-1, b"a\xff".to_vec()));
        let link = writes(r#"[{"fingerprint":7}]"#);
        let error = ExternalSigner::enumerate(&link).unwrap_err();
        assert_eq!(error.into_rpc_error().code.code(), -3);
    }

    /// A signer that is there, on this link.
    fn signer(link: &Writes) -> ExternalSigner<'_> {
        ExternalSigner {
            link,
            fingerprint: Fingerprint::new(b"00000001").unwrap(),
            name: Vec::new(),
        }
    }

    /// A PSBT of one input with a key of the signer's, which spends to one output of this amount.
    fn psbt(amount: i64) -> PartiallySignedTransaction {
        use rbw_keys::bip32::KeyOriginInfo;
        use rbw_keys::pubkey::PubKey;
        let transaction = Transaction {
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: Txid([7; 32]),
                    index: 1,
                },
                ..TxIn::default()
            }],
            outputs: vec![TxOut {
                value: amount,
                ..TxOut::default()
            }],
            ..Transaction::default()
        };
        let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V0);
        // The generator point.
        let key =
            try_parse_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        psbt.inputs[0].hd_keypaths.insert(
            PubKey::from_slice(&key.unwrap()),
            KeyOriginInfo {
                fingerprint: [0, 0, 0, 1],
                path: vec![0],
            },
        );
        psbt
    }

    fn sign(
        line: impl Into<Vec<u8>>,
        any_transaction: bool,
    ) -> Result<PartiallySignedTransaction, SignFailure> {
        signer(&writes(line))
            .sign_transaction(&psbt(1), any_transaction)
            .unwrap()
    }

    #[test]
    fn a_psbt_comes_back() {
        let mut signed = psbt(1);
        signed.inputs[0].final_script_witness = vec![vec![1]];
        let text = signed.to_base64().unwrap();
        let link = writes(format!(r#"{{"psbt":"{text}","complete":true}}"#));
        let found = signer(&link).sign_transaction(&psbt(1), false).unwrap();
        // A final input is written without its key paths (core:src/psbt.h:371), so what comes back is what the text holds.
        assert!(found == Ok(decode_psbt(&text).unwrap()));
        assert!(found != Ok(signed));
        let asked = link.asked.into_inner().unwrap();
        assert!(
            asked
                == [Request::SignTransaction {
                    fingerprint: Fingerprint::new(b"00000001").unwrap(),
                    psbt: psbt(1).to_bytes().unwrap(),
                }]
        );
    }

    /// WK-809: whatever the version here, the signer sees version 0, and nothing of the other one is lost.
    #[test]
    fn a_signer_is_given_version_0() {
        let mut own = PartiallySignedTransaction::new(
            &Transaction {
                version: 3,
                ..psbt(1).unsigned_tx().unwrap()
            },
            PsbtVersion::V2,
        );
        own.inputs[0].hd_keypaths = psbt(1).inputs[0].hd_keypaths.clone();
        own.tx_modifiable = Some(TxModifiable(3));
        own.fallback_locktime = Some(7);
        own.inputs[0].sequence = None;
        own.inputs[0].height_locktime = Some(150);

        let mut signed = own.to_version_0().unwrap();
        signed.inputs[0].final_script_witness = vec![vec![1]];
        let mut wanted = own.clone();
        wanted.inputs[0].final_script_witness = vec![vec![1]];
        let wanted = wanted.to_base64().unwrap();
        // A signer that answers in version 2 is as good.
        for answer in [signed.to_base64().unwrap(), wanted.clone()] {
            let link = writes(format!(r#"{{"psbt":"{answer}"}}"#));
            let found = signer(&link).sign_transaction(&own, false).unwrap();
            assert!(found.unwrap().to_base64().unwrap() == wanted);
            let asked = link.asked.into_inner().unwrap();
            let [Request::SignTransaction { psbt, .. }] = asked.as_slice() else {
                panic!("it was asked for something else");
            };
            let sent = rbw_psbt::decode_raw_psbt(psbt).unwrap();
            assert_eq!(sent.version(), PsbtVersion::V0);
            let transaction = sent.unsigned_tx().unwrap();
            assert_eq!((transaction.version, transaction.lock_time), (3, 150));
            assert!(own.unsigned_tx() == Some(transaction));
        }

        // What HWI 3.2.0 makes of version 2.
        let mut other = own.clone();
        (other.tx_version, other.fallback_locktime) = (1, Some(0));
        let link = writes(format!(r#"{{"psbt":"{}"}}"#, other.to_base64().unwrap()));
        let found = signer(&link).sign_transaction(&own, false).unwrap();
        assert!(found == Err(SignFailure::OtherTransaction));

        // Of two inputs one wants a height and the other a time: nothing is asked.
        let mut second = own.inputs[0].clone();
        (second.height_locktime, second.time_locktime) = (None, Some(1_700_000_000));
        own.inputs.push(second);
        let link = writes("{}");
        let found = signer(&link).sign_transaction(&own, true).unwrap();
        assert!(found == Err(SignFailure::NoTransaction));
        assert!(link.asked.lock().unwrap().is_empty());
    }

    /// SE-033.
    #[test]
    fn a_psbt_of_another_transaction_is_refused() {
        let line = |psbt: &PartiallySignedTransaction| {
            format!(r#"{{"psbt":"{}"}}"#, psbt.to_base64().unwrap())
        };
        let changed = |change: &dyn Fn(&mut PartiallySignedTransaction)| {
            let mut psbt = psbt(1);
            change(&mut psbt);
            psbt
        };
        let others = [
            psbt(2),
            changed(&|psbt| psbt.tx_version = 3),
            changed(&|psbt| psbt.inputs[0].prev_out = 2),
            changed(&|psbt| psbt.inputs[0].sequence = Some(1)),
            changed(&|psbt| psbt.inputs.clear()),
            changed(&|psbt| psbt.outputs.clear()),
            changed(&|psbt| psbt.outputs.push(psbt.outputs[0].clone())),
            changed(&|psbt| psbt.fallback_locktime = Some(5)),
        ];
        for (index, other) in others.iter().enumerate() {
            assert!(
                sign(line(other), false) == Err(SignFailure::OtherTransaction),
                "{index}"
            );
            assert!(sign(line(other), true).as_ref() == Ok(other), "{index}");
        }
    }

    #[test]
    fn a_signer_that_does_not_sign() {
        for (line, failure) in [
            (r#"{"error":"no"}"#, SignFailure::Reported),
            (r#"{"error":"no","psbt":"cHNidP8="}"#, SignFailure::Reported),
            // Only a text is an error.
            (r#"{"error":1}"#, SignFailure::Unexpected),
            (r#"{"error":null,"psbt":null}"#, SignFailure::Unexpected),
            ("{}", SignFailure::Unexpected),
            ("[]", SignFailure::Unexpected),
            ("null", SignFailure::Unexpected),
            (r#""cHNidP8=""#, SignFailure::Unexpected),
            (r#"{"psbt":["cHNidP8="]}"#, SignFailure::Unexpected),
            (r#"{"psbt":""}"#, SignFailure::NotDecoded),
            (r#"{"psbt":"cHNidP8="}"#, SignFailure::NotDecoded),
            (r#"{"psbt":"\u0000"}"#, SignFailure::NotDecoded),
            (r#"{"psbt":"é"}"#, SignFailure::NotDecoded),
        ] {
            assert!(sign(line, true) == Err(failure), "{line}");
        }
        // Nothing is asked of a signer that has no key.
        let link = writes("{}");
        let mut other = signer(&link);
        other.fingerprint = Fingerprint::new(b"00000002").unwrap();
        assert!(other.sign_transaction(&psbt(1), false).unwrap() == Err(SignFailure::NoMatch));
        assert!(link.asked.lock().unwrap().is_empty());
        // An exception is none of these.
        let failed = |_: &Request| Ok(Reply::Failed(b"no".to_vec()));
        let gone = |_: &Request| Err(AskError::Gone);
        let links: [&dyn Signer; 2] = [&failed, &gone];
        for link in links {
            let signer = ExternalSigner {
                link,
                fingerprint: Fingerprint::new(b"00000001").unwrap(),
                name: Vec::new(),
            };
            assert!(matches!(
                signer.sign_transaction(&psbt(1), false),
                Err(SignerError::Exception(_))
            ));
            assert!(ExternalSigner::enumerate(link).is_err());
        }
    }

    #[test]
    fn nothing_is_shown() {
        let link = writes("secret");
        assert_eq!(format!("{:?}", signer(&link)), "ExternalSigner(<redacted>)");
        let error = SignerError::Exception(b"secret".to_vec());
        assert_eq!(format!("{error:?}"), "Exception(<redacted>)");
    }
}
