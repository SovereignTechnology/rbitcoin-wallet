//! The vectors in `tests/data/core-32.1/unit-tests/miniscript_tests.cpp` (its `PROVENANCE.md` has the Core commit it is from): the calls of
//! `Test` whose miniscript is written out.

use std::fs;
use std::path::PathBuf;

use rbw_coreutil::hex_str;
use rbw_keys::hash::sha256;

/// The file's sha256 in Core's v32.1 tree.
const SHA256: &str = "c0871a705871f0a9b828d716e7d6b56d62ef6aa57c7cc00867f1d586c2d9b1f8";

/// `TestMode` (`core:src/test/miniscript_tests.cpp:435-447`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Mode(u32);

impl Mode {
    pub const INVALID: Self = Self(0);
    pub const VALID: Self = Self(1);
    pub const NONMAL: Self = Self(2);
    pub const NEEDSIG: Self = Self(4);
    pub const TIMELOCKMIX: Self = Self(8);
    pub const P2WSH_INVALID: Self = Self(16);
    pub const TAPSCRIPT_INVALID: Self = Self(32);

    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    fn from_name(name: &str) -> Self {
        match name {
            "TESTMODE_INVALID" => Self::INVALID,
            "TESTMODE_VALID" => Self::VALID,
            "TESTMODE_NONMAL" => Self::NONMAL,
            "TESTMODE_NEEDSIG" => Self::NEEDSIG,
            "TESTMODE_TIMELOCKMIX" => Self::TIMELOCKMIX,
            "TESTMODE_P2WSH_INVALID" => Self::P2WSH_INVALID,
            "TESTMODE_TAPSCRIPT_INVALID" => Self::TAPSCRIPT_INVALID,
            _ => panic!("an unknown mode: {name}"),
        }
    }
}

/// The arguments of a `Test` (`core:src/test/miniscript_tests.cpp:478-494`).
pub struct Case {
    /// The line in Core's file, 0 for one that is put together here.
    pub line: usize,
    pub text: String,
    /// `None` for `?`.
    pub script: Option<String>,
    pub tapscript: Option<String>,
    pub mode: Mode,
    pub ops: Option<u32>,
    pub stack: Option<u32>,
    pub witness: Option<u32>,
    pub tap_witness: Option<u32>,
    pub exec_stack: Option<u32>,
}

/// A sum of products.
fn number(text: &str) -> Option<u32> {
    let text = text.trim();
    if text == "{}" {
        return None;
    }
    let sum = text.split('+').map(|product| {
        product
            .split('*')
            .map(|factor| factor.trim().parse::<u32>().expect("a number"))
            .product::<u32>()
    });
    Some(sum.sum())
}

/// The arguments of a call, whose strings have no escapes.
fn arguments(text: &str) -> Vec<String> {
    let mut arguments = vec![String::new()];
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => arguments.push(String::new()),
            ' ' if !quoted => {}
            _ => arguments.last_mut().unwrap().push(c),
        }
    }
    assert!(!quoted);
    arguments
}

/// Every call, in Core's order.
pub fn load() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/core-32.1/unit-tests/miniscript_tests.cpp");
    let bytes = fs::read(path).expect("a vendored file");
    assert_eq!(hex_str(&sha256(&bytes)), SHA256, "the file is not Core's");
    let file = String::from_utf8(bytes).unwrap();
    let script = |text: &str| (text != "?").then(|| text.to_owned());
    let mut cases = Vec::new();
    for (index, line) in file.lines().enumerate() {
        let Some(call) = line.trim_start().strip_prefix("Test(\"") else {
            continue;
        };
        let (call, _) = call.split_once(");").expect("a call on one line");
        let arguments = arguments(&format!("\"{call}"));
        let [text, p2wsh, tapscript, mode, numbers @ ..] = arguments.as_slice() else {
            panic!("line {}", index + 1);
        };
        let numbers: Vec<Option<u32>> = numbers.iter().map(|text| number(text)).collect();
        assert!(matches!(numbers.len(), 0 | 5), "line {}", index + 1);
        let at = |index: usize| numbers.get(index).copied().flatten();
        cases.push(Case {
            line: index + 1,
            text: text.clone(),
            script: script(p2wsh),
            tapscript: script(if tapscript == "=" { p2wsh } else { tapscript }),
            mode: mode
                .split('|')
                .map(Mode::from_name)
                .fold(Mode::INVALID, Mode::or),
            ops: at(0),
            stack: at(1),
            witness: at(2),
            tap_witness: at(3),
            exec_stack: at(4),
        });
    }
    cases
}
