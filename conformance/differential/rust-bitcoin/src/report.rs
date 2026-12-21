//! The tally of one area: cases, comparisons, cases left to the KNOWN list, and the first mismatches.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

/// How many mismatches of one area are printed in full.
const SHOWN: usize = 8;

pub struct Area {
    pub name: &'static str,
    seed: u64,
    case: u64,
    pub cases: u64,
    pub compared: u64,
    pub mismatch_count: u64,
    mismatches: Vec<String>,
    /// Cases or comparisons not made because of a KNOWN entry, by its id.
    pub skipped: BTreeMap<&'static str, u64>,
    /// KNOWN entries whose difference was seen again on purpose (`known.rs`): the reference still differs from Core
    /// there.
    pub confirmed: BTreeMap<&'static str, u64>,
    pub elapsed: Duration,
}

impl Area {
    pub fn new(name: &'static str, seed: u64) -> Self {
        Self {
            name,
            seed,
            case: 0,
            cases: 0,
            compared: 0,
            mismatch_count: 0,
            mismatches: Vec::new(),
            skipped: BTreeMap::new(),
            confirmed: BTreeMap::new(),
            elapsed: Duration::ZERO,
        }
    }

    /// Runs one case. A panic on either side is a mismatch.
    pub fn run_case(&mut self, case: u64, run: impl FnOnce(&mut Self)) {
        self.case = case;
        self.cases += 1;
        if catch_unwind(AssertUnwindSafe(|| run(self))).is_err() {
            self.mismatch("panicked".to_owned());
        }
    }

    /// One comparison. `detail` is only called for a mismatch.
    pub fn check(&mut self, agrees: bool, detail: impl FnOnce() -> String) {
        self.compared += 1;
        if !agrees {
            self.mismatch(detail());
        }
    }

    /// One comparison of two values that print as hexadecimal or text.
    pub fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, ours: T, theirs: T) {
        let agrees = ours == theirs;
        self.check(agrees, || {
            format!("{what}: ours {ours:?}, rust-bitcoin {theirs:?}")
        });
    }

    fn mismatch(&mut self, detail: String) {
        self.mismatch_count += 1;
        if self.mismatches.len() < SHOWN {
            self.mismatches.push(format!(
                "case {} ({detail}); again: --seed 0x{:016x} --area {} --case {}",
                self.case, self.seed, self.name, self.case
            ));
        }
    }

    /// A case or comparison left out because of a KNOWN entry.
    pub fn skip(&mut self, known: &'static str) {
        *self.skipped.entry(known).or_default() += 1;
    }

    /// A KNOWN difference that a check found again where it was looked for.
    pub fn confirm(&mut self, known: &'static str, still_differs: bool) {
        self.compared += 1;
        if still_differs {
            *self.confirmed.entry(known).or_default() += 1;
        } else {
            self.mismatch(format!(
                "KNOWN {known} no longer differs: the entry is stale"
            ));
        }
    }

    pub fn print(&self) {
        let skipped: Vec<String> = self
            .skipped
            .iter()
            .map(|(id, n)| format!("{id} {n}"))
            .collect();
        println!(
            "{:<16} {:>6} cases {:>8} comparisons {:>4} mismatches {:>7.2} s{}",
            self.name,
            self.cases,
            self.compared,
            self.mismatch_count,
            self.elapsed.as_secs_f64(),
            if skipped.is_empty() {
                String::new()
            } else {
                format!("  known: {}", skipped.join(", "))
            }
        );
        for line in &self.mismatches {
            println!("  MISMATCH {}: {line}", self.name);
        }
    }
}

/// Lower-case hexadecimal, for mismatch reports.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

/// Bytes that print as hexadecimal in a mismatch report.
#[derive(PartialEq, Eq, Clone)]
pub struct Hex(pub Vec<u8>);

impl std::fmt::Debug for Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.len() > 160 {
            write!(f, "{}..({} bytes)", hex(&self.0[..160]), self.0.len())
        } else {
            f.write_str(&hex(&self.0))
        }
    }
}

pub fn h(bytes: impl AsRef<[u8]>) -> Hex {
    Hex(bytes.as_ref().to_vec())
}

/// An optional byte string for a mismatch report.
pub fn oh<T: AsRef<[u8]>>(bytes: Option<T>) -> Option<Hex> {
    bytes.map(h)
}
