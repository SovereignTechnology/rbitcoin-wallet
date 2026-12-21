//! Differential driver: our first-party ports of Core (`rbw-keys`, `rbw-psbt`) against rust-bitcoin, a second and
//! independent implementation, over seeded pseudo-random inputs and hand-picked edge cases.
//!
//!     rust-bitcoin-crosscheck [--seed N] [--scale F] [--area NAME] [--case N] [--negative-control] [--known]
//!
//! Each case draws its inputs from a generator seeded with the seed, the area and the case number, so one case can be
//! run again alone with `--area` and `--case`. Bytes are compared exactly. Where rust-bitcoin is known to differ from
//! Core, the case is counted under an entry of the KNOWN list (`known.rs`) and not compared there. Exit 0 only if every
//! comparison agrees. All keys are random keys drawn from the seed.
//!
//! `--negative-control` changes one byte of our side of one comparison: the run must then report exactly one mismatch,
//! or a report of agreement proves nothing. `--known` prints the KNOWN list in full and runs nothing.

mod address;
mod bip32;
mod draw;
mod known;
mod message;
mod psbt;
mod report;
mod sighash;
mod taproot;
mod tx;

use std::process::ExitCode;
use std::time::Instant;

use report::Area;

/// The seed when none is given.
const DEFAULT_SEED: u64 = 0x5eed_0000_c0de_2026;

/// The areas in the order they run, with the number of cases each runs at scale 1.
const AREAS: &[(&str, u64, fn(&mut Area, &draw::Ctx, u64))] = &[
    ("tx", 6000, tx::case),
    ("tx-decode", 6000, tx::decode_case),
    ("legacy-sighash", 20000, sighash::legacy_case),
    ("bip143-sighash", 20000, sighash::bip143_case),
    ("taproot-sighash", 20000, sighash::taproot_case),
    ("taproot-tree", 4000, taproot::case),
    ("address-encode", 10000, address::encode_case),
    ("address-decode", 30000, address::decode_case),
    ("bip32", 2000, bip32::case),
    ("bip32-decode", 6000, bip32::decode_case),
    ("message", 4000, message::case),
    ("signing", 4000, message::signing_case),
    ("psbt", 3000, psbt::case),
];

struct Args {
    seed: u64,
    scale: f64,
    area: Option<String>,
    case: Option<u64>,
    negative_control: bool,
    known: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        seed: DEFAULT_SEED,
        scale: 1.0,
        area: None,
        case: None,
        negative_control: false,
        known: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--seed" => {
                let text = value("--seed")?;
                args.seed = match text.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => text.parse(),
                }
                .map_err(|_| format!("not a seed: {text}"))?;
            }
            "--scale" => {
                let text = value("--scale")?;
                args.scale = text.parse().map_err(|_| format!("not a scale: {text}"))?;
            }
            "--area" => args.area = Some(value("--area")?),
            "--case" => {
                let text = value("--case")?;
                args.case = Some(text.parse().map_err(|_| format!("not a case: {text}"))?);
            }
            "--negative-control" => args.negative_control = true,
            "--known" => args.known = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if let Some(area) = &args.area
        && !AREAS.iter().any(|(name, _, _)| name == area)
    {
        return Err(format!("unknown area {area}"));
    }
    Ok(args)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("rust-bitcoin-crosscheck: {error}");
            return ExitCode::from(2);
        }
    };
    if args.known {
        known::print_list();
        return ExitCode::SUCCESS;
    }
    let ctx = draw::Ctx::new(args.seed, args.negative_control);
    println!(
        "seed 0x{:016x}, scale {}, rust-bitcoin 0.32.103{}",
        args.seed,
        args.scale,
        if args.negative_control {
            ", negative control"
        } else {
            ""
        }
    );
    let started = Instant::now();
    let mut areas = Vec::new();
    for &(name, base, run) in AREAS {
        if args.area.as_deref().is_some_and(|area| area != name) {
            continue;
        }
        let mut area = Area::new(name, args.seed);
        let area_started = Instant::now();
        let cases: Vec<u64> = match args.case {
            Some(case) => vec![case],
            None => (0..((base as f64 * args.scale).ceil() as u64).max(1)).collect(),
        };
        for case in cases {
            area.run_case(case, |area| run(area, &ctx, case));
        }
        area.elapsed = area_started.elapsed();
        area.print();
        areas.push(area);
    }
    let mismatches: u64 = areas.iter().map(|area| area.mismatch_count).sum();
    let compared: u64 = areas.iter().map(|area| area.compared).sum();
    let cases: u64 = areas.iter().map(|area| area.cases).sum();
    known::print_summary(&areas);
    println!(
        "total: {cases} cases, {compared} comparisons, {mismatches} mismatches, {:.1} s",
        started.elapsed().as_secs_f64()
    );
    if mismatches == 0 {
        println!("DIFFERENTIAL-AGREES: {compared} comparisons");
        ExitCode::SUCCESS
    } else {
        println!("DIFFERENTIAL-DIFFERS: {mismatches} of {compared}");
        ExitCode::FAILURE
    }
}
