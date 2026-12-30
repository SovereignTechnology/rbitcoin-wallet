//! Each seed through its target, and changed a little, without a fuzzer: that the targets hold for what is good, and that
//! the seeds are good enough to get past the first check.

use rbw_fuzz::seeds::{Target, all};

fn target(name: &str) -> Target {
    let found = all().into_iter().find(|(this, ..)| *this == name);
    found.expect("a target")
}

#[test]
fn every_seed_passes_and_so_does_what_is_near_it() {
    for (name, run, seeds) in all() {
        assert!(!seeds.is_empty(), "{name} has no seeds");
        // Shown with the panic of the target, which does not say whose it is.
        println!("{name}: {} seeds", seeds.len());
        for seed in &seeds {
            run(seed);
            let step = (seed.len() / 8).max(1);
            for at in (0..seed.len()).step_by(step) {
                run(&seed[..at]);
                let mut changed = seed.clone();
                changed[at] ^= 1 << (at % 8);
                run(&changed);
            }
        }
    }
}

#[test]
fn the_seeds_are_taken() {
    let (_, _, wallets) = target("wallet");
    let loaded: Vec<bool> = wallets.iter().map(|one| rbw_fuzz::loads(one)).collect();
    assert_eq!(loaded, [true, true, false]);
    let (_, _, dumps) = target("dump");
    assert!(dumps.iter().all(|dump| rbw_fuzz::makes(dump)));
    let (_, _, files) = target("bdb");
    assert!(files.iter().all(|file| rbw_bdb::parse(file).is_ok()));
    let (_, _, messages) = target("message");
    let taken = messages
        .iter()
        .filter(|frame| rbw_ipc::Message::decode(frame).is_ok());
    assert!(taken.count() > 3);
    let (_, _, psbts) = target("psbt");
    let taken = psbts
        .iter()
        .filter(|psbt| rbw_psbt::decode_raw_psbt(psbt).is_ok());
    assert!(taken.count() > 3);
}

#[test]
#[should_panic(expected = "the negative control was found")]
fn the_control_is_there() {
    rbw_fuzz::control(b"fuzfound me");
}
