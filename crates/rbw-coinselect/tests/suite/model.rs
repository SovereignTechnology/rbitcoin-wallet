//! Against `tests/model/cases.txt`, the outcomes of `tests/model/model.py`: a second transcription of Core's algorithms, of
//! `FastRandomContext`, and of libstdc++'s shuffle, sort and heap. The file holds outcomes only, so the cases are made here
//! again, from the same random numbers. The selections, the tries, the order the groups are left in and the random
//! numbers that were used up are all the same.

use std::fmt::Write;
use std::sync::Arc;

use rbw_coinselect::order::shuffle;
use rbw_coinselect::{
    FastRandomContext, Output, OutputGroup, SelectionError, SelectionResult, coin_grinder,
    generate_change_target, knapsack_solver, select_coins_bnb, select_coins_srd,
};
use rbw_keys::{OutPoint, Txid};

use crate::common::utxo;

const CASES: &str = include_str!("../model/cases.txt");

const ALGORITHMS: [&str; 4] = ["bnb", "cg", "srd", "knapsack"];

fn fnv(numbers: impl IntoIterator<Item = u64>) -> u64 {
    numbers
        .into_iter()
        .fold(0xcbf2_9ce4_8422_2325, |digest: u64, number| {
            (digest ^ number).wrapping_mul(0x100_0000_01b3)
        })
}

fn context(kind: u8, number: u32) -> FastRandomContext {
    let mut key = [0; 32];
    key[0] = kind;
    key[1..5].copy_from_slice(&number.to_le_bytes());
    FastRandomContext::new(&key)
}

fn below(rng: &mut FastRandomContext, bound: i64) -> i64 {
    i64::try_from(rng.randrange(bound.unsigned_abs())).unwrap()
}

/// A group of one coin with an outpoint that tells its number.
fn numbered(number: usize) -> OutputGroup {
    let number = u32::try_from(number).unwrap();
    let mut coin = utxo(0, 1);
    coin.outpoint = OutPoint {
        txid: Txid([0; 32]),
        index: number,
    };
    let mut group = OutputGroup::default();
    group
        .insert(Arc::new(Output::with_fees(coin, 0).unwrap()), 0, 0)
        .unwrap();
    group
}

fn number(group: &OutputGroup) -> u64 {
    u64::from(group.outputs[0].outpoint().index)
}

fn order(groups: &[OutputGroup]) -> u64 {
    fnv(groups.iter().map(number))
}

fn selection_case(kind: usize, case: u32) -> String {
    let g = &mut context(u8::try_from(kind).unwrap(), case);
    let n = 1 + below(g, 48);
    let span = [6, 50, 5000, 100_000_000][usize::try_from(below(g, 4)).unwrap()];
    let heaviest = [1, 3, 400][usize::try_from(below(g, 3)).unwrap()];
    let dearest = [1, 40][usize::try_from(below(g, 2)).unwrap()];
    let scale = if ALGORITHMS[kind] == "srd" { 20_000 } else { 1 };
    let lowest = if ALGORITHMS[kind] == "knapsack" {
        -2
    } else {
        1
    };
    let mut total = 0;
    let mut groups: Vec<OutputGroup> = (0..usize::try_from(n).unwrap())
        .map(|index| {
            let mut group = numbered(index);
            group.effective_value = (lowest + below(g, span)) * scale;
            group.weight = 4 * (1 + below(g, heaviest));
            group.fee = below(g, dearest);
            group.long_term_fee = below(g, dearest);
            total += group.effective_value.max(0);
            group
        })
        .collect();
    let target = 1 + below(g, total + total / 8 + 1);
    let extra = below(g, span / 4 + 1);
    let limit = if g.randbool() {
        i32::try_from((1 + below(g, n)) * 2 * heaviest).unwrap()
    } else {
        400_000
    };
    let mut rng = FastRandomContext::new(&g.rand256());
    let result = match ALGORITHMS[kind] {
        "bnb" => select_coins_bnb(&mut groups, target, extra, limit),
        "cg" => coin_grinder(&mut groups, target, extra, limit),
        "srd" => select_coins_srd(&groups, target, extra, &mut rng, limit),
        _ => knapsack_solver(&mut groups, target, extra, &mut rng, limit),
    };
    format!(
        "{} {case}: {} order {:016x} next {:016x}",
        ALGORITHMS[kind],
        outcome(&result),
        order(&groups),
        rng.rand64()
    )
}

fn outcome(result: &Result<SelectionResult, SelectionError>) -> String {
    match result {
        Ok(result) => {
            let inputs: Vec<String> = result
                .input_set()
                .iter()
                .map(|coin| coin.outpoint().index.to_string())
                .collect();
            format!(
                "{} weight {} tries {} done {}",
                inputs.join(","),
                result.weight(),
                result.selections_evaluated(),
                u8::from(result.algo_completed())
            )
        }
        Err(SelectionError::NoSolution) => "none".to_owned(),
        Err(SelectionError::MaxWeightExceeded) => "weight".to_owned(),
        Err(SelectionError::Violation(violation)) => panic!("{violation}"),
    }
}

/// Branch and Bound sorts the groups before it sees that there is not enough, so this is the library's sort: the keys
/// ascending, as the amounts descend.
fn sort(keys: &[i64]) -> u64 {
    let mut groups: Vec<OutputGroup> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut group = numbered(index);
            group.effective_value = 1_000_000 - key;
            group
        })
        .collect();
    assert_eq!(
        select_coins_bnb(&mut groups, i64::MAX, 0, 0).unwrap_err(),
        SelectionError::NoSolution
    );
    assert!(
        groups
            .windows(2)
            .all(|pair| pair[0].effective_value >= pair[1].effective_value)
    );
    order(&groups)
}

fn sort_case(case: u32) -> String {
    let g = &mut context(4, case);
    let n = 1 + below(g, 300);
    let span = [1, 2, 5, 40, 100_000][usize::try_from(below(g, 5)).unwrap()];
    let keys: Vec<i64> = (0..n).map(|_| below(g, span)).collect();
    format!("sort {case}: order {:016x}", sort(&keys))
}

/// Keys from the file, on which a sort that only splits is slow, so that the heap sort comes in.
fn keys_case(number: u32, text: &str) -> String {
    let keys: Vec<i64> = text.split(',').map(|key| key.parse().unwrap()).collect();
    format!("keys {number}: {text} order {:016x}", sort(&keys))
}

fn shuffle_case(n: u64) -> String {
    let mut items: Vec<u64> = (0..n).collect();
    let mut rng = FastRandomContext::deterministic();
    shuffle(&mut items, &mut rng);
    format!(
        "shuffle {n}: order {:016x} next {:016x}",
        fnv(items),
        rng.rand64()
    )
}

fn change_case(payment_value: u32) -> String {
    let rng = &mut context(5, payment_value);
    let mut targets = String::new();
    for separator in ["", ",", ","] {
        let target = generate_change_target(i64::from(payment_value), 300, rng);
        write!(targets, "{separator}{target}").unwrap();
    }
    format!(
        "change {payment_value}: {targets} next {:016x}",
        rng.rand64()
    )
}

#[test]
fn cases() {
    let mut counts = [0; 8];
    for line in CASES.lines() {
        let (name, rest) = line.split_once(' ').unwrap();
        let (argument, values) = rest.split_once(": ").unwrap();
        let case: u32 = argument.parse().unwrap();
        let (kind, got) = match name {
            "shuffle" => (4, shuffle_case(u64::from(case))),
            "sort" => (5, sort_case(case)),
            "keys" => {
                let keys = values.split(' ').next().unwrap();
                (6, keys_case(case, keys))
            }
            "change" => (7, change_case(case)),
            _ => {
                let kind = ALGORITHMS.iter().position(|&known| known == name).unwrap();
                (kind, selection_case(kind, case))
            }
        };
        assert_eq!(got, line);
        counts[kind] += 1;
    }
    assert_eq!(counts, [150, 150, 150, 150, 41, 200, 3, 11]);
}
