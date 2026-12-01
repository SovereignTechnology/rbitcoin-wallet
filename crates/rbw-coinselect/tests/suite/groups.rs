//! Outputs, groups and filters.

use std::sync::Arc;

use rbw_coinselect::{
    CoinEligibilityFilter, CoinSelectionParams, FeeRate, FilteredOutputGroups, Output, OutputGroup,
    OutputGroupTypeMap, OutputSet, OutputType, Utxo, Violation,
};
use rbw_keys::{OutPoint, Txid};

use crate::common::{group, sat_per_vb, utxo};

#[test]
fn an_output_without_a_fee() {
    let mut output = Output::new(utxo(1000, 68));
    assert!(!output.has_effective_value());
    assert_eq!(output.fee(), Err(Violation::NoFee));
    assert_eq!(output.effective_value(), Err(Violation::NoFee));
    assert_eq!(output.apply_bump_fee(5), Err(Violation::NoFee));
    assert_eq!(output.ancestor_bump_fees(), 0);
    assert_eq!(output.value(), 1000);
    assert_eq!(output.utxo().input_bytes, 68);
    assert_eq!(output.outpoint(), output.utxo().outpoint);
}

#[test]
fn fees_and_sizes() {
    // Core's assertion: no fees without a size, and with a size from zero up.
    for (size, fees, allowed) in [
        (-1, 0, true),
        (-1, 1, false),
        (-1, -1, false),
        (0, 0, false),
        (0, 1, false),
        (1, 0, true),
        (1, 1, true),
        (1, -1, false),
    ] {
        let output = Output::with_fees(utxo(1000, size), fees);
        assert_eq!(output.is_ok(), allowed, "{size} {fees}");
        match output {
            Ok(output) => assert_eq!(output.fee(), Ok(fees)),
            Err(violation) => assert_eq!(violation, Violation::FeesAndSize),
        }
    }
    let at = |size: i32| Output::with_feerate(utxo(1000, size), sat_per_vb(2));
    assert_eq!(at(-1).fee(), Ok(0));
    assert_eq!(at(0).fee(), Ok(0));
    assert_eq!(at(1).fee(), Ok(2));
    // Rounded up.
    let third = Output::with_feerate(utxo(1000, 10), FeeRate::from_sat_per_kvb(301));
    assert_eq!(third.fee(), Ok(4));
    assert_eq!(third.effective_value(), Ok(996));
}

#[test]
fn bump_fees() {
    let mut output = Output::with_fees(utxo(1000, 68), 100).unwrap();
    assert_eq!(output.apply_bump_fee(-1), Err(Violation::NegativeBumpFee));
    assert_eq!(output.fee(), Ok(100));
    output.apply_bump_fee(30).unwrap();
    assert_eq!(output.fee(), Ok(130));
    assert_eq!(output.effective_value(), Ok(870));
    assert_eq!(output.ancestor_bump_fees(), 30);
    // The second adds to the fee, and the first is forgotten.
    output.apply_bump_fee(7).unwrap();
    assert_eq!(output.fee(), Ok(137));
    assert_eq!(output.ancestor_bump_fees(), 7);
    output.apply_bump_fee(0).unwrap();
    assert_eq!(output.ancestor_bump_fees(), 0);
    assert_eq!(output.fee(), Ok(137));
}

#[test]
fn an_empty_group() {
    let group = OutputGroup::default();
    assert!(group.from_me);
    assert_eq!(group.depth, 999);
    assert_eq!(group.weight, 0);
    assert_eq!(group.selection_amount(), 0);
    assert!(!group.subtract_fee_outputs);
    // `CFeeRate{0}`, which is not the empty rate.
    assert!(!group.long_term_feerate.fee_frac().is_empty());

    let params = CoinSelectionParams {
        long_term_feerate: sat_per_vb(7),
        subtract_fee_outputs: true,
        ..CoinSelectionParams::default()
    };
    let group = OutputGroup::new(&params);
    assert!(group.long_term_feerate == sat_per_vb(7));
    assert!(group.subtract_fee_outputs);
    assert_eq!(params.version, 2);
    assert_eq!(params.max_tx_weight, None);
}

#[test]
fn insert() {
    let params = CoinSelectionParams {
        long_term_feerate: sat_per_vb(2),
        ..CoinSelectionParams::default()
    };
    let mut group = OutputGroup::new(&params);
    let mine = Utxo {
        depth: 50,
        from_me: true,
        ..utxo(10_000, 68)
    };
    let output = Arc::new(Output::with_feerate(mine, sat_per_vb(3)));
    group.insert(Arc::clone(&output), 4, 6).unwrap();
    assert_eq!(group.outputs.len(), 1);
    assert!(group.from_me);
    assert_eq!(group.depth, 50);
    assert_eq!(group.value, 10_000);
    assert_eq!(group.fee, 204);
    assert_eq!(group.long_term_fee, 136);
    assert_eq!(group.effective_value, 9796);
    assert_eq!(group.weight, 272);
    assert_eq!(group.ancestors, 4);
    assert_eq!(group.max_cluster_count, 6);
    assert_eq!(group.selection_amount(), 9796);
    group.subtract_fee_outputs = true;
    assert_eq!(group.selection_amount(), 10_000);

    // The output in the group has its long-term fee. The caller's is as it was.
    assert_eq!(group.outputs[0].long_term_fee(), 136);
    assert_eq!(output.long_term_fee(), 0);

    // Of unknown size: no fees and no weight. Ancestors add up, clusters do not, and the least depth counts.
    let unknown = Output::with_feerate(
        Utxo {
            depth: 3,
            ..utxo(500, -1)
        },
        sat_per_vb(3),
    );
    group.insert(Arc::new(unknown), 5, 2).unwrap();
    assert!(!group.from_me);
    assert_eq!(group.depth, 3);
    assert_eq!(group.value, 10_500);
    assert_eq!(group.fee, 204);
    assert_eq!(group.long_term_fee, 136);
    assert_eq!(group.effective_value, 10_296);
    assert_eq!(group.weight, 272);
    assert_eq!(group.ancestors, 9);
    assert_eq!(group.max_cluster_count, 6);
    assert_eq!(group.outputs[1].long_term_fee(), 0);

    // Our own again does not make it all ours, and a deeper one does not make it deeper.
    let mine = Utxo {
        depth: 1000,
        from_me: true,
        ..utxo(1, 10)
    };
    group
        .insert(Arc::new(Output::with_feerate(mine, sat_per_vb(3))), 0, 7)
        .unwrap();
    assert!(!group.from_me);
    assert_eq!(group.depth, 3);
    assert_eq!(group.max_cluster_count, 7);
    // It costs more than it is worth.
    assert_eq!(group.effective_value, 10_296 - 29);

    // Refused, and nothing changes.
    let before = group.clone();
    assert_eq!(
        group.insert(Arc::new(Output::new(utxo(1, 10))), 1, 99),
        Err(Violation::NoFee)
    );
    assert_eq!(group.outputs.len(), before.outputs.len());
    assert_eq!(group.ancestors, before.ancestors);
    assert_eq!(group.max_cluster_count, before.max_cluster_count);
    assert_eq!(group.value, before.value);
}

/// A long-term fee that was set before is replaced.
#[test]
fn insert_sets_the_long_term_fee() {
    let params = CoinSelectionParams {
        long_term_feerate: sat_per_vb(2),
        ..CoinSelectionParams::default()
    };
    for size in [10, -1] {
        let mut output = Output::with_feerate(utxo(1000, size), sat_per_vb(1));
        output.set_long_term_fee(77);
        let group = group(&params, output);
        assert_eq!(group.long_term_fee, i64::from(size.max(0)) * 2);
        assert_eq!(group.outputs[0].long_term_fee(), group.long_term_fee);
    }
}

#[test]
fn eligible_for_spending() {
    let mut group = OutputGroup {
        depth: 5,
        ancestors: 7,
        max_cluster_count: 9,
        from_me: true,
        ..OutputGroup::default()
    };
    let filter = |conf_mine: i32, conf_theirs: i32, max_ancestors: u64, max_cluster_count: u64| {
        CoinEligibilityFilter {
            conf_mine,
            conf_theirs,
            max_ancestors,
            max_cluster_count,
            include_partial_groups: false,
        }
    };
    // Our own need the one number of confirmations, others the other.
    assert!(group.eligible_for_spending(&filter(5, 6, 7, 9)));
    assert!(!group.eligible_for_spending(&filter(6, 5, 7, 9)));
    assert!(!group.eligible_for_spending(&filter(5, 5, 6, 9)));
    assert!(!group.eligible_for_spending(&filter(5, 5, 7, 8)));
    group.from_me = false;
    assert!(group.eligible_for_spending(&filter(6, 5, 7, 9)));
    assert!(!group.eligible_for_spending(&filter(5, 6, 7, 9)));

    // The short form has one limit for both.
    let short = CoinEligibilityFilter::new(1, 6, 25);
    assert_eq!(short, filter(1, 6, 25, 25));
}

/// Ordered by the fields, one after the other.
#[test]
fn filters_are_ordered() {
    let filter = |fields: [u8; 5]| CoinEligibilityFilter {
        conf_mine: i32::from(fields[0]),
        conf_theirs: i32::from(fields[1]),
        max_ancestors: u64::from(fields[2]),
        max_cluster_count: u64::from(fields[3]),
        include_partial_groups: fields[4] != 0,
    };
    let sorted = [
        [0, 1, 1, 1, 1],
        [1, 0, 1, 1, 1],
        [1, 1, 0, 1, 1],
        [1, 1, 1, 0, 1],
        [1, 1, 1, 1, 0],
        [1, 1, 1, 1, 1],
    ];
    for pair in sorted.windows(2) {
        assert!(filter(pair[0]) < filter(pair[1]));
    }
    let mut groups = FilteredOutputGroups::new();
    for fields in sorted.iter().rev() {
        groups.insert(filter(*fields), OutputGroupTypeMap::default());
    }
    assert_eq!(groups.keys().next(), Some(&filter(sorted[0])));
    assert_eq!(groups.len(), 6);
}

#[test]
fn push() {
    let params = CoinSelectionParams::default();
    let positive = group(&params, Output::with_fees(utxo(1000, 10), 1).unwrap());
    let nothing = group(&params, Output::with_fees(utxo(1000, 10), 1000).unwrap());
    let counts = |map: &OutputGroupTypeMap, output_type: OutputType| {
        let of_type = &map.groups_by_type[&output_type];
        [
            of_type.positive.len(),
            of_type.mixed.len(),
            map.all_groups.positive.len(),
            map.all_groups.mixed.len(),
        ]
    };

    let mut map = OutputGroupTypeMap::default();
    map.push(&OutputGroup::new(&params), OutputType::Legacy, true, true);
    assert_eq!(map.types_count(), 0);

    map.push(&positive, OutputType::Bech32, true, true);
    assert_eq!(counts(&map, OutputType::Bech32), [1, 1, 1, 1]);
    map.push(&nothing, OutputType::Bech32, true, true);
    assert_eq!(counts(&map, OutputType::Bech32), [1, 2, 1, 2]);
    map.push(&positive, OutputType::Bech32m, true, false);
    assert_eq!(counts(&map, OutputType::Bech32m), [1, 0, 2, 2]);
    map.push(&positive, OutputType::Bech32m, false, true);
    assert_eq!(counts(&map, OutputType::Bech32m), [1, 1, 2, 3]);
    assert_eq!(map.types_count(), 2);
    // A type is there even if nothing of it is.
    map.push(&nothing, OutputType::Legacy, true, false);
    assert_eq!(counts(&map, OutputType::Legacy), [0, 0, 2, 3]);
    assert_eq!(map.types_count(), 3);

    // Core walks the types in this order (`core:src/outputtype.h:18-24`).
    let order = [
        OutputType::Legacy,
        OutputType::P2shSegwit,
        OutputType::Bech32,
        OutputType::Bech32m,
        OutputType::Unknown,
    ];
    assert!(order.is_sorted());
    assert!(map.groups_by_type.keys().is_sorted());
}

#[test]
fn output_sets() {
    let output = |first: u8, last: u8, index: u32, value: i64| {
        let mut coin = utxo(value, 10);
        let mut txid = [0; 32];
        txid[0] = first;
        txid[31] = last;
        coin.outpoint = OutPoint {
            txid: Txid(txid),
            index,
        };
        Arc::new(Output::new(coin))
    };
    let mut set = OutputSet::new();
    assert!(set.is_empty());
    // The bytes from the first on, then the index.
    for (first, last, index) in [(2, 0, 0), (1, 1, 0), (1, 0, 10), (1, 0, 9), (0, 200, 1)] {
        assert!(set.insert(output(first, last, index, i64::from(first))));
    }
    assert!(!set.insert(output(1, 0, 9, 99)));
    let order: Vec<(u8, u8, u32)> = set
        .iter()
        .map(|coin| {
            let outpoint = coin.outpoint();
            (outpoint.txid.0[0], outpoint.txid.0[31], outpoint.index)
        })
        .collect();
    assert_eq!(
        order,
        [(0, 200, 1), (1, 0, 9), (1, 0, 10), (1, 1, 0), (2, 0, 0)]
    );
    assert_eq!(set.len(), 5);
    // The first one stays.
    let kept = output(1, 0, 9, 0).outpoint();
    assert!(set.contains(&kept));
    assert!(set.iter().all(|coin| coin.value() != 99));
    assert!(!set.contains(&output(9, 0, 0, 0).outpoint()));
    let same: OutputSet = set.iter().cloned().collect();
    assert_eq!(same.len(), 5);
}
