//! `core:src/test/random_tests.cpp`. Not here: what needs the operating system's random numbers
//! (`osrandom_tests`, `fastrandom_tests_nondeterministic`) and `xoroshiro128plusplus_reference_values`, which is another
//! generator.

use rbw_coinselect::FastRandomContext;
use rbw_coinselect::order::shuffle;

use crate::common::context;
use crate::rng::Rng;

#[test]
fn fastrandom_tests_deterministic() {
    // Core's test seeds the process with zeros. A context then gets the next 32 bytes of that stream as its seed, after
    // the 32 of the test's own context (`SeedRandomForTest`, `core:src/test/util/setup_common.h:64-68`).
    let mut process = FastRandomContext::deterministic();
    process.rand256();
    let mut next = || FastRandomContext::new(&process.rand256());
    for (rand64, rand31, micros, millis) in [
        (
            9_330_418_229_102_544_152,
            618_925_161,
            1_271_170_921,
            2_803_534,
        ),
        (
            10_170_981_140_880_778_086,
            1_689_082_725,
            2_464_643_716,
            2_312_205,
        ),
        (5_689_404_004_456_455_543, 785_839_937, 93_558_804, 507_022),
    ] {
        assert_eq!(next().rand64(), rand64);
        assert_eq!(next().randbits(31), rand31);
        assert_eq!(next().randrange(3_600_000_000), micros);
        assert_eq!(next().randrange(3_600_000), millis);
    }

    // Core's delays from one second on, up or down.
    let mut ctx = FastRandomContext::deterministic();
    let max = i64::MAX.unsigned_abs();
    assert_eq!(1 + ctx.randrange(9) as i64, 7);
    assert_eq!(1 - ctx.randrange(9) as i64, -6);
    assert_eq!(1 + ctx.randrange(max) as i64, 4_652_286_523_065_884_857);
    assert_eq!(1 - ctx.randrange(max) as i64, -8_813_961_240_025_683_129);
    assert_eq!(1 + ctx.randrange(9 * 3600) as i64, 26_443);

    let mut ctx1 = FastRandomContext::deterministic();
    let mut ctx2 = FastRandomContext::deterministic();
    assert_eq!(ctx1.rand32(), ctx2.rand32());
    assert_eq!(ctx1.rand32(), ctx2.rand32());
    assert_eq!(ctx1.rand64(), ctx2.rand64());
    assert_eq!(ctx1.randbits(3), ctx2.randbits(3));
    let mut bytes = [0; 17];
    ctx2.fillrand(&mut bytes);
    assert_eq!(ctx1.randbytes(17), bytes);
    assert_eq!(ctx1.rand256(), ctx2.rand256());
    assert_eq!(ctx1.randbits(7), ctx2.randbits(7));
    assert_eq!(ctx1.randbytes(128), ctx2.randbytes(128));
    assert_eq!(ctx1.rand32(), ctx2.rand32());
    assert_eq!(ctx1.randbits(3), ctx2.randbits(3));
    assert_eq!(ctx1.rand256(), ctx2.rand256());
    assert_eq!(ctx1.randbytes(50), ctx2.randbytes(50));

    let mut ctx = FastRandomContext::deterministic();
    assert_eq!(ctx.randrange(1_000_000), 47_222);
    assert_eq!(ctx.randrange(9 * 3600), 2782);
}

/// The first block of the stream, of the key of zeros (RFC 8439 A.1, first vector), in every form.
#[test]
fn the_stream() {
    let mut ctx = FastRandomContext::deterministic();
    assert_eq!(ctx.rand64(), 0x903d_f1a0_ade0_b876);
    // Half of it, and the other half is kept.
    assert_eq!(ctx.rand32(), 0xe56a_5d40);
    assert!(ctx.randbool());
    assert_eq!(ctx.randbits(3), 1);
    assert_eq!(ctx.randbits(4), 5);
    assert_eq!(ctx.randbits(0), 0);
    // Bytes come from the stream and leave the kept bits.
    let mut bytes = [0; 8];
    ctx.fillrand(&mut bytes);
    assert_eq!(bytes, [0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a]);
    assert_eq!(ctx.randbits(8), 0x86);
    // 64 bits are the stream's next, and 16 are still kept. They come below fresh ones.
    assert_eq!(ctx.randbits(64), 0xc70d_778b_ccef_36a8);
    assert_eq!(ctx.randbits(20), 0xa_28bd);
    assert_eq!(ctx.randbits(60), 0x8d4_8575_17c5_941d);
    // More than 64 bits are 64.
    let mut other = FastRandomContext::deterministic();
    assert_eq!(other.randbits(u32::MAX), 0x903d_f1a0_ade0_b876);
    // No bound is the bound 2^64.
    let mut other = FastRandomContext::deterministic();
    assert_eq!(other.randrange(0), 0x903d_f1a0_ade0_b876);
    assert_eq!(other.randrange(1), 0);
    assert_eq!(other.rand64(), 0x28bd_8653_e56a_5d40);
}

#[test]
fn reseed_starts_again() {
    let seed = Rng::new(3).array();
    let mut ctx = FastRandomContext::deterministic();
    ctx.randbits(5);
    ctx.reseed(&seed);
    let mut fresh = FastRandomContext::new(&seed);
    assert_eq!(ctx.randbits(5), fresh.randbits(5));
    assert_eq!(ctx.rand64(), fresh.rand64());
    assert_ne!(
        FastRandomContext::new(&seed).rand64(),
        FastRandomContext::deterministic().rand64()
    );
}

#[test]
fn fastrandom_randbits() {
    let mut ctx1 = context(1);
    let mut ctx2 = context(2);
    for bits in 0..63 {
        for _ in 0..1000 {
            let rangebits = ctx1.randbits(bits);
            assert_eq!(rangebits >> bits, 0);
            let range = (1 << bits) | rangebits;
            assert!(ctx2.randrange(range) < range);
        }
    }
}

/// Core repeats this five times and looks at every bit 242 times.
#[test]
fn randbits_test() {
    let mut ctx_lens = context(3);
    let mut ctx_test = FastRandomContext::deterministic();
    let mut bits_left = 0;
    // For every position of every number of bits and every number of kept bits: how often, and how often one.
    let mut seen = vec![(0_u64, 0_u64); 2080 * 64];
    while seen.iter().any(|cell| cell.0 < 60) {
        for _ in 0..10_000 {
            let bits = (ctx_lens.rand64() % 65) as usize;
            let number = ctx_test.randbits(bits as u32);
            if bits < 64 {
                assert_eq!(number >> bits, 0);
            }
            for bit in 0..bits {
                let cell = &mut seen[bit + bits * (bits - 1) / 2 + 2080 * bits_left];
                cell.0 += 1;
                cell.1 += (number >> bit) & 1;
            }
            if bits > bits_left {
                bits_left = bits_left + 64 - bits;
            } else {
                bits_left -= bits;
            }
        }
    }
    for (count, ones) in seen {
        // 7.78 standard deviations, squared, in halves.
        let distance = count.abs_diff(2 * ones);
        assert!(2 * distance * distance < 121 * count);
    }
}

#[test]
fn stdrandom_test() {
    let mut ctx = context(4);
    for _ in 0..100 {
        let mut test: Vec<u32> = (1..=10).collect();
        shuffle(&mut test, &mut ctx);
        for number in 1..=10 {
            assert!(test.contains(&number));
        }
    }
}

/// Every permutation comes up as often as any other.
#[test]
fn shuffle_stat_test() {
    let mut ctx = FastRandomContext::deterministic();
    let mut counts = vec![0_i64; 5 * 5 * 5 * 5 * 5];
    for _ in 0..12_000 {
        let mut data = [0, 1, 2, 3, 4];
        shuffle(&mut data, &mut ctx);
        counts[data[0] + data[1] * 5 + data[2] * 25 + data[3] * 125 + data[4] * 625] += 1;
    }
    let mut sum = 0;
    let mut chi_score = 0;
    for (position, count) in counts.into_iter().enumerate() {
        let mut digits = [
            position % 5,
            position / 5 % 5,
            position / 25 % 5,
            position / 125 % 5,
            position / 625,
        ];
        digits.sort_unstable();
        if digits == [0, 1, 2, 3, 4] {
            chi_score += (count - 100) * (count - 100);
            assert!(count > 50);
            assert!(count < 150);
            sum += count;
        } else {
            assert_eq!(count, 0);
        }
    }
    // 99.9999 %, in hundredths.
    assert!(chi_score > 5814);
    assert!(chi_score < 21_028);
    assert_eq!(sum, 12_000);
}
