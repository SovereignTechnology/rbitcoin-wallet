//! A port of Core's `bip328_tests.cpp` (`core:src/test/bip328_tests.cpp`): MuSig2 key aggregation and the extended key of
//! the aggregate.

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_keys::key_io::encode_ext_pub_key;
use rbw_keys::musig::{aggregate_pub_keys, synthetic_ext_pub_key};
use rbw_keys::params::MAIN;
use rbw_keys::{PubKey, XOnlyPubKey};

fn keys(hex: &[&str]) -> Vec<PubKey> {
    hex.iter()
        .map(|text| PubKey::from_slice(&try_parse_hex(text).unwrap()))
        .collect()
}

/// `valid_keys` (`core:src/test/bip328_tests.cpp:27-90`).
#[test]
fn valid_keys() {
    let vectors: [(&[&str], &str, &str); 3] = [
        (
            &[
                "03935F972DA013F80AE011890FA89B67A27B7BE6CCB24D3274D18B2D4067F261A9",
                "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            ],
            "0354240c76b8f2999143301a99c7f721ee57eee0bce401df3afeaa9ae218c70f23",
            "xpub661MyMwAqRbcFt6tk3uaczE1y6EvM1TqXvawXcYmFEWijEM4PDBnuCXwwXEKGEouzXE6QLLRxjatMcLLzJ5LV5Nib1BN7vJg6yp45yHHRbm",
        ),
        (
            &[
                "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "03DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66",
            ],
            "0290539eede565f5d054f32cc0c220126889ed1e5d193baf15aef344fe59d4610c",
            "xpub661MyMwAqRbcFt6tk3uaczE1y6EvM1TqXvawXcYmFEWijEM4PDBnuCXwwVk5TFJk8Tw5WAdV3DhrGfbFA216sE9BsQQiSFTdudkETnKdg8k",
        ),
        (
            &[
                "02DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66",
                "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "03935F972DA013F80AE011890FA89B67A27B7BE6CCB24D3274D18B2D4067F261A9",
            ],
            "022479f134cdb266141dab1a023cbba30a870f8995b95a91fc8464e56a7d41f8ea",
            "xpub661MyMwAqRbcFt6tk3uaczE1y6EvM1TqXvawXcYmFEWijEM4PDBnuCXwwUvaZYpysLX4wN59tjwU5pBuDjNrPEJbfxjLwn7ruzbXTcUTHkZ",
        ),
    ];
    for (hex, aggregate, xpub) in vectors {
        let found = aggregate_pub_keys(&keys(hex)).unwrap();
        assert_eq!(hex_str(found.as_bytes()), aggregate);
        let extended = encode_ext_pub_key(&synthetic_ext_pub_key(&found), &MAIN).unwrap();
        assert_eq!(extended.expose(), xpub);
    }
}

/// `empty_pubkey_list` (`core:src/test/bip328_tests.cpp:92-96`).
#[test]
fn no_keys() {
    assert!(aggregate_pub_keys(&[]).is_none());
}

/// `invalid_key` (`core:src/test/bip328_tests.cpp:98-116`), and a key of the right length that is not a point.
#[test]
fn invalid_key() {
    let mut list = keys(&[
        "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "02DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    ]);
    assert!(aggregate_pub_keys(&list).is_none());
    list[0] = XOnlyPubKey([0xff; 32]).even_pub_key();
    assert!(list[0].is_valid());
    assert!(aggregate_pub_keys(&list).is_none());
    assert!(aggregate_pub_keys(&list[1..]).is_some());
}
