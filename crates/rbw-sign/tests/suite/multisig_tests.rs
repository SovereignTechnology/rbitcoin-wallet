//! `core:src/test/multisig_tests.cpp`: `multisig_Sign`. The other cases verify, and are in `rbw-script`, or are about
//! standardness.

use rbw_keys::PubKey;
use rbw_keys::sighash::SIGHASH_ALL;
use rbw_keys::solver::script_for_multisig;

use crate::common::{coins, funding, keys, keystore, sign_output, spending, verify};

#[test]
fn multisig_sign() {
    let keys = keys::<4>(0x6d75_6c74);
    let store = keystore(&keys);
    let pub_keys: Vec<PubKey> = keys.iter().map(|key| key.pub_key()).collect();
    let scripts = [
        script_for_multisig(2, &pub_keys[..2]),
        script_for_multisig(1, &pub_keys[..2]),
        script_for_multisig(2, &pub_keys[..3]),
    ];
    let funding = funding(&scripts, 0);
    for index in 0..3 {
        let mut transaction = spending(&funding, &[index]);
        assert!(
            sign_output(&store, &funding, &mut transaction, SIGHASH_ALL),
            "{index}"
        );
        assert_eq!(verify(&transaction, &coins(&funding)), [Ok(())]);
    }
}
