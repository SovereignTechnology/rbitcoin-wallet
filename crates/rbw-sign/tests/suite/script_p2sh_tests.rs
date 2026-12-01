//! `core:src/test/script_p2sh_tests.cpp`: `sign`. The other cases are in `rbw-script`, or are about standardness.

use rbw_keys::amount::COIN;
use rbw_keys::sighash::SIGHASH_ALL;
use rbw_keys::solver::script_for_raw_pub_key;
use rbw_script::{TransactionSignatureChecker, VerifyFlags, verify_script};

use crate::common::{funding, keys, keystore, sign_output, spending};
use crate::support::{p2pkh, p2sh};

#[test]
fn sign() {
    let keys = keys::<4>(0x7032_7368);
    let mut store = keystore(&keys);
    let standard = [
        script_for_raw_pub_key(&keys[0].pub_key()),
        p2pkh(&keys[1].pub_key()),
        script_for_raw_pub_key(&keys[1].pub_key()),
        p2pkh(&keys[2].pub_key()),
    ];
    let mut scripts = Vec::new();
    for script in &standard {
        assert!(store.add_cscript(script));
        scripts.push(p2sh(script));
    }
    scripts.extend(standard);
    let funding = funding(&scripts, COIN);

    let mut transactions = Vec::new();
    for index in 0..8 {
        let mut transaction = spending(&funding, &[index]);
        assert!(
            sign_output(&store, &funding, &mut transaction, SIGHASH_ALL),
            "{index}"
        );
        transactions.push(transaction);
    }
    // "Check to make sure signature verification fails if we use the wrong ScriptSig"
    for (i, transaction) in transactions.iter().enumerate() {
        for (j, other) in transactions.iter().enumerate() {
            let verified = verify_script(
                &other.inputs[0].script_sig,
                &scripts[i],
                &[],
                VerifyFlags::P2SH.union(VerifyFlags::STRICTENC),
                &TransactionSignatureChecker::new(transaction, 0, COIN, None),
            );
            assert_eq!(verified.is_ok(), i == j, "{i} {j}");
        }
    }
}
