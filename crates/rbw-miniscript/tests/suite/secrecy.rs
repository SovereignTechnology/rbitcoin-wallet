//! What can be printed of a miniscript and of its witnesses.

use rbw_miniscript::{ConsistencyError, Fragment};

use crate::support::{TestSatisfier, WSH, find_conditions};

#[test]
fn debug_shows_nothing() {
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"; // gitleaks:allow (test public key)
    let node = WSH
        .parse(&format!("and_v(v:pk({key}),older(144))"))
        .unwrap();
    assert_eq!(format!("{node:?}"), "Node(<redacted>)");
    assert_eq!(format!("{:#?}", node.subs()[0]), "Node(<redacted>)");
    let mut satisfier = TestSatisfier::new(WSH.0);
    satisfier.supported = find_conditions(&node);
    let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
    assert_eq!(satisfaction.stack.len(), 1);
    assert_eq!(
        format!("{satisfaction:?}"),
        "Satisfaction { available: Yes, .. }"
    );
    assert_eq!(
        ConsistencyError.to_string(),
        "the witness does not fit to the type of its miniscript"
    );
    assert_eq!(format!("{:?}", Fragment::AndV), "AndV");
}
