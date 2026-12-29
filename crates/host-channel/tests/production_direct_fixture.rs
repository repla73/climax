//! Worker qualification of the shared Direct test fixture against the actual
//! accepted Rust signed-wire decoder and policy evaluator, without host effects.
use climax_contracts::{authorization as az, canonical::canonical};
use climax_host_channel::{Signed, online::{ACTION_DOMAIN, ActionAuthorization}};
use serde_json::Value;

#[test]
fn direct_inventory_fixture_matches_accepted_native_signed_wire_and_policy() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../packages/workspace/tests/direct-production-native-vector.json"
    )).unwrap();
    let public: Vec<u8> = serde_json::from_value(vector["public_key"].clone()).unwrap();
    let signed: Signed = serde_json::from_value(vector["evidence"].clone()).unwrap();
    let authorization: ActionAuthorization = signed.verify(ACTION_DOMAIN, &public).unwrap();
    authorization.validate().unwrap();
    assert_eq!(signed.payload, canonical(&serde_json::to_value(&authorization).unwrap()).unwrap());
    assert_eq!(serde_json::to_value(&authorization.request).unwrap(), vector["request"]);
    assert_eq!(authorization.actor["profile"]["id"], "native-local");
    assert!(authorization.actor["application"].is_null());
    let policy = az::Policy::new(vector["policy"].clone()).unwrap();
    assert_eq!(policy.identity(), &authorization.policy);
    let time = az::Time{now_ms:vector["now_ms"].as_u64().unwrap(),skew_ms:0};
    policy.authorize(az::Input{actor:&authorization.actor,action:"inventory.read",
        resource:&authorization.request.resource,history:None,execution:None,time}).unwrap();
    assert!(policy.authorize(az::Input{actor:&authorization.actor,action:"execution.submit",
        resource:&authorization.request.resource,history:None,execution:None,time}).is_err());
    assert!(signed.verify::<ActionAuthorization>("another-domain", &public).is_err());
}
