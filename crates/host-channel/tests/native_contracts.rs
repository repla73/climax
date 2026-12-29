//! Contract-only qualification with ephemeral keys; does not activate native routing.
use climax_contracts::{canonical::canonical, native};
use climax_host_channel::{DELEGATION_DOMAIN, EVIDENCE_DOMAIN, SigningKey};
use serde_json::Value;
#[test]
fn native_evidence_uses_existing_signer_with_distinct_exact_domains() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let key = SigningKey::ephemeral().unwrap();
    let wrong = SigningKey::ephemeral().unwrap();
    let names = [
        "online-authorization",
        "identity-attestation",
        "policy-lease",
        "delegation",
        "m12-delegated-route",
        "m12-host-evidence",
        "helper-authorization",
        "local-fence",
    ];
    for name in names {
        let payload = &corpus["fixtures"][name];
        let domain = native::signature_domain(name).unwrap();
        native::Record::from_value(payload.clone(), name).unwrap();
        let signed = key.sign(domain, payload).unwrap();
        assert_eq!(signed.payload, canonical(payload).unwrap());
        assert_eq!(
            signed.verify::<Value>(domain, &key.public_key()).unwrap(),
            *payload
        );
        assert!(signed.verify::<Value>(domain, &wrong.public_key()).is_err());
        for other in names {
            if other != name {
                assert!(
                    signed
                        .verify::<Value>(
                            native::signature_domain(other).unwrap(),
                            &key.public_key()
                        )
                        .is_err()
                );
            }
        }
        for historical in [DELEGATION_DOMAIN, EVIDENCE_DOMAIN] {
            assert!(
                signed
                    .verify::<Value>(historical, &key.public_key())
                    .is_err()
            );
        }
        let mut corrupt = signed;
        corrupt.payload.push(b' ');
        assert!(corrupt.verify::<Value>(domain, &key.public_key()).is_err());
    }
}
