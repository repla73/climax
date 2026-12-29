use super::*;
use crate::{Signed, SigningKey, encode};

fn publication() -> online::Publication {
    let update = json!({
        "schema":"climax.control-policy-update/1", "authority_id":"authority", "authority_generation":1,
        "control_revision":2, "semantics":"climax.authorization/1", "policy_digest":hash(b"policy"),
        "host":{"host_ref":"host", "host_generation":"1", "broker_ref":"broker", "broker_generation":"1"},
        "observed_ceiling_digest":hash(b"ceiling"), "mode":"online", "offline_window_ms":1000,
        "maintenance":false, "affected":[],
    });
    online::Publication {
        schema:"climax.online-policy-publication/1".into(), channel_binding:hash(b"channel"),
        update: SigningKey::ephemeral().unwrap().sign("climax.control-policy-update/1", &update).unwrap(),
        policy:None,
    }
}

#[test]
fn policy_head_is_an_exact_payload_commitment_without_signature_authority() {
    let mut publication = publication();
    let expected = PolicyHead::from_publication(&publication).unwrap();
    assert_eq!(expected.update_digest, hash(&publication.update.payload));
    // Shape extraction deliberately cannot authenticate a signature.
    publication.update.signature.fill(0);
    assert_eq!(PolicyHead::from_publication(&publication).unwrap(), expected);
    let mut update: Value = decode(&publication.update.payload).unwrap();
    update["maintenance"] = json!(true);
    publication.update.payload = encode(&update).unwrap();
    assert_ne!(PolicyHead::from_publication(&publication).unwrap().update_digest, expected.update_digest);
    update["extra"] = json!(true);
    publication.update.payload = encode(&update).unwrap();
    assert!(PolicyHead::from_publication(&publication).is_err());
}

#[test]
fn strict_random_nonce_matching_head_and_binding() {
    let head = PolicyHead::from_publication(&publication()).unwrap();
    let probe = Probe::new(head.clone()).unwrap();
    assert_eq!(probe.nonce.len(), 64);
    assert_ne!(probe.nonce, Probe::new(head.clone()).unwrap().nonce);
    let binding = hash(b"this TLS session");
    let observed = Observation::new(&probe, &head, &binding).unwrap();
    observed.verify(&probe, &binding).unwrap();
    assert!(observed.verify(&probe, &hash(b"other TLS session")).is_err());
    assert!(observed.verify(&Probe::new(head.clone()).unwrap(), &binding).is_err());
    for field in ["authority_id", "authority_generation", "target", "control_revision", "update_digest"] {
        let mut changed = head.clone();
        match field {
            "authority_id" => changed.authority_id = "other-authority".into(),
            "authority_generation" => changed.authority_generation += 1,
            "target" => changed.target["broker_generation"] = json!("2"),
            "control_revision" => changed.control_revision += 1,
            "update_digest" => changed.update_digest = hash(b"other update"),
            _ => unreachable!(),
        }
        assert!(Observation::new(&probe, &changed, &binding).is_err(), "{field}");
        let mut changed_observed = observed.clone();
        changed_observed.head = changed;
        assert!(changed_observed.verify(&probe, &binding).is_err(), "{field}");
    }
}

#[test]
fn unknown_fields_versions_bad_nonce_and_mixed_wire_are_rejected() {
    let probe = Probe::new(PolicyHead::from_publication(&publication()).unwrap()).unwrap();
    let message = Message::Probe(probe.clone());
    assert_eq!(decode::<Message>(&encode(&message).unwrap()).unwrap(), message);
    for path in ["envelope", "probe", "head", "target"] {
        let mut value = serde_json::to_value(&message).unwrap();
        let target = match path {
            "envelope" => &mut value,
            "probe" => &mut value["body"],
            "head" => &mut value["body"]["head"],
            "target" => &mut value["body"]["head"]["target"],
            _ => unreachable!(),
        };
        target["unexpected"] = json!(true);
        let admitted = decode::<Message>(&encode(&value).unwrap());
        assert!(admitted.is_err() || admitted.unwrap().validate().is_err(), "{path}");
    }
    for nonce in [String::new(), "00".into(), "A".repeat(64), "0".repeat(63), "0".repeat(65)] {
        let mut invalid = probe.clone();
        invalid.nonce = nonce;
        assert!(invalid.validate().is_err());
    }
    let mut future = probe.clone();
    future.schema = "climax.online-idle-probe/3".into();
    assert!(future.validate().is_err());
    let mut head = probe.head.clone();
    head.authority_generation = 0;
    assert!(Probe::new(head).is_err());
    let mut head = probe.head.clone();
    head.control_revision = MAX_INTEGER + 1;
    assert!(Probe::new(head).is_err());
    let v1 = online::Message::Applied(Signed { payload:vec![], signature:vec![0;64] });
    assert!(decode::<Message>(&encode(&v1).unwrap()).is_err());
    assert!(decode::<online::Message>(&encode(&message).unwrap()).is_err());
    assert!(decode::<Message>(br#"{"body":{},"body":{},"kind":"Probe"}"#).is_err());
}
