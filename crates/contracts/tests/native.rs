use climax_contracts::{
    canonical::{canonical, digest, unhex},
    migration,
    native::{self, Record, VersionedRecord},
    schema,
};
use serde_json::{Value, json};
fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap()
}
fn fixture(c: &Value, name: &str) -> Record {
    Record::from_value(c["fixtures"][name].clone(), name).unwrap()
}
#[test]
fn every_native_definition_and_frozen_commitment() {
    let c = corpus();
    let fixtures = c["fixtures"].as_object().unwrap();
    assert_eq!(
        fixtures.len(),
        native::bundle()["$defs"].as_object().unwrap().len()
    );
    for (name, value) in fixtures {
        Record::from_value(value.clone(), name).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    for row in c["hashes"].as_array().unwrap() {
        let v = &fixtures[row["definition"].as_str().unwrap()];
        let role = row["domain"].as_str().unwrap();
        assert_eq!(
            native::digest_v2(role, v).unwrap(),
            row["sha256"],
            "{}",
            row["definition"]
        );
        if let Ok(old) = digest(role, v) {
            assert_ne!(old, row["sha256"]);
        }
    }
    assert_eq!(
        native::digest_v2("invocation", &json!({})),
        Err("unsupported_version")
    );
    println!(
        "PASS: {} native definitions and {} fixed commitments",
        fixtures.len(),
        c["hashes"].as_array().unwrap().len()
    );
}
#[test]
fn native_negatives_and_strict_bytes() {
    let c = corpus();
    for row in c["negative"].as_array().unwrap() {
        let name = row["fixture"].as_str().unwrap();
        let mut v = c["fixtures"][name].clone();
        let path = row["path"].as_str().unwrap();
        let (parent, key) = path.rsplit_once('/').unwrap();
        v.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(key.into(), row["value"].clone());
        assert_eq!(
            Record::from_value(v, name).unwrap_err(),
            row["error"].as_str().unwrap(),
            "{}",
            row["id"]
        );
    }
    let value = &c["fixtures"]["principal"];
    let bytes = canonical(value).unwrap();
    let mut spaced = b" ".to_vec();
    spaced.extend(&bytes);
    assert_eq!(
        Record::decode(&spaced, "principal", true),
        Err("canonical_mismatch")
    );
    assert_eq!(
        Record::decode(&spaced, "principal", false)
            .unwrap()
            .original_bytes(),
        spaced
    );
    assert_eq!(
        Record::decode(
            br#"{"schema":"climax.principal/1","schema":"climax.principal/1"}"#,
            "principal",
            false
        ),
        Err("duplicate_key")
    );
}
#[test]
fn compatible_decoder_paths_preserve_original_bytes_and_deny_downcast() {
    let old: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let c = corpus();
    for (name, v) in c["fixtures"].as_object().unwrap() {
        if !v["schema"].is_string() {
            continue;
        }
        let raw = canonical(v).unwrap();
        match native::decode_versioned(&raw, name, true).unwrap() {
            VersionedRecord::Native(r) => assert_eq!(r.original_bytes(), raw),
            _ => panic!("native downcast: {name}"),
        }
        if let Some(old) = old["fixtures"].get(name)
            && old["schema"].is_string()
        {
            let bytes = canonical(old).unwrap();
            match native::decode_versioned(&bytes, name, true).unwrap() {
                VersionedRecord::Historical(r) => assert_eq!(r.original_bytes(), bytes),
                _ => panic!("rewritten historical {name}"),
            }
            assert!(
                schema::Record::decode(&raw, name, true).is_err(),
                "old path accepted native {name}"
            );
            assert!(
                Record::decode(&bytes, name, true).is_err(),
                "native path accepted old {name}"
            );
        }
    }
    let p = &c["fixtures"]["principal"];
    assert!(
        p.get("grant").is_none() && p.get("run_as").is_none() && p.get("entitlement").is_none()
    );
    assert_eq!(c["fixtures"]["policy-projection"]["access"], json!([]));
    assert_eq!(
        c["fixtures"]["policy-projection"]["entitlements"],
        json!([])
    );
}
#[test]
fn migration_vectors_lookup_before_decode_and_never_start() {
    let c = corpus();
    for row in c["retry_cases"].as_array().unwrap() {
        let a = &row["input"];
        let decoders: Vec<_> = a["decoders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let result = migration::oracle(
            &a["retry"],
            &unhex(a["request_hex"].as_str().unwrap()).unwrap(),
            a["links"].as_array().unwrap(),
            a["claims"].as_array().unwrap(),
            if a["fence"].is_null() {
                None
            } else {
                Some(&a["fence"])
            },
            &decoders,
            a["target_store"].as_str().unwrap(),
        );
        let actual = result.unwrap_or_else(|error| json!({"error":error}));
        assert_eq!(actual, row["expect"], "{}", row["id"]);
        if actual.get("result").is_some() {
            assert_eq!(actual["runnable"], false);
        }
    }
    println!(
        "PASS: {} migration vectors",
        c["retry_cases"].as_array().unwrap().len()
    );
}
#[test]
fn binding_domains_and_non_circular_plan_approval() {
    let c = corpus();
    let q = fixture(&c, "public-request");
    let p = fixture(&c, "plan");
    let a = fixture(&c, "online-authorization");
    native::bind_online(&a, &q, &p).unwrap();
    let mut plan = p.value().clone();
    plan["authority"]["entitlement"]["approval"] = json!("exact_plan");
    plan["authority"]["approval_evidence_ref"] = json!("approval-a");
    let plan = Record::from_value(plan, "plan").unwrap();
    let mut signed = a.value().clone();
    signed["entitlement"]["approval"] = json!("exact_plan");
    signed["approval"] = json!("exact_plan");
    signed["binding"] = json!({"kind":"plan","request_contract":"climax.public-request/2","request_digest":plan.value()["request_fingerprint"],"plan_contract":"climax.plan/2","plan_digest":native::digest_v2("plan",plan.value()).unwrap()});
    let signed = Record::from_value(signed, "online-authorization").unwrap();
    native::bind_online(&signed, &q, &plan).unwrap();
    let mut changed = plan.value().clone();
    changed["created_ms"] = json!(12345);
    let changed = Record::from_value(changed, "plan").unwrap();
    assert_eq!(
        native::bind_online(&signed, &q, &changed),
        Err("binding_mismatch")
    );
    let mut domains = std::collections::BTreeSet::new();
    for name in [
        "online-authorization",
        "identity-attestation",
        "policy-lease",
        "delegation",
        "m12-delegated-route",
        "m12-host-evidence",
    ] {
        assert!(domains.insert(native::signature_domain(name).unwrap()));
        let r = fixture(&c, name);
        let preimage = native::signature_preimage(r.original_bytes(), name).unwrap();
        assert!(preimage.ends_with(r.original_bytes()));
        let wrong = if name == "identity-attestation" {
            "online-authorization"
        } else {
            "identity-attestation"
        };
        assert!(native::signature_preimage(r.original_bytes(), wrong).is_err());
    }
}

#[test]
fn control_binds_original_owner_action_cursor_and_request_without_execution() {
    let c = corpus();
    let mut q = c["fixtures"]["ingress-control"].clone();
    q["action"] = json!("cancel");
    q["cursor"] = json!(0);
    let q = Record::from_value(q, "ingress-control").unwrap();
    let mut e = c["fixtures"]["online-authorization"].clone();
    e["action"] = json!("operation.cancel");
    e["actor"]["credential_ceiling"] = json!(["operation.cancel"]);
    e["entitlement"] = Value::Null;
    e["approval"] = json!("not_applicable");
    e["resource"] = json!({"kind":"operation","owner":q.value()["owner"]});
    e["binding"] = json!({"kind":"control","request_contract":"climax.ingress-control/2","request_digest":native::digest_v2("request",q.value()).unwrap(),"owner":q.value()["owner"],"request_id":q.value()["request_id"],"cursor":q.value()["cursor"]});
    let evidence = Record::from_value(e, "online-authorization").unwrap();
    native::bind_control(&evidence, &q).unwrap();
    for (field, value) in [
        ("action", json!("status")),
        ("cursor", json!(1)),
        ("request_id", json!("different")),
        ("owner", {
            let mut owner = q.value()["owner"].clone();
            owner["operation_id"] = json!("other-person-operation");
            owner
        }),
    ] {
        let mut changed = q.value().clone();
        changed[field] = value;
        assert_eq!(
            native::bind_control(
                &evidence,
                &Record::from_value(changed, "ingress-control").unwrap()
            ),
            Err("binding_mismatch"),
            "{field}"
        );
    }
    // A submit acknowledgement's type contains only the caller's request handle;
    // execute-only authentication does not require an operation.read permission.
    let mut plan = c["fixtures"]["plan"].clone();
    let mut auth = c["fixtures"]["online-authorization"].clone();
    plan["authority"]["actor"]["credential_ceiling"] = json!(["execution.submit"]);
    auth["actor"]["credential_ceiling"] = json!(["execution.submit"]);
    native::bind_online(
        &Record::from_value(auth, "online-authorization").unwrap(),
        &fixture(&c, "public-request"),
        &Record::from_value(plan, "plan").unwrap(),
    )
    .unwrap();
    fixture(&c, "acknowledgement");
}

#[test]
fn carrier_routing_preserves_nested_targets_and_historical_owners() {
    let c = corpus();
    for row in c["carrier_cases"].as_array().unwrap() {
        let name = row["fixture"].as_str().unwrap();
        let mut value = c["fixtures"][name].clone();
        for (path, replacement) in row["patch"].as_object().unwrap() {
            *value.pointer_mut(path).unwrap() = replacement.clone();
        }
        let bytes = canonical(&value).unwrap();
        let actual = Record::decode(&bytes, name, true);
        let dispatched = native::decode_versioned(&bytes, name, true);
        if let Some(error) = row["error"].as_str() {
            assert_eq!(actual.unwrap_err(), error, "{}", row["id"]);
            assert_eq!(dispatched.unwrap_err(), error, "{}", row["id"]);
        } else {
            assert_eq!(actual.unwrap().original_bytes(), bytes, "{}", row["id"]);
            assert!(matches!(dispatched.unwrap(), VersionedRecord::Native(_)));
        }
    }
}

#[test]
fn entitlement_union_versions_preserve_bytes_and_reject_unknown_or_malformed_records() {
    let c = corpus();
    let bounded = c["fixtures"]["execution-entitlement"].clone();
    let mut standing = bounded.clone();
    standing["schema"] = json!("climax.execution-entitlement/2");
    standing.as_object_mut().unwrap().remove("expires_ms");
    standing["validity"] = json!({"kind":"until_revoked"});
    for value in [bounded, standing] {
        let raw = canonical(&value).unwrap();
        assert!(matches!(
            native::decode_versioned(&raw, "execution-entitlement", true),
            Ok(VersionedRecord::Native(_))
        ));
        assert_eq!(
            climax_contracts::wire::decode(&raw, "execution-entitlement", true)
                .unwrap().original_bytes(), raw
        );
        for bad in ["unknown", "malformed"] {
            let mut v = value.clone();
            if bad == "unknown" {
                v["schema"] = json!("climax.execution-entitlement/99");
            } else {
                v["subject"]["authority_id"] = json!("invalid");
            }
            let bytes = canonical(&v).unwrap();
            assert!(native::decode_versioned(&bytes, "execution-entitlement", true).is_err());
            assert!(climax_contracts::wire::decode(&bytes, "execution-entitlement", true).is_err());
        }
    }
}

#[test]
fn native_only_plan_pi_absence_is_explicit_and_profile_bounded() {
    let c = corpus();
    for profile in [
        "climax-host-user-verity-v1",
        "climax-separated-workload-verity-v1",
    ] {
        let mut plan = c["fixtures"]["plan"].clone();
        plan["identity"]["profile"]["ref"] = json!(profile);
        plan["components"]["pi"] = Value::Null;
        plan["authority"]["max_clock_skew_ms"] = json!(0);
        assert!(Record::from_value(plan.clone(), "plan").is_ok());
        climax_contracts::authorization::check_native_plan(
            &plan, &plan["identity"], 200, true, true).unwrap();
        assert_eq!(
            climax_contracts::authorization::check_native_plan(
                &plan,
                &plan["identity"],
                200,
                false,
                true
            ),
            Err("stale_identity")
        );
        let mut wrong_identity = plan["identity"].clone();
        wrong_identity["principal"]["principal_id"] = json!("c".repeat(32));
        assert_eq!(
            climax_contracts::authorization::check_native_plan(
                &plan,
                &wrong_identity,
                200,
                true,
                true
            ),
            Err("stale_identity")
        );
        for role in ["broker", "supervisor"] {
            let mut bad = plan.clone();
            bad["components"][role] = Value::Null;
            assert!(Record::from_value(bad, "plan").is_err());
        }
        let mut missing = plan.clone();
        missing["components"].as_object_mut().unwrap().remove("pi");
        assert!(Record::from_value(missing, "plan").is_err());
        for malformed in [
            json!({}),
            json!(false),
            json!({"build_digest":"0".repeat(64)}),
        ] {
            let mut bad = plan.clone();
            bad["components"]["pi"] = malformed;
            assert!(Record::from_value(bad, "plan").is_err());
        }
        plan["identity"]["profile"]["ref"] = json!("undeclared-native-profile");
        assert!(Record::from_value(plan, "plan").is_err());
    }
    let old: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let mut selected_pi = old["fixtures"]["plan"].clone();
    assert!(schema::Record::from_value(selected_pi.clone(), "plan").is_ok());
    selected_pi["identity"]["profile"]["ref"] = json!("climax-host-user-verity-v1");
    selected_pi["components"]["pi"] = Value::Null;
    assert!(schema::Record::from_value(selected_pi, "plan").is_err());
}

#[test]
fn optional_delivery_ack_preserves_closed_status_and_collection_contracts() {
    let c = corpus();
    let mut request = c["fixtures"]["ingress-control"].clone();
    request["action"] = json!("status");
    request["cursor"] = json!(0);
    let status = Record::from_value(request.clone(), "ingress-control").unwrap();
    assert!(status.value().get("delivery_ack").is_none());

    request["action"] = json!("collect");
    let collection = Record::from_value(request.clone(), "ingress-control").unwrap();
    request["delivery_ack"] = json!("a".repeat(64));
    let acknowledged = Record::from_value(request.clone(), "ingress-control").unwrap();
    assert_ne!(native::digest_v2("request", collection.value()).unwrap(),
        native::digest_v2("request", acknowledged.value()).unwrap());

    request["extra"] = json!(true);
    assert!(Record::from_value(request.clone(), "ingress-control").is_err());
    request.as_object_mut().unwrap().remove("extra");
    request.as_object_mut().unwrap().remove("owner");
    assert!(Record::from_value(request, "ingress-control").is_err());
}
