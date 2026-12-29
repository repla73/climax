use super::*;
use crate::control::{public_views::View, service::Request};

#[test]
fn public_inspection_projects_exact_fields_and_keeps_protected_consumers() {
    let mut f = Fixture::new();
    let key = fixture_key();
    let r = registration(&mut f, &key);
    f.act(Mutation::RegisterHost { registration: r }).unwrap();
    // Simulate future internal enrollment fields, including a nested target
    // addition. Neither may silently become part of the public contract.
    let host = f.c.store.state.hosts.get_mut("host-a").unwrap();
    host.registration.enrollment["future_internal"] = json!({"sentinel":"internal-enrollment"});
    host.registration.enrollment["target"]["future_internal"] = json!({"sentinel":"internal-target"});
    let actor = f.c.local_actor(&peer()).unwrap();
    let current = authenticate(&f.c.store.state, &actor, clock()).unwrap();
    let before = f.c.store.state.clone();
    let installation = f.c.inspect_public(&current, View::Installation, None).unwrap();
    let i = &before.installation;
    assert_eq!(installation, json!({"schema":"climax.public-installation/1",
        "authority_id":i.authority_id,"authority_generation":i.authority_generation,"control_revision":i.control_revision,
        "initialized":i.initialized,"maintenance":i.maintenance,"issuer_fenced":i.issuer_fenced,
        "mode":i.mode,"offline_window_ms":i.offline_window_ms,"semantics":i.semantics}));
    let hosts = f.c.inspect_public(&current, View::Hosts, None).unwrap();
    assert_eq!(hosts, json!({"revision":i.control_revision,"next":null,"items":[{"id":"host-a","value":{
        "schema":"climax.public-host/1","target":{"host_ref":"host-a","host_generation":"1","broker_ref":"broker-a","broker_generation":"1"},
        "supported_modes":["online"],"revoked":false,"last_application_observed_ms":null,
        "accepted_generation":null,"applied_revision":null,"applied_digest":null,"last_evidence_expiry_ms":null,"policy_lease_retained":null}}]}));
    let raw = released::call(&mut f, false, Value::Null,
        json!({"command":"inspect","view":"hosts","principal":null,"after":null}));
    assert_eq!(raw["ok"]["items"][0]["value"]["registration"], json!(before.hosts["host-a"].registration));
    let raw_installation = released::call(&mut f, false, Value::Null,
        json!({"command":"inspect","view":"installation","principal":null,"after":null}));
    assert_eq!(raw_installation["ok"], json!(i));
    assert_eq!(f.c.store.state, before);
}

#[test]
fn public_inspection_keeps_distinct_read_permissions_and_credential_ceiling() {
    let mut f = Fixture::new();
    let actor = f.c.local_actor(&peer()).unwrap();
    let mut current = authenticate(&f.c.store.state, &actor, clock()).unwrap();
    current.ceiling = BTreeSet::from(["hosts.enroll".into()]);
    assert!(f.c.inspect_public(&current, View::Hosts, None).is_ok());
    assert_eq!(f.c.inspect_public(&current, View::Installation, None), Err("permission_denied"));
    current.ceiling = BTreeSet::from(["policy.manage".into()]);
    assert!(f.c.inspect_public(&current, View::Installation, None).is_ok());
    assert_eq!(f.c.inspect_public(&current, View::Hosts, None), Err("permission_denied"));
    assert_eq!(f.c.inspect_public(&current, View::Installation, Some("cursor")), Err("schema_invalid"));
    current.principal = f.user("No management grants");
    current.ceiling = ACTIONS.iter().map(|a| a.to_string()).collect();
    for view in [View::Installation, View::Hosts] {
        assert_eq!(f.c.inspect_public(&current, view, None), Err("permission_denied"));
    }
}

#[test]
fn public_hosts_keep_bounded_stable_pagination() {
    let mut f = Fixture::new();
    let r = registration(&mut f, &fixture_key());
    f.act(Mutation::RegisterHost { registration: r }).unwrap();
    let template = f.c.store.state.hosts.remove("host-a").unwrap();
    for n in 0..18 {
        let id = format!("host-{n:02}");
        let mut h = template.clone();
        h.registration.enrollment["target"]["host_ref"] = json!(id);
        f.c.store.state.hosts.insert(id, h);
    }
    let actor = f.c.local_actor(&peer()).unwrap();
    let current = authenticate(&f.c.store.state, &actor, clock()).unwrap();
    let before = f.c.store.state.clone();
    let first = f.c.inspect_public(&current, View::Hosts, None).unwrap();
    assert_eq!(first["items"].as_array().unwrap().len(), 16);
    assert_eq!(first["next"], "host-15");
    let last = f.c.inspect_public(&current, View::Hosts, first["next"].as_str()).unwrap();
    assert_eq!(last["items"].as_array().unwrap().len(), 2);
    assert_eq!(last["items"][0]["id"], "host-16");
    assert!(last["next"].is_null());
    assert_eq!(first["revision"], last["revision"]);
    assert_eq!(f.c.store.state, before);
}

#[test]
fn application_uses_public_inspection_and_cannot_select_raw_records_or_actor() {
    let mut f = Fixture::new();
    let r = released::install(&mut f);
    let owner = f.owner.clone();
    assert!(released::link(&mut f, &r, &owner, "owner").get("ok").is_some());
    let session = released::login(&mut f, &r, "owner", "public-view");
    for view in ["installation", "hosts"] {
        let body = json!({"command":"inspect_public","view":view,"after":null});
        assert!(released::call(&mut f, true, session.clone(), body.clone()).get("ok").is_some());
        assert_eq!(released::call(&mut f, true, Value::Null, body)["error"], "authentication");
        assert_eq!(released::call(&mut f, true, session.clone(),
            json!({"command":"inspect","view":view,"principal":null,"after":null}))["error"], "local_operator_required");
    }
    let expected = f.revision();
    let mutation = json!({"operation":"create_principal","kind":"human","display_name":"Application managed principal"});
    let committed = released::call(&mut f, true, session.clone(),
        json!({"command":"manage","request_id":"app-write","expected_revision":expected,"mutation":mutation}));
    assert!(committed.get("ok").is_some(), "{committed}");
    let lookup = json!({"command":"own_management_receipt","request_id":"app-write",
        "expected_revision":expected,"change_digest":committed["ok"]["change_digest"]});
    let before = f.c.store.state.clone();
    assert_eq!(released::call(&mut f, true, session.clone(), lookup)["ok"]["result"], committed["ok"]);
    assert_eq!(f.c.store.state, before);
    for body in [json!({"command":"inspect_public","view":"configuration","after":null}),
        json!({"command":"inspect_public","view":"installation","after":null,"principal":owner}),
        json!({"command":"own_management_receipt","request_id":"request","expected_revision":0,"change_digest":"a".repeat(64),"actor":owner})] {
        assert!(serde_json::from_value::<Request>(json!({"schema":"climax.control-service/1","session":session,"body":body})).is_err());
    }
}
