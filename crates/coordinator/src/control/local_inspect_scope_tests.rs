use super::*;
use crate::control::service::{self, Command as ServiceCommand, Lane, Request, SessionCredential};

fn request(view: &str, principal: Option<&str>, after: Option<&str>) -> Request {
    Request {
        schema: "climax.control-service/1".into(),
        correlation_id: None,
        session: None,
        body: ServiceCommand::Inspect {
            view: view.into(), principal: principal.map(str::to_owned), after: after.map(str::to_owned),
        },
    }
}

fn query(f: &mut Fixture, view: &str, principal: Option<&str>, after: Option<&str>) -> Result<Value> {
    f.c.dispatch(&peer(), Lane::Local, request(view, principal, after), clock())
}

// The original dispatch's three entry boundaries, without invoking the new route.
fn original_local_admission(c: &mut ControlAuthority) -> Result<Actor> {
    c.time(clock())?;
    c.local(&peer())?;
    let actor = c.local_actor(&peer())?;
    authenticate(&c.store.state, &actor, clock())?;
    Ok(actor)
}

fn expected_page(s: &State, view: &str, principal: &str, after: Option<&str>) -> Value {
    let rows: Vec<(String, Value)> = match view {
        "principals" => s.members.iter().map(|(id, m)|
            (id.clone(), json!({"principal":m.principal,"membership":m.membership}))).collect(),
        "links" => s.links.iter().map(|(id, l)| (id.clone(), json!({"id":id,"subject":l["subject"],
            "generation":l["generation"],"status":l["status"],"profile_ids":l["profile_ids"]}))).collect(),
        "providers" => s.profiles.iter().map(|(id, p)| (id.clone(), json!(p))).collect(),
        "entitlements" => s.entitlements.iter().map(|(id, e)| (id.clone(), json!(e))).collect(),
        "groups" => s.groups.iter().map(|(id, g)| (id.clone(), crate::control::groups::view(g))).collect(),
        "access" => s.access.iter().filter(|(_, b)| b["subject"] == s.subject(principal))
            .map(|(id, b)| (id.clone(), json!({"binding":b,"revoked":s.revoked_access.contains(id),
                "requires_revalidation":s.revalidation_required.contains(id)}))).collect(),
        "hosts" => { assert!(s.hosts.is_empty()); Vec::new() },
        _ => panic!("unexpected fixture view"),
    };
    service::page(rows.iter().map(|(id, value)| (id.as_str(), value.clone())), after,
        s.installation.control_revision).unwrap()
}

#[test]
fn catalog_views_keep_exact_projection_and_reduce_three_full_fences_to_two() {
    let mut f = Fixture::new().admitted();
    // Exercise an actual continuation page, not just an empty/single-row catalog.
    for n in 0..17 { f.user(&format!("Reader {n}")); }
    let before = f.c.store.observation_work();
    let actor = original_local_admission(&mut f.c).unwrap();
    assert_eq!(f.c.store.observation_work().0 - before.0, 3);
    let current = authenticate(&f.c.store.state, &actor, clock()).unwrap();
    let expected_actor = service::current_principal(&f.c.store.state, &current).unwrap();
    let expected_config = json!({"revision":f.revision(),"configuration":null});
    let state = f.c.store.state.clone();
    let writes = f.c.store.observations();
    for (view, expected) in [("configuration", expected_config), ("current_principal", expected_actor)] {
        let before = f.c.store.observation_work();
        assert_eq!(query(&mut f, view, None, None).unwrap(), expected);
        let after = f.c.store.observation_work();
        assert_eq!(after.0 - before.0, 2, "{view}");
        assert_eq!(after.1, before.1, "must not substitute an observation fence");
    }
    let owner = f.owner.clone();
    for view in ["principals", "links", "hosts", "providers", "entitlements", "groups", "access"] {
        let mut after: Option<String> = None;
        loop {
            let expected = expected_page(&state, view, &owner, after.as_deref());
            let before = f.c.store.observation_work();
            let actual = query(&mut f, view, (view == "access").then_some(owner.as_str()), after.as_deref()).unwrap();
            assert_eq!(canonical(&actual).unwrap(), canonical(&expected).unwrap(), "{view}");
            assert_eq!(f.c.store.observation_work().0 - before.0, 2, "{view}");
            after = actual["next"].as_str().map(str::to_owned);
            if after.is_none() { break; }
        }
    }
    assert_eq!(f.c.store.state, state);
    assert_eq!(f.c.store.observations(), writes, "quiet inspection must not persist");
}

#[test]
fn complete_frame_keeps_exact_bytes_correlation_and_fresh_clock() {
    let mut f = Fixture::new().admitted();
    let mut q = request("configuration", None, None);
    q.correlation_id = Some("inspect-frame".into());
    let mut bytes = canonical(&serde_json::to_value(q).unwrap()).unwrap();
    let expected = canonical(&json!({"correlation_id":"inspect-frame", "ok":{
        "revision":f.revision(),"configuration":null}})).unwrap();
    let before = f.c.store.observation_work();
    let mut sampled = 0;
    let actual = service::dispatch_frame_with_clock(&mut f.c, &peer(), Lane::Local, &mut bytes, || {
        sampled += 1; Ok(clock())
    }).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(sampled, 1);
    assert!(bytes.iter().all(|byte| *byte == 0));
    assert_eq!(f.c.store.observation_work().0 - before.0, 2);
}

fn custody_path(f: &Fixture, kind: &str) -> PathBuf {
    let gate = f.activation.as_ref().unwrap();
    match kind {
        "activation" => gate.path.clone(),
        "retained" => gate.root.join("releases").join(gate.value["fallback"].as_str().unwrap()).join("fixture.txt"),
        "ancestor" => gate.root.join("releases"),
        "floor" => f.root.join("protected/FLOOR"),
        "lock" => f.root.join("protected/writer.lock"),
        "database" => f.root.join("db/coordinator.sqlite3"),
        _ => panic!("unexpected custody fixture"),
    }
}

fn change_custody(path: &Path, kind: &str) {
    match kind {
        "ancestor" => fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap(),
        "lock" | "database" => {
            let old = path.with_extension("detached");
            fs::rename(path, &old).unwrap();
            fs::copy(&old, path).unwrap();
        }
        _ => {
            let mut bytes = fs::read(path).unwrap(); bytes.push(b' ');
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(path, bytes).unwrap();
        }
    }
}

#[test]
fn entry_custody_failure_precedes_header_peer_and_projection() {
    for kind in ["activation", "retained", "ancestor", "floor", "lock", "database"] {
        let mut f = Fixture::new().admitted();
        change_custody(&custody_path(&f, kind), kind);
        let expected = f.c.store.healthy().unwrap_err();
        let before = f.c.store.observation_work();
        let result = f.c.with_local_inspection(&LocalPeer { uid: peer().uid + 1 }, clock(),
            || panic!("header must not run after failed entry"),
            |_, _, _| -> Result<Value> { panic!("projection must not run after failed entry") });
        assert_eq!(result, Err(expected), "{kind}");
        assert_eq!(f.c.store.observation_work().0 - before.0, 1, "{kind}");
    }
}

#[test]
fn final_full_fence_suppresses_success_after_every_custody_change() {
    for kind in ["activation", "retained", "ancestor", "floor", "lock", "database"] {
        let mut f = Fixture::new().admitted();
        let path = custody_path(&f, kind);
        let before = f.c.store.observation_work();
        let mut projected = false;
        let result = f.c.with_local_inspection(&peer(), clock(), || Ok(()), |_, _, _| {
            projected = true;
            change_custody(&path, kind);
            Ok(json!({"must_not_escape":true}))
        });
        assert!(projected);
        assert_eq!(f.c.store.observation_work().0 - before.0, 2, "{kind}");
        assert_eq!(result, Err(f.c.store.healthy().unwrap_err()), "{kind}");
    }
}

#[test]
fn projection_failure_preserves_its_error_without_a_success_fence() {
    let mut f = Fixture::new().admitted();
    let path = custody_path(&f, "retained");
    let before = f.c.store.observation_work();
    let result = f.c.with_local_inspection(&peer(), clock(), || Ok(()), |_, _, _| -> Result<Value> {
        change_custody(&path, "retained");
        Err("permission_denied")
    });
    assert_eq!(result, Err("permission_denied"));
    assert_eq!(f.c.store.observation_work().0 - before.0, 1);
}

#[test]
fn original_time_correlation_schema_peer_and_actor_error_order_is_preserved() {
    let mut f = Fixture::new().admitted();
    let wrong = LocalPeer { uid: peer().uid + 1 };
    let invalid = || {
        let mut q = request("unknown", None, None);
        q.schema = "unsupported".into(); q.correlation_id = Some(String::new()); q
    };
    assert_eq!(f.c.dispatch(&wrong, Lane::Local, invalid(), Time { now_ms: 1, uncertainty_ms: 0 }), Err("untrusted_time"));
    assert_eq!(f.c.dispatch(&wrong, Lane::Local, invalid(), clock()), Err(scalar("", "id").unwrap_err()));
    let mut q = invalid(); q.correlation_id = None;
    assert_eq!(f.c.dispatch(&wrong, Lane::Local, q, clock()), Err("unsupported_version"));
    assert_eq!(f.c.dispatch(&wrong, Lane::Local, request("unknown", None, None), clock()), Err("authentication"));
    f.c.store.state.installation.maintenance = true;
    assert_eq!(query(&mut f, "unknown", None, None), Err("maintenance"));
    f.c.store.state.installation.maintenance = false;
    f.c.store.state.members.get_mut(&f.owner).unwrap().membership["status"] = json!("suspended");
    assert_eq!(query(&mut f, "unknown", None, None), Err("not_admitted"));
}

#[test]
fn projection_errors_and_view_specific_permissions_remain_fresh() {
    let mut f = Fixture::new().admitted();
    for (view, principal, error) in [("unknown", None, "schema_invalid"), ("access", None, "schema_invalid"),
        ("connection_configuration", None, "authentication"), ("application", None, "schema_invalid"),
        ("application", Some("absent-host"), "unknown_host")] {
        assert_eq!(query(&mut f, view, principal, None), Err(error), "{view}");
    }
    // Simulate a newly selected policy without grants. Peer identity alone must
    // never replace the existing per-view native action checks.
    f.c.store.state.access.clear();
    for view in ["configuration", "principals", "links", "hosts", "providers", "entitlements", "groups"] {
        assert_eq!(query(&mut f, view, None, None), Err("permission_denied"), "{view}");
    }
    assert_eq!(query(&mut f, "access", Some("another-principal"), None), Err("permission_denied"));
}

#[test]
fn each_call_reauthenticates_and_unrelated_commands_lanes_and_sessions_stay_generic() {
    let mut f = Fixture::new().admitted();
    for _ in 0..2 {
        let before = f.c.store.observation_work();
        query(&mut f, "configuration", None, None).unwrap();
        assert_eq!(f.c.store.observation_work().0 - before.0, 2);
    }
    let before = f.c.store.observation_work();
    let mut q = request("configuration", None, None); q.body = ServiceCommand::CheckSession;
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, q, clock()).unwrap(), json!({"revision":f.revision()}));
    assert_eq!(f.c.store.observation_work().0 - before.0, 3);
    let before = f.c.store.observation_work();
    let mut q = request("configuration", None, None); q.body = ServiceCommand::Status;
    let expected = json!({"installation":f.c.store.state.installation,"revision":f.revision()});
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, q, clock()).unwrap(), expected);
    assert_eq!(f.c.store.observation_work().0 - before.0, 2);
    let before = f.c.store.observation_work();
    assert_eq!(f.c.dispatch(&peer(), Lane::Application { uid: peer().uid, application: "app" },
        request("configuration", None, None), clock()), Err("authentication"));
    assert_eq!(f.c.store.observation_work().0 - before.0, 1);
    let before = f.c.store.observation_work();
    let mut q = request("configuration", None, None);
    q.session = Some(SessionCredential { handle: "00".repeat(32), application: "app".into(),
        application_session: "session".into(), generation: 1 });
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, q, clock()), Err("authentication"));
    assert_eq!(f.c.store.observation_work().0 - before.0, 2);
    // A previous success grants no reusable actor or admission to the next call.
    for link in f.c.store.state.links.values_mut() { link["status"] = json!("revoked"); }
    assert_eq!(query(&mut f, "configuration", None, None), Err("authentication"));
}

#[test]
fn arbitrary_inspect_views_keep_their_nested_full_checks() {
    let mut f = Fixture::new().admitted();
    let expected = json!(f.c.store.state.installation);
    let before = f.c.store.observation_work();
    assert_eq!(query(&mut f, "installation", None, None).unwrap(), expected);
    assert_eq!(f.c.store.observation_work().0 - before.0, 3,
        "installation retains its additional time()/full fence");
}

#[test]
fn management_and_recovery_keep_their_original_full_admission_paths() {
    let mut f = Fixture::new().admitted();
    let before = f.c.store.observation_work(); let writes = f.c.store.observations();
    let revision = f.revision();
    let q: Request = serde_json::from_value(json!({"schema":"climax.control-service/1","session":null,
        "body":{"command":"manage","request_id":"scope-write","expected_revision":revision,
            "mutation":{"operation":"create_principal","kind":"human","display_name":"Created"}}})).unwrap();
    let result = f.c.dispatch(&peer(), Lane::Local, q, clock()).unwrap();
    assert_eq!(result["request_id"], "scope-write");
    assert_eq!(f.revision(), revision + 1);
    assert_eq!(f.c.store.observations().0, writes.0 + 1);
    assert!(f.c.store.observation_work().0 - before.0 > 3);
    let before = f.c.store.observation_work(); let state = f.c.store.state.clone();
    let q: Request = serde_json::from_value(json!({"schema":"climax.control-service/1","session":null,
        "body":{"command":"begin_recovery","request_id":"scope-recovery","expected_revision":f.revision(),
            "old":"00".repeat(32),"replacement":"11".repeat(32),"reason":"Invalid recovery fixture",
            "fence_digest":"a".repeat(64)}})).unwrap();
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, q, clock()), Err("authentication"));
    assert_eq!(f.c.store.observation_work().0 - before.0, 4);
    assert_eq!(f.c.store.state, state);
}

#[test]
fn scope_keeps_actor_binding_original_time_validation_and_normalized_ipc_time() {
    let mut f = Fixture::new().admitted();
    let expected_authority = f.c.store.state.installation.authority_id.clone();
    let generation = f.c.store.state.recovery_generation;
    let before = f.c.store.observation_work();
    f.c.with_local_inspection(&peer(), Time { now_ms: 10_001, uncertainty_ms: 1 }, || Ok(()), |_, actor, time| {
        assert_eq!(time.now_ms, 10_001); assert_eq!(time.uncertainty_ms, 0);
        let Authentication::Local { uid, authority, credential_generation } = &actor.authentication else { panic!("local actor") };
        assert_eq!(*uid, peer().uid); assert_eq!(authority, &expected_authority); assert_eq!(*credential_generation, generation);
        Ok(())
    }).unwrap();
    assert_eq!(f.c.store.observation_work().0 - before.0, 2);
    assert_eq!(f.c.with_local_inspection(&peer(), Time { now_ms: 70_001, uncertainty_ms: 60_001 },
        || Ok(()), |_, _, _| Ok(())), Err("untrusted_time"));
}

#[test]
fn finite_local_expiry_keeps_real_commit_and_quiet_reads_stay_write_free_afterward() {
    let mut f = Fixture::new();
    f.act(Mutation::ApplicationGeneration { application: "scope-app".into(), generation: 1 }).unwrap();
    let mut binding = f.binding("scope-access", &f.owner, &["identity.self", "inventory.read"], &[]);
    binding["resource"] = json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    f.act(Mutation::AssignAccess { binding }).unwrap();
    f.act(Mutation::AdmitLocalApplication { admission: LocalAdmissionRequest {
        id: "scope-admission".into(), application: "scope-app".into(), application_generation: 1,
        peer_uid: peer().uid + 1, principal: f.owner.clone(), access_binding: "scope-access".into(),
        expires_ms: Some(20_000), validity: None, max_session_ms: 1_000, owner_connection: None,
    }}).unwrap();
    let mut f = f.admitted();
    let revision = f.revision(); let before = f.c.store.observations(); let floor = f.c.floor();
    let time = Time { now_ms: 20_001, uncertainty_ms: 0 };
    let expected = json!({"revision":revision,"configuration":null});
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, request("configuration", None, None), time).unwrap(), expected);
    assert_eq!(f.c.store.state.last_now_ms, time.now_ms);
    assert_eq!(f.c.store.observations().0, before.0 + 1);
    assert_eq!(f.c.floor().sequence, floor.sequence + 1);
    let writes = f.c.store.observations(); let before = f.c.store.observation_work();
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, request("configuration", None, None), time).unwrap(), expected);
    assert_eq!(f.c.store.observations(), writes);
    assert_eq!(f.c.store.observation_work().0 - before.0, 2);
    let mut f = f.reopen();
    assert_eq!(f.c.store.state.last_now_ms, time.now_ms);
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, request("configuration", None, None), clock()), Err("untrusted_time"));
}
