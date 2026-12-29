use super::*;
use crate::control::service::{Command as ServiceCommand, Lane, Request};
fn admitted() -> Fixture {
    let mut f = Fixture::new();
    f.act(Mutation::ApplicationGeneration {
        application: "direct-local".into(),
        generation: 1,
    })
    .unwrap();
    let mut binding = f.binding(
        "local-read",
        &f.owner,
        &["identity.self", "inventory.read"],
        &[],
    );
    binding["resource"] = json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    f.act(Mutation::AssignAccess { binding }).unwrap();
    let admission = LocalAdmissionRequest {
        id: "admission-1".into(),
        application: "direct-local".into(),
        application_generation: 1,
        peer_uid: peer().uid + 1,
        principal: f.owner.clone(),
        access_binding: "local-read".into(),
        expires_ms: Some(100_000),
        validity: None,
        max_session_ms: 30_000,
        owner_connection: None,
    };
    f.act(Mutation::AdmitLocalApplication { admission })
        .unwrap();
    f
}
fn request(f: &Fixture) -> SessionRequest {
    SessionRequest {
        request_id: "local-issue".into(),
        expected_revision: f.revision(),
        application: "direct-local".into(),
        application_session: "presentation-1".into(),
        session_generation: 1,
        frontend_expires_ms: 90_000,
    }
}
fn backend() -> LocalPeer {
    LocalPeer {
        uid: peer().uid + 1,
    }
}
fn issue(f: &mut Fixture) -> Secret {
    f.c.issue_local_session(&backend(), 1, request(f), clock())
        .unwrap()
        .1
        .unwrap()
}
fn actor(f: &mut Fixture, handle: &Secret) -> Result<Actor> {
    f.c.session_actor(handle, "direct-local", "presentation-1", 1, clock())
}
fn own_receipt_request(handle: &Secret, body: Value) -> Request {
    serde_json::from_value(json!({"schema":"climax.control-service/1",
        "session":{"handle":climax_contracts::canonical::hex(handle.expose()),"application":"direct-local",
            "application_session":"presentation-1","generation":1},"body":body})).unwrap()
}
fn own_receipt_query(f: &mut Fixture, handle: &Secret, body: Value) -> Result<Value> {
    f.c.dispatch(&backend(), Lane::Application {uid:backend().uid, application:"direct-local"},
        own_receipt_request(handle, body), clock())
}
fn own_receipt_body(receipt: &ManagementResult) -> Value {
    json!({"command":"own_management_receipt","request_id":receipt.request_id,
        "expected_revision":receipt.expected_revision,"change_digest":receipt.change_digest})
}

#[test]
fn own_receipt_is_authenticated_read_only_correlated_and_survives_reopen() {
    let mut f = admitted();
    let handle = issue(&mut f);
    let receipt = f.c.store.state.results[&State::result_key(&f.owner,"local-issue")].clone();
    let body = own_receipt_body(&receipt);
    let before = f.c.store.state.clone();
    let found = own_receipt_query(&mut f, &handle, body.clone()).unwrap();
    assert_eq!(found, json!({"schema":"climax.own-management-receipt/1","revision":before.installation.control_revision,
        "request_id":receipt.request_id,"expected_revision":receipt.expected_revision,"change_digest":receipt.change_digest,
        "result":receipt}));
    assert_eq!(own_receipt_query(&mut f, &handle, body.clone()).unwrap(), found);
    assert_eq!(f.c.store.state, before);
    // The original protected command remains local-only. The new command does
    // not grant the session any management action or alter its finite admission.
    assert_eq!(own_receipt_query(&mut f, &handle,
        json!({"command":"management_receipt","request_id":"local-issue"})), Err("local_operator_required"));
    assert_eq!(f.c.store.state, before);
    let mut f = f.reopen();
    assert_eq!(own_receipt_query(&mut f, &handle, body).unwrap(), found);
    assert_eq!(f.c.store.state, before);
}

#[test]
fn own_receipt_never_searches_other_principals_or_treats_absence_as_noncommit() {
    let mut f = admitted();
    let other = f.user("Another principal");
    let handle = issue(&mut f);
    let mut receipt = f.c.store.state.results[&State::result_key(&f.owner,"local-issue")].clone();
    receipt.actor = other.clone();
    receipt.request_id = "other-only".into();
    f.c.store.state.results.insert(State::result_key(&other,&receipt.request_id), receipt.clone());
    let before = f.c.store.state.clone();
    let found = own_receipt_query(&mut f, &handle, own_receipt_body(&receipt)).unwrap();
    assert!(found["result"].is_null());
    assert_eq!(found["request_id"], "other-only");
    // Missing receipts remain an observation, even when other writes advanced
    // the revision. No revision conflict or definitive non-commit is fabricated.
    let missing = json!({"command":"own_management_receipt","request_id":"not-observed",
        "expected_revision":0,"change_digest":"a".repeat(64)});
    let first = own_receipt_query(&mut f, &handle, missing.clone()).unwrap();
    assert!(first["result"].is_null());
    assert_eq!(first["expected_revision"], 0);
    assert_eq!(f.c.store.state, before);
    let mut late = receipt;
    late.actor = f.owner.clone();
    late.request_id = "not-observed".into();
    late.expected_revision = 0;
    late.change_digest = "a".repeat(64);
    f.c.store.state.results.insert(State::result_key(&f.owner,&late.request_id), late.clone());
    assert_eq!(own_receipt_query(&mut f, &handle, missing).unwrap()["result"], json!(late));
}

#[test]
fn own_receipt_rejects_changed_identity_and_malformed_tuple() {
    let mut f = admitted();
    let handle = issue(&mut f);
    let receipt = f.c.store.state.results[&State::result_key(&f.owner,"local-issue")].clone();
    let body = own_receipt_body(&receipt);
    let before = f.c.store.state.clone();
    for (field, value, code) in [
        ("expected_revision",json!(receipt.expected_revision+1),"request_conflict"),
        ("change_digest",json!("f".repeat(64)),"request_conflict"),
        ("change_digest",json!("not-a-digest"),"schema_invalid"),
        ("request_id",json!("bad id"),"schema_invalid"),
        ("expected_revision",json!(9_007_199_254_740_992u64),"schema_invalid"),
    ] {
        let mut changed = body.clone(); changed[field] = value;
        assert_eq!(own_receipt_query(&mut f, &handle, changed), Err(code), "{field}");
    }
    assert_eq!(f.c.store.state, before);
}

#[test]
fn own_receipt_preserves_peer_application_generation_admission_and_revocation_checks() {
    let mut f = admitted();
    let handle = issue(&mut f);
    let receipt = f.c.store.state.results[&State::result_key(&f.owner,"local-issue")].clone();
    let body = own_receipt_body(&receipt);
    let before = f.c.store.state.clone();
    assert!(f.c.dispatch(&peer(), Lane::Application {uid:backend().uid,application:"direct-local"},
        own_receipt_request(&handle,body.clone()),clock()).is_err());
    assert!(f.c.dispatch(&backend(), Lane::Application {uid:backend().uid,application:"other-app"},
        own_receipt_request(&handle,body.clone()),clock()).is_err());
    let mut wrong = own_receipt_request(&handle,body.clone());
    wrong.session.as_mut().unwrap().generation = 2;
    assert!(f.c.dispatch(&backend(), Lane::Application {uid:backend().uid,application:"direct-local"},wrong,clock()).is_err());
    let mut missing = own_receipt_request(&handle,body.clone()); missing.session = None;
    assert!(f.c.dispatch(&backend(), Lane::Application {uid:backend().uid,application:"direct-local"},missing,clock()).is_err());
    assert_eq!(f.c.store.state, before);
    // Revoked/self-disabled credentials must authenticate again or use protected
    // recovery. A retained receipt is never a route around current admission.
    let verifier = handle.verifier("session",&before.installation.authority_id);
    let revision = f.revision();
    for variant in 0..6 {
        f.c.store.state = before.clone();
        match variant {
            0 => f.c.store.state.sessions.get_mut(&verifier).unwrap().revocation_revision = Some(revision),
            1 => f.c.store.state.local_admissions.get_mut("admission-1").unwrap().revocation_revision = Some(revision),
            2 => { f.c.store.state.applications.insert("direct-local".into(),2); },
            3 => f.c.store.state.members.get_mut(&f.owner).unwrap().principal["status"] = json!("suspended"),
            4 => f.c.store.state.members.get_mut(&f.owner).unwrap().membership["status"] = json!("suspended"),
            _ => f.c.store.state.installation.issuer_fenced = true,
        }
        let disabled = f.c.store.state.clone();
        assert!(own_receipt_query(&mut f, &handle, body.clone()).is_err(), "{variant}");
        assert_eq!(f.c.store.state, disabled);
    }
    f.c.store.state = before;
    assert!(f.c.dispatch(&backend(), Lane::Application {uid:backend().uid,application:"direct-local"},
        own_receipt_request(&handle,body),Time{now_ms:40_000,uncertainty_ms:0}).is_err());
}
#[test]
fn local_admission_readiness_is_public_finite_and_does_not_issue_a_session() {
    let mut f=admitted();let revision=f.revision();
    let query=||Request{schema:"climax.control-service/1".into(),session:None,correlation_id:None,
        body:ServiceCommand::LocalAdmissionStatus{application_generation:1}};
    let value=f.c.dispatch(&backend(),Lane::Application{uid:backend().uid,application:"direct-local"},query(),clock()).unwrap();
    assert_eq!(value["principal_id"],f.owner);assert_eq!(value["actions"],json!(["identity.self","inventory.read"]));
    assert_eq!(value["admission_expires_ms"],100_000);assert_eq!(value["max_session_ms"],30_000);
    assert_eq!(value["resource"]["host_ref"],"host-a");assert!(value.get("handle").is_none());
    assert!(f.c.store.state.sessions.is_empty());assert_eq!(revision,f.revision());
    assert_eq!(value,f.c.dispatch(&backend(),Lane::Application{uid:backend().uid,application:"direct-local"},query(),clock()).unwrap());
    assert!(f.c.dispatch(&peer(),Lane::Local,query(),clock()).is_err());
    assert!(f.c.dispatch(&peer(),Lane::Application{uid:backend().uid,application:"direct-local"},query(),clock()).is_err());
    assert!(f.c.dispatch(&backend(),Lane::Application{uid:backend().uid,application:"another"},query(),clock()).is_err());
    let wrong=Request{schema:"climax.control-service/1".into(),session:None,correlation_id:None,body:ServiceCommand::LocalAdmissionStatus{application_generation:2}};
    assert!(f.c.dispatch(&backend(),Lane::Application{uid:backend().uid,application:"direct-local"},wrong,clock()).is_err());
    let expired=Time{now_ms:100_000,uncertainty_ms:0};
    let mut reopened=admitted().reopen();
    assert!(reopened.c.dispatch(&backend(),Lane::Application{uid:backend().uid,application:"direct-local"},query(),expired).is_err());
    f.act(Mutation::RevokeLocalApplication{admission:"admission-1".into()}).unwrap();
    assert!(f.c.dispatch(&backend(),Lane::Application{uid:backend().uid,application:"direct-local"},query(),clock()).is_err());
}
#[test]
fn local_admission_is_finite_native_projection_and_never_operator_authority() {
    let mut f = admitted();
    let original = f.c.store.state.links.clone();
    let q = request(&f);
    let h =
        f.c.issue_local_session(&backend(), 1, q.clone(), clock())
            .unwrap()
            .1
            .unwrap();
    assert!(
        f.c.issue_local_session(&backend(), 1, q, clock())
            .unwrap()
            .1
            .is_none()
    );
    let a = actor(&mut f, &h).unwrap();
    let projected = f.c.online_actor(&a, clock()).unwrap();
    assert_eq!(projected["subject"], f.c.store.state.subject(&f.owner));
    assert_eq!(projected["profile"]["id"], "native-local");
    assert!(projected["application"].is_null());
    assert_eq!(
        projected["credential_ceiling"],
        json!(["identity.self", "inventory.read"])
    );
    assert_eq!(projected["credential_expires_ms"], 40_000);
    climax_contracts::authorization::Policy::new(f.c.store.state.policy())
        .unwrap()
        .actor(
            &projected,
            climax_contracts::authorization::Time {
                now_ms: 10_000,
                skew_ms: 0,
            },
        )
        .unwrap();
    assert!(f.c.list_principals(&a, clock()).is_err());
    assert!(
        f.c.manage(
            &a,
            "escalation",
            f.revision(),
            Mutation::ApplicationGeneration {
                application: "direct-local".into(),
                generation: 2
            },
            clock()
        )
        .is_err()
    );
    let row = f.c.store.state.local_admissions["admission-1"]
        .request
        .clone();
    assert!(
        f.c.manage(
            &a,
            "admit",
            f.revision(),
            Mutation::AdmitLocalApplication { admission: row },
            clock()
        )
        .is_err()
    );
    assert!(f.c.local_resource(&a,&json!({"kind":"host","host_ref":"other","host_generation":"1","include_descendants":false}),clock()).is_err());
    assert!(f.c.local_resource(&a,&json!({"kind":"host","host_ref":"host-a","host_generation":"2","include_descendants":false}),clock()).is_err());
    assert!(f.c.local_resource(&a,&json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":true}),clock()).is_err());
    assert_eq!(f.c.store.state.links, original);
    assert!(f.c.store.state.profiles.is_empty());
    assert!(f.c.store.state.entitlements.is_empty());
    let verifier = h.verifier("session", &f.c.store.state.installation.authority_id);
    let serialized = serde_json::to_value(&f.c.store.state.sessions[&verifier]).unwrap();
    assert!(serialized.get("provider_expires_ms").is_none());
    let mut f = f.reopen();
    assert!(actor(&mut f, &h).is_ok());
    let mut q = request(&f);
    q.request_id = "restart-issuance".into();
    assert!(f.c.issue_local_session(&backend(), 1, q, clock()).is_err());
    assert!(
        f.c.session_actor(
            &h,
            "direct-local",
            "presentation-1",
            1,
            Time {
                now_ms: 40_000,
                uncertainty_ms: 0
            }
        )
        .is_err()
    );
    let mut f = f.reopen();
    assert!(actor(&mut f, &h).is_err());
}
#[test]
fn local_admission_rejects_wrong_lane_peer_generation_and_request_assertions() {
    let mut f = admitted();
    for uid in [peer().uid, peer().uid + 2] {
        assert!(
            f.c.issue_local_session(&LocalPeer { uid }, 1, request(&f), clock())
                .is_err()
        );
    }
    assert!(
        f.c.issue_local_session(&backend(), 2, request(&f), clock())
            .is_err()
    );
    let mut q = request(&f);
    q.application = "another".into();
    assert!(f.c.issue_local_session(&backend(), 1, q, clock()).is_err());
    for field in ["principal", "authority", "ceiling", "uid"] {
        let mut value = json!({"schema":"climax.control-service/1","session":null,"body":{"command":"local_session","application_generation":1,"request":request(&f)}});
        value["body"]["request"][field] = json!("attacker");
        assert!(serde_json::from_value::<Request>(value).is_err());
    }
    let req = Request {
        schema: "climax.control-service/1".into(),
        correlation_id: None,
        session: None,
        body: ServiceCommand::LocalSession {
            application_generation: 1,
            request: request(&f),
        },
    };
    assert!(f.c.dispatch(&peer(), Lane::Local, req, clock()).is_err());
    let h = issue(&mut f);
    let a = actor(&mut f, &h).unwrap();
    assert!(f.c.local_session_peer(&a, &peer(), clock()).is_err());
    assert!(f.c.local_actor(&backend()).is_err());
}
#[test]
fn local_admission_invalidation_survives_restart_and_generation_changes() {
    for cause in [
        "admission",
        "binding",
        "session",
        "application",
        "membership",
        "principal",
        "recovery",
    ] {
        let mut f = admitted();
        if ["membership", "principal"].contains(&cause) {
            // Retain the existing last-owner guard while testing suspension.
            f.trust();
            let owner = f.user("Other owner");
            f.link(&owner, "other-owner");
            let b = f.binding("other-owner-access", &owner, ADMIN, ACTIONS);
            f.act(Mutation::AssignAccess { binding: b }).unwrap();
        }
        let h = issue(&mut f);
        let a = actor(&mut f, &h).unwrap();
        match cause {
            "admission" => {
                f.act(Mutation::RevokeLocalApplication {
                    admission: "admission-1".into(),
                })
                .unwrap();
            }
            "binding" => {
                f.act(Mutation::RevokeAccess {
                    binding: "local-read".into(),
                })
                .unwrap();
            }
            "session" => {
                f.c.logout(&a, "logout", f.revision(), clock()).unwrap();
            }
            "application" => {
                f.act(Mutation::ApplicationGeneration {
                    application: "direct-local".into(),
                    generation: 2,
                })
                .unwrap();
            }
            "membership" => {
                f.act(Mutation::MembershipLifecycle {
                    principal: f.owner.clone(),
                    status: Lifecycle::Suspended,
                })
                .unwrap();
            }
            "principal" => {
                f.act(Mutation::PrincipalLifecycle {
                    principal: f.owner.clone(),
                    status: Lifecycle::Suspended,
                })
                .unwrap();
            }
            "recovery" => {
                let replacement = Secret::random().unwrap();
                f.c.begin_recovery(
                    &peer(),
                    &f.recovery,
                    &replacement,
                    "recover",
                    f.revision(),
                    "test recovery",
                    &hash(b"old issuer stopped"),
                    clock(),
                )
                .unwrap();
                f.c.finish_recovery(
                    &peer(),
                    &replacement,
                    "finish",
                    f.revision(),
                    BTreeSet::new(),
                    clock(),
                )
                .unwrap();
                assert_eq!(
                    f.owner,
                    f.c.store
                        .state
                        .links
                        .values()
                        .find(|l| l["status"] == "active")
                        .unwrap()["subject"]["principal_id"]
                );
            }
            _ => unreachable!(),
        }
        assert!(actor(&mut f, &h).is_err(), "{cause}");
        let mut f = f.reopen();
        assert!(actor(&mut f, &h).is_err(), "restart {cause}");
    }
}

#[test]
fn owner_connection_is_explicit_finite_native_and_cannot_downgrade_or_grant() {
    let mut f = Fixture::new();
    f.act(Mutation::ApplicationGeneration { application:"personal".into(), generation:1 }).unwrap();
    let mut binding=f.binding("personal-host",&f.owner,&["identity.self","inventory.read","operation.read","operation.output.read","operation.cancel"],&[]);
    binding["resource"]=json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    f.act(Mutation::AssignAccess{binding}).unwrap();
    let connection=OwnerConnection{provider:None,connection_id:None,generation:None,schema:"climax.owner-connection/1".into(),tunnel_id:"tunnel_fixture".into(),app_id:"personal".into(),boundary_ref:"stdio".into(),context_digest:"a".repeat(64)};
    let original_links=f.c.store.state.links.clone();
    f.act(Mutation::AdmitLocalApplication {admission:LocalAdmissionRequest{
        id:"owner-admission".into(),application:"personal".into(),application_generation:1,peer_uid:backend().uid,
        principal:f.owner.clone(),access_binding:"personal-host".into(),expires_ms:Some(100_000),validity:None,max_session_ms:30_000,
        owner_connection:Some(connection.clone()),
    }}).unwrap();
    let mut q=request(&f);q.application="personal".into();
    assert!(f.c.issue_local_session(&backend(),1,q.clone(),clock()).is_err());
    assert!(f.c.issue_connection_session(&peer(),1,q.clone(),Some(&connection),clock()).is_err());
    for field in ["tunnel_id","app_id","boundary_ref","context_digest"] {
        let mut bad=serde_json::to_value(&connection).unwrap();bad[field]=json!("wrong");
        let bad:OwnerConnection=serde_json::from_value(bad).unwrap();
        assert!(f.c.issue_connection_session(&backend(),1,q.clone(),Some(&bad),clock()).is_err());
    }
    let secret=f.c.issue_connection_session(&backend(),1,q,Some(&connection),clock()).unwrap().1.unwrap();
    let actor=f.c.session_actor(&secret,"personal","presentation-1",1,clock()).unwrap();
    let projected=f.c.online_actor(&actor,clock()).unwrap();
    assert_eq!(projected["subject"],f.c.store.state.subject(&f.owner));
    assert!(!projected["credential_ceiling"].as_array().unwrap().contains(&json!("execution.submit")));
    assert!(f.c.store.state.entitlements.is_empty());
    assert_eq!(f.c.store.state.links,original_links);
    assert!(f.c.manage(&actor,"cannot-admin",f.revision(),Mutation::ApplicationGeneration{application:"another".into(),generation:1},clock()).is_err());
    let mut reopened=f.reopen();
    assert!(reopened.c.session_actor(&secret,"personal","presentation-1",1,clock()).is_ok());
    reopened.act(Mutation::RevokeLocalApplication{admission:"owner-admission".into()}).unwrap();
    assert!(reopened.c.session_actor(&secret,"personal","presentation-1",1,clock()).is_err());
    assert!(reopened.reopen().c.session_actor(&secret,"personal","presentation-1",1,clock()).is_err());
}


#[test]
fn whole_tunnel_trial_maps_independent_principals_without_execution_or_login_creation() {
    let mut f=Fixture::new();let second=f.user("Second tunnel owner");
    let links=f.c.store.state.links.clone();let profiles=f.c.store.state.profiles.clone();
    let mut handles=Vec::new();
    for (index, principal) in [f.owner.clone(), second.clone(), f.owner.clone()].iter().enumerate() {
        let app=format!("trial-{index}");let access=format!("trial-access-{index}");
        f.act(Mutation::ApplicationGeneration{application:app.clone(),generation:1}).unwrap();
        let mut b=f.binding(&access,principal,&["identity.self"],&[]);
        b["resource"]=json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
        f.act(Mutation::AssignAccess{binding:b}).unwrap();
        let c=OwnerConnection{provider:None,connection_id:None,generation:None,schema:"climax.owner-connection/2".into(),tunnel_id:format!("tunnel_fixture{index}"),app_id:app.clone(),boundary_ref:format!("pipe-{index}"),context_digest:format!("{index:064x}")};
        f.act(Mutation::AdmitLocalApplication{admission:LocalAdmissionRequest{
            id:format!("trial-admission-{index}"),application:app.clone(),application_generation:1,
            peer_uid:backend().uid+index as u32,principal:principal.clone(),access_binding:access.clone(),
            expires_ms:Some(100_000),validity:None,max_session_ms:30_000,owner_connection:Some(c.clone()),
        }}).unwrap();
        let mut q=request(&f);q.application=app.clone();q.request_id=format!("issue-{index}");
        assert!(f.c.issue_connection_session(&LocalPeer{uid:backend().uid+10},1,q.clone(),Some(&c),clock()).is_err());
        let mut wrong=c.clone();wrong.context_digest="f".repeat(64);
        assert!(f.c.issue_connection_session(&LocalPeer{uid:backend().uid+index as u32},1,q.clone(),Some(&wrong),clock()).is_err());
        let h=f.c.issue_connection_session(&LocalPeer{uid:backend().uid+index as u32},1,q,Some(&c),clock()).unwrap().1.unwrap();
        let actor=f.c.session_actor(&h,&app,"presentation-1",1,clock()).unwrap();
        let projected=f.c.online_actor(&actor,clock()).unwrap();
        assert_eq!(projected["subject"],f.c.store.state.subject(principal));
        assert_eq!(projected["credential_ceiling"],json!(["identity.self"]));
        assert!(f.c.manage(&actor,"no-grant",f.revision(),Mutation::CreatePrincipal{kind:PrincipalKind::Human,display_name:"forbidden".into()},clock()).is_err());
        handles.push((app,h));
    }
    assert_eq!(f.c.store.state.links,links);assert_eq!(f.c.store.state.profiles.len(),profiles.len());
    assert!(f.c.store.state.entitlements.is_empty());
    f.act(Mutation::RevokeLocalApplication{admission:"trial-admission-0".into()}).unwrap();
    for (index,(app,h)) in handles.iter().enumerate() {
        assert_eq!(f.c.session_actor(h,app,"presentation-1",1,clock()).is_ok(),index!=0);
    }
    let mut f=f.reopen();
    for (index,(app,h)) in handles.iter().enumerate() {
        assert_eq!(f.c.session_actor(h,app,"presentation-1",1,clock()).is_ok(),index!=0);
    }
    // Even an operator cannot widen a v2 association trial to host inventory.
    let mut b=f.binding("trial-too-wide",&f.owner,&["identity.self","inventory.read"],&[]);
    b["resource"]=json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    f.act(Mutation::AssignAccess{binding:b}).unwrap();
    let mut admission=f.c.store.state.local_admissions["trial-admission-0"].request.clone();
    admission.id="widened".into();admission.access_binding="trial-too-wide".into();
    assert!(f.act(Mutation::AdmitLocalApplication{admission}).is_err());
}


#[test]
fn dedicated_tunnel_explicit_admission_preserves_principal_permissions_and_operator_boundary() {
    let mut f=Fixture::new(); let second=f.user("Dedicated principal");
    let links=f.c.store.state.links.clone();
    let mut sessions=Vec::new();
    for (i,principal) in [f.owner.clone(),second.clone()].iter().enumerate() {
        let app=format!("dedicated-{i}");let access=format!("dedicated-access-{i}");
        f.act(Mutation::ApplicationGeneration{application:app.clone(),generation:1}).unwrap();
        let b=f.binding(&access,principal,&["identity.self"],&[]);
        f.act(Mutation::AssignAccess{binding:b}).unwrap();
        let c=OwnerConnection{provider:None,connection_id:None,generation:None,schema:"climax.owner-connection/3".into(),tunnel_id:format!("tunnel_dedicated{i}"),app_id:app.clone(),boundary_ref:format!("pipe-{i}"),context_digest:format!("{i:064x}")};
        let mut q=request(&f);q.application=app.clone();q.request_id=format!("dedicated-issue-{i}");
        assert!(f.c.issue_connection_session(&backend(),1,q.clone(),Some(&c),clock()).is_err());
        f.act(Mutation::AdmitLocalApplication{admission:LocalAdmissionRequest{id:format!("dedicated-admit-{i}"),application:app.clone(),application_generation:1,peer_uid:backend().uid+i as u32,principal:principal.clone(),access_binding:access,expires_ms:Some(100_000),validity:None,max_session_ms:30_000,owner_connection:Some(c.clone())}}).unwrap();
        q.expected_revision=f.revision();
        let mut cross=c.clone();cross.tunnel_id="tunnel_other".into();
        assert!(f.c.issue_connection_session(&LocalPeer{uid:backend().uid+i as u32},1,q.clone(),Some(&cross),clock()).is_err());
        let secret=f.c.issue_connection_session(&LocalPeer{uid:backend().uid+i as u32},1,q,Some(&c),clock()).unwrap().1.unwrap();
        let actor=f.c.session_actor(&secret,&app,"presentation-1",1,clock()).unwrap();
        let projected=f.c.online_actor(&actor,clock()).unwrap();
        assert_eq!(projected["subject"],f.c.store.state.subject(principal));
        let policy=climax_contracts::authorization::Policy::new(f.c.store.state.policy()).unwrap();
        let at=climax_contracts::authorization::Time{now_ms:clock().now_ms,skew_ms:0};
        policy.actor(&projected,at).unwrap();
        for field in ["id","session_ref","generation"] {
            let mut forged=projected.clone();forged["application"][field]=json!("wrong");
            assert!(policy.actor(&forged,at).is_err());
        }
        let mut forged=projected.clone();forged["subject"]["principal_id"]=json!(if i==0 {second.clone()} else {f.owner.clone()});
        assert!(policy.actor(&forged,at).is_err());
        assert!(f.c.manage(&actor,"cannot-admit",f.revision(),Mutation::RevokeLocalApplication{admission:format!("dedicated-admit-{i}")},clock()).is_err());
        if i == 1 {
            assert!(f.c.manage(&actor,"without-grant",f.revision(),Mutation::CreatePrincipal{kind:PrincipalKind::Human,display_name:"Denied".into()},clock()).is_err());
            let grant=f.binding("explicit-management",principal,&["users.manage"],&[]);
            f.act(Mutation::AssignAccess{binding:grant}).unwrap();
        }
        f.c.manage(&actor,&format!("management-{i}"),f.revision(),Mutation::CreatePrincipal{kind:PrincipalKind::Human,display_name:"Managed through existing authority".into()},clock()).unwrap();
        sessions.push((app,secret));
    }
    assert_eq!(f.c.store.state.links,links);
    assert!(f.c.store.state.entitlements.is_empty(),"admission creates no execution entitlement");
    f.act(Mutation::RevokeAccess{binding:"dedicated-access-1".into()}).unwrap();
    for (i,(app,secret)) in sessions.iter().enumerate() {
        assert_eq!(f.c.session_actor(secret,app,"presentation-1",1,clock()).is_ok(),i==0);
    }
    assert_eq!(f.c.store.state.policy()["credentials"].as_object().unwrap().len(),1,"revoked admission leaves no signed native credential projection");
    let mut f=f.reopen();
    assert!(f.c.session_actor(&sessions[0].1,&sessions[0].0,"presentation-1",1,clock()).is_ok());
}

#[test]
fn standing_admission_survives_two_session_lifetimes_restart_and_revokes() {
    use climax_contracts::validity::Validity;
    let mut f = admitted();
    f.act(Mutation::RevokeLocalApplication { admission: "admission-1".into() }).unwrap();
    let mut standing = f.c.store.state.local_admissions["admission-1"].request.clone();
    standing.id = "standing-1".into();
    standing.expires_ms = None;
    standing.validity = Some(Validity::UntilRevoked {});
    standing.max_session_ms = 1000;
    f.act(Mutation::AdmitLocalApplication { admission: standing }).unwrap();
    let history = f.c.store.state.local_admissions["admission-1"].clone();
    for (generation, now) in [(1, 10000), (2, 20000), (3, 200000)] {
        let time = Time { now_ms: now, uncertainty_ms: 0 };
        let mut q = request(&f);
        q.request_id = format!("standing-{generation}");
        q.session_generation = generation;
        q.frontend_expires_ms = now + 5000;
        let h = f.c.issue_local_session(&backend(), 1, q, time).unwrap().1.unwrap();
        let a = f.c.session_actor(&h, "direct-local", "presentation-1", generation, time).unwrap();
        assert_eq!(f.c.online_actor(&a,time).unwrap()["credential_expires_ms"], now+1000);
        assert_eq!(f.c.store.state.local_admissions["admission-1"], history);
        f = f.reopen();
    }
    let time = Time { now_ms: 201000, uncertainty_ms: 0 };
    let actor = f.c.local_actor(&peer()).unwrap();
    f.c.manage(&actor,"revoke-standing",f.revision(),Mutation::RevokeLocalApplication {admission:"standing-1".into()},time).unwrap();
    let mut q = request(&f); q.frontend_expires_ms = 300000;
    assert!(f.c.issue_local_session(&backend(),1,q,time).is_err());
    let encoded=serde_json::to_value(&f.c.store.state.local_admissions["standing-1"].request).unwrap();
    assert!(encoded.get("expires_ms").is_none());
    assert_eq!(encoded["validity"],json!({"kind":"until_revoked"}));
}
