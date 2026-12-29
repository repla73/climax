//! Actual synthetic owner calls; no installed state, no native mutation on Resolve.
use super::*;
use super::super::super::super::continuity as rules;
use rules::resolve_diagnostic::{Observation, Phase};

#[tokio::test]
async fn resolve_diagnostic_real_capacity_budget_and_valid_retry() {
    let mut f=Coexistence::new().await;
    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    let actor=f.issue("diagnostic-family",1);
    let (owner,operation)=f.work(&actor,"diagnostic-original").await;
    f.online.material.now.set(11_000);f.issue("diagnostic-family",2);
    let s=&mut f.online;
    let publication=recovery_view(s).await;
    let query=s.b.retained_session_query(&publication,s.host.peer(),s.time(),s.time().now_ms+5_000).unwrap().unwrap();
    assert_eq!(query.actors.len(),1);
    let before=s.b.store().snapshot().unwrap();let broker_floor=s.b.observed_continuity_floor();
    let authority_floor=s.f.c.floor();let authority_state=serde_json::to_value(&s.f.c.store.state).unwrap();

    let mut oversized=query.clone();while oversized.actors.len()<=32 {oversized.actors.push(query.actors[0].clone());}
    let mut observation=Observation::new(oversized.actors.len());
    let result=s.f.c.resolve_retained_sessions_observed(s.server.peer(),"host-a",&oversized,s.clock(),&mut observation);
    assert_eq!(result.err(),Some("backpressure"));
    let diagnostic=observation.failure("backpressure");
    assert_eq!(diagnostic.phase,Phase::QueryValidation);assert_eq!(diagnostic.actors,33);
    assert_eq!(diagnostic.signed_payload_bytes,None);

    let mut observation=Observation::new(1);
    let (result,reached)=rules::with_exhausted_actor_budget(||
        s.f.c.resolve_retained_sessions_observed(s.server.peer(),"host-a",&query,s.clock(),&mut observation));
    assert!(reached);assert_eq!(result.err(),Some("backpressure"));
    let diagnostic=observation.failure("backpressure");
    assert_eq!(diagnostic.phase,Phase::ActorBudget);assert_eq!(diagnostic.signed_payload_bytes,None);

    let mut observation=Observation::new(1);
    let (result,reached)=rules::with_exhausted_signing_budget(||
        s.f.c.resolve_retained_sessions_observed(s.server.peer(),"host-a",&query,s.clock(),&mut observation));
    assert!(reached,"real sign reached before rejection");assert_eq!(result.err(),Some("backpressure"));
    let diagnostic=observation.failure("backpressure");
    assert_eq!(diagnostic.phase,Phase::PostsignBudget);
    assert!(diagnostic.signed_payload_bytes.is_some_and(|n|n>0&&n<=262144));
    assert_eq!(s.f.c.floor(),authority_floor);assert_eq!(serde_json::to_value(&s.f.c.store.state).unwrap(),authority_state);
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),broker_floor);

    // Public wrapper still returns the original valid Signed result for this SAME query.
    let signed=s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).unwrap();
    let answer:Answer=signed.verify(INDEXED_DOMAIN,&s.f.key.public_key()).unwrap();
    answer.verify_indexed(&query,s.host.peer().binding(),0,s.time()).unwrap();
    assert!(answer.outcomes.values().all(|v|matches!(v,Outcome::Renewed{..})));
    assert_eq!(s.f.c.floor(),authority_floor);assert_eq!(serde_json::to_value(&s.f.c.store.state).unwrap(),authority_state);
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),broker_floor);
    // A real protected-file custody violation is rejected before owner dispatch work.
    // This changes ONLY this newly constructed synthetic fixture, then restores it.
    let floor_path=s.f.root.join("protected/FLOOR");
    let original_permissions=std::fs::metadata(&floor_path).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&floor_path,std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut observation=Observation::new(1);
    let rejected=s.f.c.resolve_retained_sessions_observed(s.server.peer(),"host-a",&query,s.clock(),&mut observation);
    std::fs::set_permissions(&floor_path,original_permissions).unwrap();
    let error=rejected.err().expect("actual private-floor custody must reject");
    let diagnostic=observation.failure(error);
    assert_eq!(diagnostic.phase,Phase::TimeAndCustody);
    assert_eq!(diagnostic.signed_payload_bytes,None);
    assert_eq!(s.f.c.floor(),authority_floor);assert_eq!(serde_json::to_value(&s.f.c.store.state).unwrap(),authority_state);
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),broker_floor);
    f.retained(&owner,&operation,false);
}

// A separate test process captures the REAL public-wrapper stderr sink without
// replacing the production logger or redirecting a concurrent test's descriptors.
#[test]
fn resolve_diagnostic_public_wrapper_emits_once() {
    let (_,module)=module_path!().split_once("::").expect("test is inside crate module");
    let selector=format!("{module}::resolve_diagnostic_wrapper_child");
    let output=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact",selector.as_str(),"--ignored","--nocapture","--test-threads=1"])
        .env("CLIMAX_RESOLVE_DIAGNOSTIC_CHILD","1")
        .env_remove("CLIMAX_CONTROL_BARRIER").env_remove("CLIMAX_CONTROL_CRASH")
        .env_remove("CLIMAX_CONTROL_FAULT")
        .stdin(std::process::Stdio::null()).output().unwrap();
    assert!(output.status.success(),"synthetic public-wrapper child must succeed");
    let stdout=std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.matches("RESOLVE_DIAGNOSTIC_WRAPPER_PROVED").count(),1,
        "child selector must execute its actual failure and unchanged-state assertions");
    let stderr=std::str::from_utf8(&output.stderr).unwrap();
    let lines:Vec<_>=stderr.lines().filter(|line|!line.is_empty()).collect();
    assert_eq!(lines.len(),1,"exactly one emitted record, not one per stage or duplicate wrapper");
    assert!(lines[0].len()<1024);
    let report:Value=serde_json::from_str(lines[0]).unwrap();
    let keys:std::collections::BTreeSet<_>=report.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys,["schema","phase","error","actors","elapsed_us","phase_elapsed_us",
        "budget_ms","budget_elapsed_us","signed_payload_bytes"].into_iter().collect());
    assert_eq!(report["schema"],"climax.authority-resolve-diagnostic/1");
    assert_eq!(report["phase"],"postsign_budget");assert_eq!(report["error"],"backpressure");
    assert_eq!(report["actors"],1);
    assert!(report["signed_payload_bytes"].as_u64().is_some_and(|n|n>0&&n<=262144));
    for field in ["elapsed_us","phase_elapsed_us","budget_elapsed_us"] {
        assert!(report[field].as_u64().is_some());
    }
    assert_eq!(report["budget_ms"],100);
    assert!(!stderr.contains("wrapper-private-family")&&!stderr.contains("wrapper-original-operation"));
}

#[tokio::test]
#[ignore="internal synthetic child; run resolve_diagnostic_public_wrapper_emits_once"]
async fn resolve_diagnostic_wrapper_child() {
    assert_eq!(std::env::var("CLIMAX_RESOLVE_DIAGNOSTIC_CHILD").as_deref(),Ok("1"));
    let mut f=Coexistence::new().await;
    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    let actor=f.issue("wrapper-private-family",1);
    let (owner,operation)=f.work(&actor,"wrapper-original-operation").await;
    f.online.material.now.set(11_000);f.issue("wrapper-private-family",2);
    let s=&mut f.online;let publication=recovery_view(s).await;
    let query=s.b.retained_session_query(&publication,s.host.peer(),s.time(),s.time().now_ms+5_000).unwrap().unwrap();
    assert_eq!(query.actors.len(),1);
    let before=s.b.store().snapshot().unwrap();let broker_floor=s.b.observed_continuity_floor();
    let authority_floor=s.f.c.floor();let authority_state=serde_json::to_value(&s.f.c.store.state).unwrap();
    let (result,reached)=rules::with_exhausted_signing_budget(||
        s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()));
    assert!(reached,"real signing precedes forced expiration");
    assert_eq!(result.err(),Some("backpressure"),"public wrapper must preserve original error");
    assert_eq!(s.f.c.floor(),authority_floor);assert_eq!(serde_json::to_value(&s.f.c.store.state).unwrap(),authority_state);
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),broker_floor);
    f.retained(&owner,&operation,false);
    println!("RESOLVE_DIAGNOSTIC_WRAPPER_PROVED");
}
