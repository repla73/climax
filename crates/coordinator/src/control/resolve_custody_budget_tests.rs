//! Synthetic native owner calls with real signing, protected FLOOR and counters.
//! No installed catalogue/timing or historical host equivalence is claimed.
use super::*;
use super::super::super::super::continuity as rules;
use rules::resolve_diagnostic::{Observation, Phase};
use std::os::unix::fs::PermissionsExt;

#[tokio::test]
async fn zero_actor_resolve_keeps_full_initial_and_final_checks_without_duplicate_presign() {
    let mut f=Coexistence::new().await;
    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    let s=&mut f.online;
    let publication=recovery_view(s).await;
    let query=s.b.retained_session_query(&publication,s.host.peer(),s.time(),s.time().now_ms+5_000)
        .unwrap().unwrap();
    assert_eq!(query.actors.len(),0,"legal quiescent synthetic query, not fabricated actors/history");
    let before=serde_json::to_value(&s.f.c.store.state).unwrap();
    let floor=s.f.c.floor();let writes=s.f.c.store.observations();
    let checks=s.f.c.store.observation_work();
    let signed=s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).unwrap();
    let after=s.f.c.store.observation_work();
    // observe_time + initial lineage + final lineage: none uses cheap/watch
    // observation admission. The former presign duplicate would make this4.
    assert_eq!(after.0-checks.0,3);
    assert_eq!(after.1,checks.1);
    let answer:Answer=signed.verify(INDEXED_DOMAIN,&s.f.key.public_key()).unwrap();
    answer.verify_indexed(&query,s.host.peer().binding(),floor.sequence,s.time()).unwrap();
    assert!(answer.outcomes.is_empty());
    assert_eq!(s.f.c.store.observations(),writes);
    assert_eq!(s.f.c.floor(),floor);
    assert_eq!(serde_json::to_value(&s.f.c.store.state).unwrap(),before);
}

#[tokio::test]
async fn custody_and_signed_floor_mutations_after_initial_check_discard_signed_answer() {
    for stage in [rules::ResolveCustodyStage::BeforeSigning,rules::ResolveCustodyStage::BeforeFinalCustody] {
        let mut f=Coexistence::new().await;
        f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
        let s=&mut f.online;let publication=recovery_view(s).await;
        let query=s.b.retained_session_query(&publication,s.host.peer(),s.time(),s.time().now_ms+5_000)
            .unwrap().unwrap();
        assert!(query.actors.is_empty());
        let floor_path=s.f.root.join("protected/FLOOR");
        let original=std::fs::read(&floor_path).unwrap();
        let permissions=std::fs::metadata(&floor_path).unwrap().permissions();
        let stored:Signed=serde_json::from_slice(&original).unwrap();
        let mut foreign:Value=stored.verify("climax.control-floor/2",&s.f.key.public_key()).unwrap();
        foreign["floor"]["sequence"]=json!(s.f.c.floor().sequence.checked_add(1).unwrap());
        let foreign=s.f.key.sign("climax.control-floor/2",&foreign).unwrap();
        let foreign=climax_host_channel::encode(&foreign).unwrap();
        let before=serde_json::to_value(&s.f.c.store.state).unwrap();
        let floor=s.f.c.floor();let writes=s.f.c.store.observations();let checks=s.f.c.store.observation_work();
        let changed=floor_path.clone();
        let mut observation=Observation::new(0);
        let result=rules::with_resolve_custody_action(stage,move || {
            if stage==rules::ResolveCustodyStage::BeforeSigning {
                std::fs::set_permissions(&changed,std::fs::Permissions::from_mode(0o644)).unwrap();
            } else {
                // Validly signed but different protected floor: never an
                // actual commit or an accepted synthetic positive authority.
                std::fs::write(&changed,&foreign).unwrap();
            }
        },|| s.f.c.resolve_retained_sessions_observed(s.server.peer(),"host-a",&query,s.clock(),&mut observation));
        std::fs::write(&floor_path,&original).unwrap();
        std::fs::set_permissions(&floor_path,permissions).unwrap();
        let error=result.err().expect("no Signed result may escape after bracketed mutation");
        let diagnostic=observation.failure(error);
        assert_eq!(diagnostic.phase,Phase::FinalCustody);
        assert!(diagnostic.signed_payload_bytes.is_some_and(|n|n>0&&n<=262144),
            "real local signature was produced and then discarded by final custody");
        assert_eq!(s.f.c.store.observation_work().0-checks.0,3);
        assert_eq!(s.f.c.store.observations(),writes);
        assert_eq!(s.f.c.floor(),floor);
        assert_eq!(serde_json::to_value(&s.f.c.store.state).unwrap(),before);
        // Exact same query succeeds only after fixture custody/floor restoration.
        let signed=s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).unwrap();
        let answer:Answer=signed.verify(INDEXED_DOMAIN,&s.f.key.public_key()).unwrap();
        answer.verify_indexed(&query,s.host.peer().binding(),floor.sequence,s.time()).unwrap();
        assert_eq!(s.f.c.store.observations(),writes);
    }
}
