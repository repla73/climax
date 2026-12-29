//! Real validated management mutations, never synthetic durable State edits.
use super::*;
use super::super::continuity_index::LineageIndex;

fn checked(f: &Fixture, principal: &str) -> (bool, usize) {
    let state=&f.c.store.state;
    let index=f.c.store.lineage_index().unwrap();
    let actual=index.checked_owner_for_test(state,&f.c.floor(),principal).unwrap();
    assert_eq!(actual.0,state.owner(principal),"exact legacy predicate parity");
    assert_eq!(actual.1,state.access.keys().filter(|id|
        !state.revoked_access.contains(*id) && !state.revalidation_required.contains(*id)).count());
    actual
}
fn snapshot(f:&Fixture)->LineageIndex { f.c.store.lineage_index().unwrap().clone() }
fn stale(f:&Fixture,index:&LineageIndex) {
    assert_eq!(index.checked_owner_for_test(&f.c.store.state,&f.c.floor(),&f.owner),Err("stale_policy"));
}

#[test]
fn active_access_projection_real_mixed_actions_revocation_history_and_reopen() {
    let mut f=Fixture::new().admitted();
    f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    assert!(checked(&f,&f.owner).0);
    assert!(!checked(&f,&"f".repeat(32)).0);
    let other=f.user("mixed owner candidate");
    assert!(!checked(&f,&other).0);
    for (n,action) in ["users.manage","access.assign","policy.manage"].iter().enumerate() {
        let old=snapshot(&f);
        let binding=f.binding(&format!("mixed-{n}"),&other,&[*action],&[]);
        f.act(Mutation::AssignAccess{binding}).unwrap();
        stale(&f,&old);
        assert_eq!(checked(&f,&other).0,n==2,"union across sorted active bindings preserved");
    }
    let old=snapshot(&f);
    f.act(Mutation::MembershipLifecycle{principal:other.clone(),status:Lifecycle::Suspended}).unwrap();
    stale(&f,&old);assert!(!checked(&f,&other).0);
    f.act(Mutation::MembershipLifecycle{principal:other.clone(),status:Lifecycle::Active}).unwrap();
    assert!(checked(&f,&other).0);
    f.act(Mutation::PrincipalLifecycle{principal:other.clone(),status:Lifecycle::Suspended}).unwrap();
    assert!(!checked(&f,&other).0);
    f.act(Mutation::PrincipalLifecycle{principal:other.clone(),status:Lifecycle::Active}).unwrap();
    assert!(checked(&f,&other).0);
    // Multiple matching grants are not an ambiguity rejection in State.owner.
    let duplicate=f.binding("mixed-duplicate",&other,&["policy.manage"],&[]);
    f.act(Mutation::AssignAccess{binding:duplicate}).unwrap();
    assert!(checked(&f,&other).0);
    f.act(Mutation::RevokeAccess{binding:"mixed-2".into()}).unwrap();
    assert!(checked(&f,&other).0);
    let old=snapshot(&f);
    f.act(Mutation::RevokeAccess{binding:"mixed-duplicate".into()}).unwrap();
    stale(&f,&old);assert!(!checked(&f,&other).0);
    let active=checked(&f,&f.owner).1;
    let rows=f.c.store.state.access.len();
    for n in 0..16 {
        let id=format!("0-dead-history-{n:02}");
        let binding=f.binding(&id,&f.owner,&["identity.self"],&[]);
        f.act(Mutation::AssignAccess{binding}).unwrap();
        f.act(Mutation::RevokeAccess{binding:id}).unwrap();
        assert_eq!(checked(&f,&f.owner),(true,active));
    }
    assert_eq!(f.c.store.state.access.len(),rows+16);
    f=f.reopen();
    assert_eq!(checked(&f,&f.owner),(true,active));
    assert!(!checked(&f,&other).0);
}

#[test]
fn active_access_projection_real_recovery_revalidation_and_stale_guard() {
    let mut f=Fixture::new().admitted();
    f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    let other=f.user("requires revalidation");
    let binding=f.binding("revalidate-owner",&other,ADMIN,ACTIONS);
    f.act(Mutation::AssignAccess{binding}).unwrap();
    assert!(checked(&f,&other).0);
    let old=snapshot(&f);let replacement=Secret::random().unwrap();
    f.c.begin_recovery(&peer(),&f.recovery,&replacement,"projection-recovery",f.revision(),
        "projection revalidation parity",&hash(b"projection-old-signer-fenced"),clock()).unwrap();
    stale(&f,&old);
    assert!(f.c.store.state.revalidation_required.contains("revalidate-owner"));
    assert!(!checked(&f,&other).0);
    let old=snapshot(&f);
    f.c.finish_recovery(&peer(),&replacement,"projection-finish",f.revision(),
        BTreeSet::from(["revalidate-owner".into()]),clock()).unwrap();
    stale(&f,&old);
    assert!(!f.c.store.state.revalidation_required.contains("revalidate-owner"));
    assert!(checked(&f,&other).0);
    f=f.reopen();assert!(checked(&f,&other).0);
}
