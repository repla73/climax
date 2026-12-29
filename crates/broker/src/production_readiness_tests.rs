use super::*;
use super::super::host_binding_tests::{readiness_fixture, readiness_snapshot};

fn binding() -> Value {
    json!({"release":"c".repeat(64), "activation_digest":"d".repeat(64)})
}

#[test]
fn unchanged_readiness_performs_no_policy_construction_or_full_ack_comparison() {
    let (q, policy, ack) = readiness_fixture(1);
    let snapshot = readiness_snapshot(&policy);
    let before = crate::online::selected_policy_constructions();
    let mut retained = SelectedPolicy::new(&snapshot, Some(&ack)).unwrap();
    assert_eq!(crate::online::selected_policy_constructions() - before, 1);
    assert_eq!(retained.fact_builds, 1);
    assert_eq!(retained.full_acknowledgement_comparisons, 1);
    for _ in 0..1000 {
        let reply = retained.observation(&q, &binding(), true, Ok(())).unwrap();
        assert_eq!(reply["policy_ready"], true);
        assert_eq!(reply["control_revision"], 1);
        retained.observed(Some(&ack));
    }
    assert_eq!(crate::online::selected_policy_constructions() - before, 1);
    assert_eq!(retained.fact_builds, 1);
    assert_eq!(retained.full_acknowledgement_comparisons, 1);
    // The full admission API still authenticates and constructs on every scope.
    for _ in 0..2 { crate::online::policy(&policy).unwrap(); }
    assert_eq!(crate::online::selected_policy_constructions() - before, 3);
}

#[test]
fn unchanged_security_revision_reuses_facts_across_history_and_time_writes() {
    let (q, policy, ack) = readiness_fixture(1);
    let mut snapshot = readiness_snapshot(&policy);
    let mut retained = SelectedPolicy::new(&snapshot, Some(&ack)).unwrap();
    let before = crate::online::selected_policy_constructions();
    for index in 0..200 {
        // These are the domain successor's explicitly nonsecurity fields, not
        // the selected-policy revision. They still reach the physical reader.
        snapshot.revision += 1;
        let policy = snapshot.native_policy.as_mut().unwrap();
        policy["last_now_ms"] = json!(index);
        policy["evidence_owners"] = json!({"retained": "x".repeat(64 * 1024)});
        policy["results"] = json!({"retained": index});
        retained.publish(&snapshot, Some(&ack)).unwrap();
        assert_eq!(retained.value()["last_now_ms"], index);
        assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["policy_ready"], true);
    }
    assert_eq!(crate::online::selected_policy_constructions(), before);
    assert_eq!(retained.fact_builds, 1);
    assert_eq!(retained.full_acknowledgement_comparisons, 1);
}

#[test]
fn changed_selection_and_lost_echo_cannot_reuse_an_old_positive_fact() {
    let (q, policy, ack) = readiness_fixture(1);
    let (_, next, next_ack) = readiness_fixture(2);
    let mut retained = SelectedPolicy::new(&readiness_snapshot(&policy), Some(&ack)).unwrap();
    retained.begin_application();
    assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["reason"],
        "policy_acknowledgement_pending");
    // Apply committed but echo was lost: publishing the real new snapshot with
    // the old acknowledgement must stay negative even with a recent old clock.
    retained.publish(&readiness_snapshot(&next), Some(&ack)).unwrap();
    let pending = retained.observation(&q, &binding(), true, Ok(())).unwrap();
    assert_eq!(pending["policy_ready"], false);
    assert_eq!(pending["reason"], "policy_acknowledgement_pending");
    assert_eq!(pending["control_revision"], 1);
    retained.publish(&readiness_snapshot(&next), Some(&next_ack)).unwrap();
    let ready = retained.observation(&q, &binding(), true, Ok(())).unwrap();
    assert_eq!(ready["policy_ready"], true);
    assert_eq!(ready["control_revision"], 2);
    assert_eq!(retained.fact_builds, 3);
    retained.publish(&readiness_snapshot(&next), None).unwrap();
    assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["reason"],
        "policy_acknowledgement_pending");
}

#[test]
fn identical_applied_replay_clears_pending_without_reconstructing_policy() {
    let (q, policy, ack) = readiness_fixture(1);
    let snapshot = readiness_snapshot(&policy);
    let mut retained = SelectedPolicy::new(&snapshot, Some(&ack)).unwrap();
    let before = crate::online::selected_policy_constructions();
    for _ in 0..200 {
        retained.begin_application();
        assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["policy_ready"], false);
        retained.publish(&snapshot, Some(&ack)).unwrap();
        assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["policy_ready"], true);
    }
    assert_eq!(crate::online::selected_policy_constructions(), before);
    assert_eq!(retained.fact_builds, 1);
    assert_eq!(retained.full_acknowledgement_comparisons, 1);
}

#[test]
fn trust_quarantine_selection_and_policy_changes_invalidate_facts() {
    let (q, policy, ack) = readiness_fixture(1);
    let mut variants = Vec::new();
    let mut changed = policy.clone(); changed["quarantine"] = json!(true); variants.push(changed);
    let mut changed = policy.clone(); changed["trust"]["authority_generation"] = json!("2"); variants.push(changed);
    let mut changed = policy.clone(); changed["trust"]["public_key_hex"] = json!("00".repeat(32)); variants.push(changed);
    let mut changed = policy.clone(); changed["trust"] = Value::Null; variants.push(changed);
    let mut changed = policy.clone(); changed["selected"] = Value::Null; variants.push(changed);
    let mut changed = policy.clone(); changed["selected"]["signed"]["signature"] = json!("00".repeat(64)); variants.push(changed);
    let mut changed = policy.clone(); changed["selected"]["policy"]["installation"]["control_revision"] = json!(2); variants.push(changed);
    for mut changed in variants {
        // The canonical domain's successor advances this on security changes.
        changed["revision"] = json!(2);
        let mut retained = SelectedPolicy::new(&readiness_snapshot(&policy), Some(&ack)).unwrap();
        retained.publish(&readiness_snapshot(&changed), Some(&ack)).unwrap();
        assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["policy_ready"], false);
        assert_eq!(retained.fact_builds, 2);
    }
}

#[test]
fn owner_generation_is_part_of_fact_identity_and_live_admission_stays_separate() {
    let (q, policy, ack) = readiness_fixture(1);
    for field in ["generation", "store_generation", "store_uuid"] {
        let mut snapshot = readiness_snapshot(&policy);
        let mut retained = SelectedPolicy::new(&snapshot, Some(&ack)).unwrap();
        let mut owner = snapshot.broker().value().clone();
        owner[field] = if field == "store_uuid" { json!("replacement-store") } else { json!("2") };
        snapshot.broker = Record::from_value(owner, "component").unwrap();
        retained.publish(&snapshot, Some(&ack)).unwrap();
        assert_eq!(retained.fact_builds, 2);
        let reply = retained.observation(&q, &binding(), true, Err("stale_identity".into())).unwrap();
        assert_eq!(reply["policy_ready"], false);
        assert_eq!(reply["reason"], "stale_identity");
    }
}

#[test]
fn safe_update_and_observation_age_are_live_and_do_not_grant_on_cached_facts() {
    let (q, policy, ack) = readiness_fixture(1);
    let mut retained = SelectedPolicy::new(&readiness_snapshot(&policy), Some(&ack)).unwrap();
    let before = crate::online::selected_policy_constructions();
    for failure in ["update_admission_fenced", "runtime_host_refresh_required", "activation_capability", "policy_server_stopped"] {
        let reply = retained.observation(&q, &binding(), true, Err(failure.into())).unwrap();
        assert_eq!(reply["reason"], failure);
    }
    assert_eq!(retained.observation(&q, &binding(), false, Ok(())).unwrap()["reason"], "policy_observation_stale");
    let mut bad_binding = binding(); bad_binding["release"] = json!("short");
    assert_eq!(retained.observation(&q, &bad_binding, true, Ok(())).unwrap()["policy_ready"], false);
    retained.invalidate();
    for _ in 0..100 {
        let reply = retained.observation(&q, &binding(), true, Ok(())).unwrap();
        assert_eq!(reply["reason"], "policy_observation_stale");
        assert_eq!(reply["control_revision"], 1);
    }
    assert_eq!(crate::online::selected_policy_constructions(), before);
    retained.observed(Some(&ack));
    assert_eq!(retained.fact_builds, 2);
    assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["policy_ready"], true);
    for _ in 0..100 { retained.observed(Some(&ack)); }
    assert_eq!(retained.fact_builds, 2);
}

#[test]
fn a_new_acknowledgement_still_requires_full_policy_equality() {
    let (q, policy, mut ack) = readiness_fixture(1);
    let mut retained = SelectedPolicy::new(&readiness_snapshot(&policy), None).unwrap();
    ack.policy.as_mut().unwrap()["installation"]["control_revision"] = json!(99);
    retained.publish(&readiness_snapshot(&policy), Some(&ack)).unwrap();
    assert_eq!(retained.observation(&q, &binding(), true, Ok(())).unwrap()["reason"],
        "policy_acknowledgement_pending");
}
