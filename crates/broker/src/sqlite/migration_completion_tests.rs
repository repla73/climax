//! Changed-surface source fixtures. No native effect, root capacity allocation,
//! installer/controller campaign or historical acceptance claim is made here.
use super::*;
use crate::output_collection as collection;
use climax_contracts::canonical::{digest as record_digest,hex,raw_digest};

fn fixture(name:&str)->Value {
    serde_json::from_str::<Value>(include_str!("../../../../tests/conformance/climax/v1/corpus.json"))
        .unwrap()["fixtures"][name].clone()
}
fn initial()->DomainState {
    let broker=Record::from_value(fixture("plan")["components"]["broker"].clone(),"component").unwrap();
    MemoryStore::new(broker,vec![checkpoint::tests::profile_claim(0)],true).unwrap().snapshot().unwrap()
}
fn settled(stdout:&[u8],stderr:&[u8])->DomainState {
    let mut state=initial();
    checkpoint::tests::reserve(&mut state).unwrap();
    checkpoint::tests::issue(&mut state).unwrap();
    checkpoint::tests::settle_measured_original(&mut state).unwrap();
    let mut receipt=fixture("receipt");
    for (name,bytes) in [("stdout",stdout),("stderr",stderr)] {
        receipt[name]=json!({"retained_bytes":bytes.len(),"digest":raw_digest(bytes)});
    }
    let mut t2=fixture("t2");
    t2["receipt_digest"]=json!(record_digest("receipt",&receipt).unwrap());
    let t2=Record::from_value(t2,"t2").unwrap();
    let op=state.operations.get_mut("operation-a").unwrap();
    op.attempts[0].receipt=Some(Record::from_value(receipt,"receipt").unwrap());
    op.attempts[0].settlement=Some(t2.clone());op.settlement=Some(t2);
    state.validate().unwrap();state
}
fn append(store:&mut MemoryStore,output:&Value)->Result<()> {
    let state=store.snapshot()?;let op=&state.operations["operation-a"];
    let original=op.plan().value()["owner"].clone();
    let receipt=op.attempts()[0].receipt().unwrap().value().clone();
    store.transaction(state.revision(),|s|collection::record(s,&original,&json!("attempt-a"),
        output,&receipt,&json!({"sequence":9,"digest":"f".repeat(64)})))
}
fn obligations(state:&DomainState)->Vec<String> {collection::completion_obligations(state).unwrap()}

#[test]
fn terminal_original_remains_reserved_until_contiguous_durable_eof() {
    let state=settled(b"one",b"two");let original=state.clone();
    assert!(activation_quiescent(&state),"physical quiescence does not imply collected output");
    assert_eq!(obligations(&state),["operation-a"]);
    assert_eq!(state,original,"inspection preserves every original record and claim");
    let mut store=MemoryStore::preview(state).unwrap();
    let first=json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"one"),"stderr_hex":"","eof":false});
    let last=json!({"cursor":1,"next_cursor":2,"stdout_hex":"","stderr_hex":hex(b"two"),"eof":true});
    append(&mut store,&last).unwrap();
    assert_eq!(store.snapshot().unwrap(),original,"random access EOF earns no completion credit");
    append(&mut store,&first).unwrap();
    let partial=store.snapshot().unwrap();
    assert_eq!(obligations(&partial),["operation-a"]);
    assert!(activation_quiescent(&partial));
    // The retained cursor survives the actual image codec used for import.
    let replay=codec::decode(&codec::encode(&partial).unwrap()).unwrap();
    assert_eq!(replay,partial);assert_eq!(obligations(&replay),["operation-a"]);
    let mut store=MemoryStore::preview(replay).unwrap();
    let false_eof=json!({"cursor":1,"next_cursor":1,"stdout_hex":"","stderr_hex":"","eof":true});
    assert_eq!(append(&mut store,&false_eof),Err("collection_output_incomplete"));
    assert_eq!(store.snapshot().unwrap(),partial);
    append(&mut store,&last).unwrap();
    let completed=store.snapshot().unwrap();
    assert!(obligations(&completed).is_empty());
    assert!(collection::retirement(&completed,&original.operations["operation-a"].plan().value()["owner"])
        .unwrap().is_some());
    assert_eq!(completed.operations,original.operations);
    assert_eq!(completed.claims,original.claims);
    assert_eq!(completed.nonces,original.nonces);
    assert_eq!(completed.attempt_ids,original.attempt_ids);
    let before=completed.clone();append(&mut store,&last).unwrap();
    assert_eq!(store.snapshot().unwrap(),before,"repeated collection does not create a revision");
}

#[test]
fn empty_output_requires_durable_eof_and_invalid_collection_fails_closed() {
    let state=settled(b"",b"");let original=state.operations.clone();
    assert_eq!(obligations(&state),["operation-a"],"zero retained bytes are not EOF evidence");
    let mut store=MemoryStore::preview(state).unwrap();
    let eof=json!({"cursor":0,"next_cursor":0,"stdout_hex":"","stderr_hex":"","eof":true});
    append(&mut store,&eof).unwrap();let complete=store.snapshot().unwrap();
    assert!(obligations(&complete).is_empty());assert_eq!(complete.operations,original);
    let mut wrong=complete.clone();
    wrong.output_collections.values_mut().next().unwrap()["owner"]["operation_id"]=json!("foreign-original");
    assert!(collection::completion_obligations(&wrong).is_err());
    let mut wrong=complete.clone();
    wrong.output_collections.values_mut().next().unwrap()["stdout_bytes"]=json!(1);
    assert!(collection::completion_obligations(&wrong).is_err());
}

#[test]
fn t0_t1_and_unsettled_originals_keep_their_completion_obligation() {
    let mut state=initial();assert!(obligations(&state).is_empty());
    checkpoint::tests::reserve(&mut state).unwrap();
    assert_eq!(obligations(&state),["operation-a"]);assert!(!activation_quiescent(&state));
    checkpoint::tests::issue(&mut state).unwrap();
    assert_eq!(obligations(&state),["operation-a"]);assert!(!activation_quiescent(&state));
    // A retained receipt, even with an EOF observation, cannot manufacture T2.
    state.operations.get_mut("operation-a").unwrap().attempts[0].receipt=
        Some(Record::from_value(fixture("receipt"),"receipt").unwrap());
    let mut store=MemoryStore::preview(state).unwrap();
    append(&mut store,&json!({"cursor":0,"next_cursor":0,"stdout_hex":"","stderr_hex":"","eof":true})).unwrap();
    let state=store.snapshot().unwrap();assert_eq!(obligations(&state),["operation-a"]);
    assert!(state.operations["operation-a"].settlement().is_none());
    assert!(!activation_quiescent(&state));
}

#[test]
fn retention_waits_for_native_floor_and_original_capacity_ack_even_after_ttl() {
    let state=settled(b"original",b"");
    let now=state.operations["operation-a"].plan().value()["created_ms"].as_i64().unwrap()+86_400_000;
    let mut observed=std::collections::BTreeMap::new();
    assert!(crate::production::expired_results(&state,now,&observed).unwrap().is_empty());
    observed.insert("some-other-original".to_owned(),0);
    assert!(crate::production::expired_results(&state,now,&observed).unwrap().is_empty());
    observed.insert("operation-a".to_owned(),8);
    assert_eq!(crate::production::expired_results(&state,now,&observed).unwrap(),
        [state.operations["operation-a"].plan().value()["owner"].clone()]);
}

#[test]
fn retired_credit_is_bound_to_original_floors_without_fabricating_eof() {
    let state = settled(b"original", b"");
    let op = &state.operations["operation-a"];
    let binding = original(op, &json!(1));
    let proof = json!({"schema":"climax.execution-retention/1","original":binding,
        "broker_floor_sha256":raw_digest(b"broker floor"),"physical_floor_sha256":raw_digest(b"physical floor")});
    let mut row = json!({"state":"retired","original":binding,"retirement":proof,"transfer":null,"rearm":null});
    assert!(retired_credit(op,&binding,&row).unwrap());
    assert_eq!(obligations(&state), ["operation-a"]);
    row["retirement"]["original"]["generation"] = json!(2);
    assert!(retired_credit(op,&binding,&row).is_err());
    row["retirement"] = proof;
    row["retirement"]["physical_floor_sha256"] = Value::Null;
    assert!(retired_credit(op,&binding,&row).is_err());
    row["retirement"] = Value::Null;
    assert!(retired_credit(op,&binding,&row).is_err());
    row["state"] = json!("admitted");
    assert!(!retired_credit(op,&binding,&row).unwrap());
}

#[test]
fn completed_image_counts_only_remaining_original_credit_and_rejects_inconsistent_credit() {
    // Eight MiB already retained plus seven MiB still promised must fit the
    // sixteen MiB image bound; the previously consumed MiB is not charged twice.
    let mib=1_048_576;
    let profile=json!({"image_growth_bytes":8*mib});let retained=json!({"image_consumed":mib});
    assert_eq!(completed_image_with_remaining(8*mib,&profile,&retained).unwrap(),15*mib);
    assert_eq!(completed_image_with_remaining(15*mib,&profile,&json!({"image_consumed":8*mib})).unwrap(),15*mib);
    assert_eq!(completed_image_with_remaining(8*mib,&profile,&json!({"image_consumed":8*mib+1})).unwrap_err(),
        "migration_image_credit_changed");
    assert_eq!(completed_image_with_remaining(u64::MAX,&profile,&retained).unwrap_err(),"migration_image_headroom");
    assert!(completed_image_with_remaining(0,&profile,&json!({})).is_err());
    assert!(completed_image_with_remaining(0,&json!({}),&retained).is_err());
}
