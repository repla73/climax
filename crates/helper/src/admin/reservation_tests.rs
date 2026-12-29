use super::*;

fn records(input:&Inputs)->(Record,String,String) {
    (rec_hex(input.request.value(),"plan_hex","plan").unwrap(),
        string(&input.request.value()["attempt_id"]).unwrap().into(),
        string(&input.request.value()["nonce"]).unwrap().into())
}
fn reserve(owner:&mut Owner,input:&Inputs)->Value {
    let (plan,attempt,nonce)=records(input);
    owner.reserve_admission(&plan,&input.t0,&[],&attempt,&nonce,1000).unwrap()
}
fn different(input:&Inputs,index:usize)->Inputs {
    let mut p=rec_hex(input.request.value(),"plan_hex","plan").unwrap().value().clone();
    p["operation_id"]=json!(format!("reserved-owner-{index}"));
    p["owner"]["operation_id"]=p["operation_id"].clone();
    let mut z=input.t0.value().clone();z["owner"]=p["owner"].clone();
    let pd=n::digest_v2("plan",&p).unwrap();z["plan_digest"]=json!(pd);
    let mut q=input.request.value().clone();
    let mut t=rec_hex(&q,"permit_hex","t1").unwrap().value().clone();
    t["owner"]=p["owner"].clone();t["plan_digest"]=json!(pd);
    t["attempt_id"]=json!(format!("reserved-attempt-{index}"));t["nonce"]=json!(format!("reserved-nonce-{index}"));
    q["owner"]=p["owner"].clone();q["plan_hex"]=json!(hex(&canonical(&p).unwrap()));q["plan_digest"]=json!(pd);
    q["attempt_id"]=t["attempt_id"].clone();q["nonce"]=t["nonce"].clone();
    q["permit_hex"]=json!(hex(&canonical(&t).unwrap()));
    Inputs{installation:input.installation.clone(),request:Record::from_value(q,"helper-authorization").unwrap(),
        t0:Record::from_value(z,"t0").unwrap()}
}

#[test]
fn reservation_signed_positive_consumes_once_and_binds_exact_attempt_nonce() {
    let (input,reader)=signed_inputs(false);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let initial=owner.floor();
    assert_eq!(owner.consume(&input.request,&input.t0,&[],||Ok(Time{now_ms:1000,skew_ms:0}),&reader)
        .err().unwrap().to_string(),"admin_reservation_required");
    assert_eq!(owner.floor(),initial);
    let ack=reserve(&mut owner,&input);assert_eq!(ack["status"],"reserved");
    let floor=owner.floor();assert_eq!(reserve(&mut owner,&input),ack);assert_eq!(owner.floor(),floor);
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),floor);
    let wrong=another_attempt(&input);
    assert_eq!(owner.consume(&wrong,&input.t0,&[],||Ok(Time{now_ms:1000,skew_ms:0}),&reader)
        .err().unwrap().to_string(),"admin_reservation_conflict");
    assert_eq!(owner.floor(),floor);
    let token=match owner.consume(&input.request,&input.t0,&[],||Ok(Time{now_ms:1000,skew_ms:0}),&reader).unwrap() {
        StartDecision::Start(token)=>token,_=>panic!("real signed positive must admit"),
    };
    assert_eq!(owner.state.row_count(),1);assert!(owner.state.reservations.is_empty());
    assert_eq!(owner.floor().sequence,floor.sequence+1);
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),owner.floor());
    assert!(matches!(owner.consume(&input.request,&input.t0,&[],||panic!("replay never samples start authority"),&Denied).unwrap(),StartDecision::Replay(_)));
    assert_eq!(owner.evidence_for(token.key()).unwrap().value()["state"],"possible_start");
}

#[test]
fn reservation_255_and_256_last_slot_is_serialized_and_never_recycled() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    for index in 0..255 {
        let other=different(&input,index);let (p,_,_)=records(&other);
        owner.fence_prestart(&p,&other.t0,&[],&raw_digest(b"prior retained fence"),1000).unwrap();
    }
    assert_eq!(owner.state.row_count(),255);
    let floor=owner.floor();
    assert_eq!(Owner::open(&root.store(),&input.installation,KEY,&floor).err().unwrap().to_string(),"writer_busy");
    let winner=different(&input,255);assert_eq!(reserve(&mut owner,&winner)["status"],"reserved");
    assert_eq!(owner.state.row_count(),256);let floor=owner.floor();
    let loser=different(&input,256);let refusal=reserve(&mut owner,&loser);
    assert_eq!(refusal["status"],"refused");assert_eq!(owner.floor(),floor);
    assert!(refusal.get("dispatch_fenced").is_none());assert!(refusal.get("consumption").is_none());
    let (p,_,_)=records(&winner);
    owner.fence_prestart(&p,&winner.t0,&[],&raw_digest(b"close before T1"),1000).unwrap();
    assert!(owner.state.reservations.is_empty());assert_eq!(owner.state.row_count(),256);
    assert_eq!(reserve(&mut owner,&loser)["status"],"refused");
    let floor=owner.floor();
    // A genuinely issued legacy T1 without a retained reservation is not
    // retroactively settled when the old owner is already full.
    assert!(owner.fence(&loser.request,&loser.t0,&[],1000).is_err());
    assert_eq!(owner.floor(),floor);assert!(owner.state.attempts.is_empty());
    drop(owner);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    assert_eq!(reserve(&mut reopened,&loser)["status"],"refused");
    assert!(reopened.append(winner.event("consume")).is_err());
}

#[test]
fn reservation_lost_ack_reopens_exactly_and_conflicts_never_mutate() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let ack=reserve(&mut owner,&input);let floor=owner.floor();drop(owner);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    reopened.attach_checkpoint(&checkpoint).unwrap();assert_eq!(reserve(&mut reopened,&input),ack);
    let (p,a,n)=records(&input);
    for (attempt,nonce) in [("wrong",n.as_str()),(a.as_str(),"wrong")] {
        assert_eq!(reopened.reserve_admission(&p,&input.t0,&[],attempt,nonce,1000)
            .err().unwrap().to_string(),"admin_reservation_conflict");
        assert_eq!(reopened.floor(),floor);
    }
    let mut z=input.t0.value().clone();z["sequence"]=json!(z["sequence"].as_u64().unwrap()+1);
    let z=Record::from_value(z,"t0").unwrap();
    assert!(reopened.reserve_admission(&p,&z,&[],&a,&n,1000).is_err());
    assert_eq!(reopened.floor(),floor);
    let proof=reopened.fence_prestart(&p,&input.t0,&[],&raw_digest(b"original no-T1 reconciliation"),1000).unwrap();
    assert_eq!(proof["fence"]["dispatch_fenced"],true);assert!(reopened.state.attempts.is_empty());
    let floor=reopened.floor();
    assert!(reopened.reserve_admission(&p,&input.t0,&[],&a,&n,1000).is_err());assert_eq!(reopened.floor(),floor);
}

#[test]
fn reservation_checkpoint_failure_is_error_never_refusal_or_launch() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let initial=owner.floor();let checkpoint=initial_checkpoint(&root,&initial);owner.attach_checkpoint(&checkpoint).unwrap();
    std::os::unix::fs::symlink(&checkpoint,root.0.join(".retained-floor.json.replacement")).unwrap();
    let (p,a,n)=records(&input);
    assert!(owner.reserve_admission(&p,&input.t0,&[],&a,&n,1000).is_err());
    assert!(owner.checkpoint_poisoned);assert_eq!(owner.floor().sequence,1);
    assert_eq!(owner.state.reservations.len(),1);assert!(owner.state.attempts.is_empty());
    assert!(owner.reserve_admission(&p,&input.t0,&[],&a,&n,1000).is_err());
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),initial);
}

#[test]
fn reservation_external_floor_rejects_restore_that_omits_reserved_history() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let initial=owner.floor();let checkpoint=initial_checkpoint(&root,&initial);owner.attach_checkpoint(&checkpoint).unwrap();
    reserve(&mut owner,&input);let floor=owner.floor();drop(owner);
    let db=rusqlite::Connection::open(root.store().join("helper.sqlite3")).unwrap();
    db.execute("DELETE FROM journal",[]).unwrap();
    db.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1",
        rusqlite::params![initial.sequence as i64,initial.digest]).unwrap();drop(db);
    assert!(Owner::open(&root.store(),&input.installation,KEY,&floor).is_err());
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),floor);
}

#[test]
fn reservation_sqlite_failure_is_poisoned_error_not_capacity_refusal() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    // Owned disposable fixture only: make the next real journal transaction
    // fail. No production setter or exception-to-refusal conversion exists.
    owner.store.reject_test_writes();
    let (p,a,n)=records(&input);let floor=owner.floor();
    assert!(owner.reserve_admission(&p,&input.t0,&[],&a,&n,1000).is_err());
    assert!(owner.store.is_poisoned());assert_eq!(owner.floor(),floor);
    assert!(owner.state.reservations.is_empty());
    assert!(owner.reserve_admission(&p,&input.t0,&[],&a,&n,1000).is_err());
}

#[test]
fn reservation_event_boundary_keeps_credited_close_reachable_after_restart() {
    let input=Inputs::new(true);let other=different(&input,1);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    assert_eq!(reserve(&mut owner,&other)["status"],"reserved");
    let receipt=owner.state.attempts[&input.key()].receipt.clone();let floor=owner.floor();drop(owner);
    // Populate genuine MAC-chained, valid empty-output events in one fixture
    // setup transaction. Reopen authenticates and replays every row normally.
    let mut db=rusqlite::Connection::open(root.store().join("helper.sqlite3")).unwrap();
    let tx=db.transaction().unwrap();let mut floor=floor;
    let event=json!({"kind":"output","key":input.key(),"stream":"stdout","bytes_hex":"","truncated":false});
    let raw=canonical(&event).unwrap();
    for sequence in floor.sequence+1..store::MAX_EVENTS {
        let mut material=sequence.to_be_bytes().to_vec();material.extend(floor.digest.as_bytes());material.extend(&raw);
        let tag=mac(&KEY,b"climax.admin.helper-journal/1\0",&material);
        tx.execute("INSERT INTO journal VALUES(?1,?2,?3,?4)",rusqlite::params![sequence as i64,floor.digest,&raw,tag.as_slice()]).unwrap();
        floor=Floor{sequence,digest:hex(&tag)};
    }
    tx.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1",rusqlite::params![floor.sequence as i64,floor.digest]).unwrap();
    tx.commit().unwrap();drop(db);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    assert_eq!(reopened.floor(),floor);assert_eq!(reopened.state.reservations.len(),1);
    assert!(reopened.state.attempts[&input.key()].recovered);
    // The last journal output refreshed the unknown receipt; derived recovery
    // itself must not allocate another sequence or change that durable receipt.
    let mut replay=State::default();for (seq,e) in &reopened.store.events {replay.apply(e,*seq).unwrap();}
    assert_ne!(replay.attempts[&input.key()].receipt,receipt);
    assert_eq!(reopened.state.attempts[&input.key()].receipt,replay.attempts[&input.key()].receipt);
    assert!(!replay.attempts[&input.key()].recovered);
    assert_eq!(replay.apply(&json!({"kind":"recovered","key":input.key()}),store::MAX_EVENTS)
        .err().unwrap().to_string(),"admin_event_capacity");
    let loser=different(&input,2);assert_eq!(reserve(&mut reopened,&loser)["status"],"refused");
    let checkpoint=initial_checkpoint(&root,&floor);reopened.attach_checkpoint(&checkpoint).unwrap();
    let (p,_,_)=records(&other);
    let closed=reopened.fence_prestart(&p,&other.t0,&[],&raw_digest(b"credited close"),1000).unwrap();
    assert_eq!(closed["floor"]["sequence"],store::MAX_EVENTS);
    assert_eq!(reopened.state.row_count(),2);assert!(reopened.state.reservations.is_empty());
    assert_eq!(reopened.evidence_for(&input.key()).unwrap().value()["state"],"unknown");
    assert!(reopened.append(other.event("consume")).is_err());
    let floor=reopened.floor();drop(reopened);
    let reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    assert_eq!(reopened.floor(),floor);assert_eq!(reopened.evidence_for(&input.key()).unwrap().value()["state"],"unknown");
}

#[test]
fn reservation_encoding_credit_is_recomputed_and_cannot_be_caller_reduced() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();reserve(&mut owner,&input);
    let event=owner.store.events.last().unwrap().1.as_ref().clone();let key=prestart::owner_key(&input.request.value()["owner"]).unwrap();
    let bound=owner.state.reservations[&key].transition_bytes;
    assert!(canonical(&input.event("consume")).unwrap().len()<=bound);assert!(bound<=store::MAX_EVENT_BYTES);
    for change in [0,bound-1,bound+1] {
        let mut changed=event.clone();changed["transition_bytes"]=json!(change);
        assert!(State::default().apply(&changed,1).is_err());
    }
    let mut replay=State {event_count:store::MAX_EVENTS-2,..State::default()};
    replay.apply(&event,store::MAX_EVENTS-1).unwrap();
    assert_eq!(replay.reservations.len(),1);
    let mut replay=State {event_count:store::MAX_EVENTS-1,..State::default()};
    assert_eq!(replay.apply(&event,store::MAX_EVENTS)
        .err().unwrap().to_string(),"admin_event_capacity");
}

#[test]
fn protected_retention_reclaims_closed_privileged_history_and_keeps_another_reservation() {
    let input=Inputs::new(true);
    let other=different(&input,1);
    let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let (plan,attempt,nonce)=records(&input);
    reserve(&mut owner,&input);
    owner.append(input.event("consume")).unwrap();
    let token=input.token(&owner);
    owner.started(&token).unwrap();
    reserve(&mut owner,&other);
    let current=owner.floor();
    let external=initial_checkpoint(&root,&current);
    owner.attach_checkpoint(&external).unwrap();
    assert!(owner.retire_finished(&plan,&input.t0,1000).is_err());
    owner.output(&token,Stream::Stdout,b"retained fixture output").unwrap();
    let finished=owner.complete(&token,Completion {exit:Exit::Unknown,exit_code:None,cleanup:true,
        residue:false,stdout_eof:false,stderr_eof:false,cancelled:false}).unwrap().value();
    assert_eq!(finished["receipt"]["facts"]["exit"],"unknown");
    assert_eq!(finished["receipt"]["facts"]["cleanup"],"proven");
    let obsolete=owner.floor();
    let count=owner.state.event_count;
    owner.retire_finished(&plan,&input.t0,1000).unwrap();
    let protected=owner.floor();
    assert_eq!(protected.sequence,obsolete.sequence+1);
    assert_eq!(owner.state.event_count,1);
    assert!(count>owner.state.event_count);
    assert!(owner.state.attempts.is_empty());
    assert_eq!(owner.state.reservations.len(),1);
    let refused=owner.reserve_admission(&plan,&input.t0,&[],&attempt,&nonce,1000).unwrap_err();
    assert_eq!(refused.to_string(),"history_unavailable");
    drop(owner);
    assert!(Owner::open(&root.store(),&input.installation,KEY,&obsolete).is_err());
    let mut owner=Owner::open(&root.store(),&input.installation,KEY,&protected).unwrap();
    owner.attach_checkpoint(&external).unwrap();
    assert_eq!(owner.state.event_count,1);
    assert_eq!(owner.state.reservations.len(),1);
    let deadline=retention::expiry(&plan).unwrap();
    owner.maintain_retention(deadline).unwrap();
    assert!(owner.state.retired.is_empty());
    assert!(owner.reserve_admission(&plan,&input.t0,&[],&attempt,&nonce,deadline-1).is_err());
    let db=rusqlite::Connection::open(root.store().join("helper.sqlite3")).unwrap();
    drop(owner);
    let rows:i64=db.query_row("SELECT count(*) FROM journal",[],|row|row.get(0)).unwrap();
    assert_eq!(rows,1);
}
