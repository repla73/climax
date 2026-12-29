//! Replay the existing corpus/deployment fixtures in memory. No command runs,
//! installed store is opened, or synthetic fact is represented as qualification.
use super::*;
use crate::model::{deployment_tests::Fixture,SyntheticContext};
use climax_contracts::{canonical::hex,wire::digest};

fn complete_with_batches(f:&Fixture,batches:usize)->State {
    let mut source=State::default();let mut events=vec![];
    f.complete(&mut source,&mut events);
    let mut replay=State::default();
    for event in events {
        if event["kind"]=="command_exit" {
            for _ in 0..batches {
                replay.apply(replay.sequence+1,&json!({"kind":"output","key":f.key(),
                    "stdout_hex":"61","stderr_hex":"","truncated":false}),&f.ctx).unwrap();
            }
        }
        replay.apply(replay.sequence+1,&event,&f.ctx).unwrap();
    }
    replay
}
fn collect(state:&mut State,f:&Fixture,cursor:u64,id:&str,rejected:bool) {
    let a=state.attempt(&f.key()).unwrap();
    let q=json!({"schema":"climax.supervisor-request/1","action":"collect","owner":a.plan.value()["owner"],
        "attempt_id":a.attempt_id,"plan_hex":hex(a.plan.original_bytes()),
        "plan_digest":digest("plan",a.plan.value()).unwrap(),"permit_hex":null,"cursor":cursor,"request_id":id});
    let event=json!({"kind":"control","request":String::from_utf8(canonical(&q).unwrap()).unwrap(),
        "t0_hex":hex(a.t0.original_bytes()),"now_ms":2000,"rejected":rejected});
    state.apply(state.sequence+1,&event,&f.ctx).unwrap();
}

#[test]
fn every_retained_attempt_keeps_exact_original_order_and_replayed_facts() {
    let f=Fixture::new("old-operation");let mut state=complete_with_batches(&f,0);
    let next=Fixture::new("new-operation");
    state.apply(state.sequence+1,&next.prepare(),&next.ctx).unwrap();
    let bounds=completion_bounds(&state).unwrap();
    let rows=bounds["attempts"].as_array().unwrap();
    assert_eq!(bounds["schema"],"climax.supervisor-completion-bounds/1");
    assert_eq!(rows.iter().map(|r|r["original"].clone()).collect::<Vec<_>>(),
        state.attempts.values().map(|a|original(&a.plan,&a.t0)).collect::<Vec<_>>());
    assert_eq!(rows.len(),2);
    let old=rows.iter().find(|r|r["attempt_id"]=="old-operation").unwrap();
    assert_eq!(old["commands"],1);assert_eq!(old["commands_started"],1);assert_eq!(old["commands_completed"],1);
    for flag in ["finished","permit_issued","permit_consumed","receipt_present","output_proven","cleanup_proven","residue_none"] {
        assert_eq!(old[flag],true,"{flag}");
    }
    let prepared=rows.iter().find(|r|r["attempt_id"]=="new-operation").unwrap();
    assert_eq!(prepared["state"],"prepared");assert_eq!(prepared["finished"],false);
    assert_eq!(prepared["commands_started"],0);assert_eq!(prepared["permit_consumed"],false);
    assert_eq!(prepared["receipt_present"],false);assert_eq!(prepared["output_proven"],false);
}

#[test]
fn old_short_read_batches_are_counted_without_coalescing_or_retrieval_inference() {
    let f=Fixture::new("old-batches");let mut state=complete_with_batches(&f,70);
    let before=completion_bounds(&state).unwrap();
    assert_eq!(before["attempts"][0]["retained_batches"],70);
    assert_eq!(before["attempts"][0]["uncollected_batches"],70);
    collect(&mut state,&f,0,"first",false);
    collect(&mut state,&f,0,"repeat",false);
    collect(&mut state,&f,1,"rejected",true);
    collect(&mut state,&f,70,"random-eof",false);
    let sequence=state.sequence;let bytes=state.attempt(&f.key()).unwrap().stdout.clone();
    let bounds=completion_bounds(&state).unwrap();let row=&bounds["attempts"][0];
    assert_eq!(row["retained_batches"],70);assert_eq!(row["uncollected_batches"],69);
    assert_eq!(row["eof_collected"],true); // Still no durable broker collection proof.
    assert_eq!(row["control_exchanges"]["collect"],4);
    assert_eq!(row["successful_controls"]["collect"],3);
    assert_eq!(row["stdout_retained_bytes"],70);assert_eq!(row["stderr_retained_bytes"],0);
    assert_eq!(state.sequence,sequence);assert_eq!(state.attempt(&f.key()).unwrap().stdout,bytes);
}

#[test]
fn historical_sixty_four_command_plan_is_not_replaced_by_new_admission_limit() {
    let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let mut plan=corpus["fixtures"]["plan"].clone();let mut t0=corpus["fixtures"]["t0"].clone();
    plan["invocation"]["commands"]=json!(vec![plan["invocation"]["commands"][0].clone();64]);
    plan["material_inputs"]=json!([]);
    plan["invocation_digest"]=json!(digest("invocation",&plan["invocation"]).unwrap());
    plan["bounds"]["native_privilege"]=json!("host_user");plan["bounds"]["trust"]=json!("trusted_host");
    plan["bounds"]["limits"]["memory_bytes"]=json!(67108864);
    t0["plan_digest"]=json!(digest("plan",&plan).unwrap());t0["invocation_digest"]=plan["invocation_digest"].clone();
    let ctx=SyntheticContext::decode_online(&canonical(&json!({"schema":"climax.supervisor-online-context/1",
        "writer":plan["components"]["supervisor"],"peer":plan["components"]["broker"],"identity":plan["identity"],
        "root":plan["invocation"]["cwd"]["path"],"run_as":plan["bounds"]["run_as"],
        "profile_digest":plan["bounds"]["profile_digest"]})).unwrap()).unwrap();
    let mut state=State::default();
    state.apply(1,&json!({"kind":"prepare","plan_hex":hex(&canonical(&plan).unwrap()),
        "t0_hex":hex(&canonical(&t0).unwrap()),"attempt_id":"old-sixty-four"}),&ctx).unwrap();
    let bounds=completion_bounds(&state).unwrap();
    assert_eq!(bounds["attempts"][0]["commands"],64);
    assert_eq!(bounds["attempts"][0]["stdout_limit_bytes"],plan["bounds"]["limits"]["stdout_bytes"]);
}

#[test]
fn unmatched_retained_exchange_fails_instead_of_omitting_history() {
    let f=Fixture::new("bound-original");let mut state=complete_with_batches(&f,1);
    collect(&mut state,&f,0,"first",false);
    let (key,value)=state.exchanges.pop_first().unwrap();
    state.exchanges.insert(format!("{}:{}","0".repeat(64),key),value);
    assert!(completion_bounds(&state).is_err());
}
