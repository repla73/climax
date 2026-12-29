//! Finite authenticated SYNTHETIC diagnostic datasets. These are not an
//! operator workload distribution, a service readiness test or a latency SLA.
use super::*;
use std::time::Instant;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    schema:String,
    families:usize,
    generations_per_family:u64,
    unrelated_results:u64,
    max_mutations:u64,
    work_budget_ms:u64,
}
fn spec()->Spec {
    let path=PathBuf::from(std::env::var_os("CLIMAX_INDEXED_MEASUREMENT_SPEC").expect("explicit finite spec"));
    let value:Spec=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(value.schema,"climax.indexed-diagnostic-dataset/1");
    assert!((1..=32).contains(&value.families));assert!(value.generations_per_family>=2);
    assert!((1..=780_000).contains(&value.work_budget_ms));assert!(value.max_mutations>0);
    let mutations=(value.families as u64).checked_mul(value.generations_per_family).unwrap()
        .checked_add(value.unrelated_results).unwrap().checked_add(1).unwrap();
    assert!(mutations<=value.max_mutations,"explicit construction mutation bound");value
}
fn event(phase:&str,started:Instant,c:&ControlAuthority,extra:Value) {
    let state=&c.store.state;let history=c.store.history_totals().unwrap();
    println!("INDEXED_MEASUREMENT:{}",json!({"phase":phase,"elapsed_ns":started.elapsed().as_nanos().to_string(),
        "sessions":state.sessions.len(),"results":state.results.len(),
        "scan_units_2s_plus_r":2*state.sessions.len()+state.results.len(),"control_revision":state.installation.control_revision,
        "protected_head":c.floor(),"retained_images":history.0,"retained_image_bytes":history.1,"extra":extra}));
}
fn context_path()->PathBuf {PathBuf::from(std::env::var_os("CLIMAX_INDEXED_MEASUREMENT_CONTEXT").expect("explicit private context"))}
fn checked_step(spec:&Spec,started:Instant,mutations:&mut u64) {
    assert!(started.elapsed().as_millis()<u128::from(spec.work_budget_ms),"partial dataset: work budget exhausted");
    *mutations=mutations.checked_add(1).unwrap();assert!(*mutations<=spec.max_mutations,"mutation budget exhausted");
}

// Ignored internal worker: external driver requires exact libtest counts,
// successful exit, and exactly one complete event. Never count alone as a
// resource acceptance pass. Real signed issuance; no synthesized history rows.
#[tokio::test]
#[ignore = "bounded diagnostic driver only; no representative-workload claim"]
async fn indexed_measurement_child() {
    let spec=spec();let phase=std::env::var("CLIMAX_INDEXED_MEASUREMENT_PHASE").expect("explicit phase");
    let started=Instant::now();let path=context_path();
    if phase=="construct" {
        assert!(!path.exists());let mut f=Coexistence::new().await;let mut mutations=0;
        checked_step(&spec,started,&mut mutations);f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
        let mut actors=Vec::new();
        for family in 0..spec.families {
            let name=format!("measured-family-{family}");
            checked_step(&spec,started,&mut mutations);let actor=f.issue(&name,1);
            assert!(f.online.f.c.indexed_session_continuity_available(&actor,f.online.clock()).unwrap());
            // Existing native credential verifier supplies canonical bindings;
            // no private credential is serialized and no reference is invented.
            actors.push(f.online.f.c.online_actor(&actor,f.online.clock()).unwrap());
            for generation in 2..=spec.generations_per_family {
                checked_step(&spec,started,&mut mutations);f.issue(&name,generation);
            }
        }
        for generation in 1..=spec.unrelated_results {
            checked_step(&spec,started,&mut mutations);
            let time=f.online.clock();f.online.f.act_at(Mutation::ApplicationGeneration{application:"measurement-unrelated".into(),generation},time).unwrap();
        }
        let state=&f.online.f.c.store.state;let index=f.online.f.c.store.lineage_index().unwrap();
        for actor in &actors {assert!(index.renewed(state,actor,f.online.clock()).unwrap().is_some(),"dataset needs real positive lineage");}
        let activation=f.online.f.activation.take().unwrap();
        let context=json!({"root":f.online.f.root,"activation":activation.path,"actors":actors,
            "family_count":spec.families,"mutations":mutations,"dataset_complete":true,
            "synthetic_diagnostic_only":true,"tls_credentials_persisted":false});
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
        file.write_all(&serde_json::to_vec(&context).unwrap()).unwrap();file.sync_all().unwrap();
        event("construct",started,&f.online.f.c,json!({"mutations":mutations,"dataset_complete":true}));
        // Activation lives only under the driver's private TMPDIR in a future
        // disposable guest. Keep it for fresh-process opens until driver exit.
        std::mem::forget(activation);return;
    }
    let context:Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(context["dataset_complete"],true);assert_eq!(context["family_count"],json!(spec.families));
    let root=PathBuf::from(context["root"].as_str().unwrap());let activation=PathBuf::from(context["activation"].as_str().unwrap());
    let mut c=ControlAuthority::open_admitted(&root.join("db"),&root.join("protected"),fixture_key(),Box::new(FixtureVerifier),&activation).unwrap();
    c.store.lineage_index().unwrap();event("cold_open_projection_ready",started,&c,json!({"service_readiness":false}));
    if phase=="cold-open" {return;}
    let phase_started=Instant::now();
    match phase.as_str() {
        "ordinary-commit"=>{
            let actor=c.local_actor(&peer()).unwrap();let revision=c.store.state.installation.control_revision;
            let generation=c.store.state.applications.get("measurement-unrelated").copied().unwrap_or(0)+1;
            let time=Time{now_ms:c.store.state.last_now_ms,uncertainty_ms:0};
            c.manage(&actor,&format!("measurement-{revision}"),revision,
                Mutation::ApplicationGeneration{application:"measurement-unrelated".into(),generation},time).unwrap();
        },
        "metadata-commit"=>{
            let revision=c.store.state.installation.control_revision;
            let mut next=c.store.state.clone();next.last_now_ms=next.last_now_ms.checked_add(1).unwrap();
            c.store.commit_recovery_metadata(next,&fixture_key()).unwrap();
            assert_eq!(c.store.state.installation.control_revision,revision);
        },
        "indexed-lookup"=>{
            let index=c.store.lineage_index().unwrap();let time=Time{now_ms:c.store.state.last_now_ms,uncertainty_ms:0};
            let actors=context["actors"].as_array().unwrap();assert_eq!(actors.len(),spec.families);
            for actor in actors {assert!(index.renewed(&c.store.state,actor,time).unwrap().is_some());}
            c.store.lineage_index().unwrap();
        },
        _=>panic!("unknown measurement phase"),
    }
    event(&phase,phase_started,&c,json!({"references":spec.families,"signed_answer_measured":false}));
}
