//! Real two-command supervisor regression, with no filesystem watcher.
//!
//! Run this ignored test alone (`--test-threads=1`) as an unprivileged Linux
//! user with pidfds, openat2 and the normal native runtime prerequisites.
//! CLIMAX_TEST_ROOT must name an owned canonical 0700 disposable directory.
//! CLIMAX_CONTINUATION_FIXTURE_BINARY names the built climax-supervisor-fixture
//! (at most 32 MiB, because the real preparation bound covers both commands).
//! CLIMAX_QUALIFICATION_VERITY_AUTHORITY names an existing disposable execution
//! authority JSON under that root. Its read-only fs-verity generation must
//! already contain the exact fixture binary as an executable object; its root
//! and control paths must also be under CLIMAX_TEST_ROOT. Provision that fixture
//! with the existing verity tooling before this test. This test never mounts,
//! provisions or modifies the execution store and has no fs-verity bypass.
//! Only the synthetic plan/permit and package qualification are fixtures: the
//! supervisor, physical journal, process starts and WriterAdmission are real.
use super::*;
use climax_contracts::canonical::{canonical, raw_digest};
use climax_ipc::production::WriterAdmission;
use std::{fs, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::{Path, PathBuf}};

#[path = "../../ipc/tests/support/activation_fixture.rs"]
mod activation_fixture;

struct Scratch(PathBuf);
impl Scratch {
    fn new(base: &Path, case: &str) -> Self {
        let path = base.join(format!("continuation-{}-{case}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::write(path.join("TASK-OWNED-M05"), b"Climax M05 disposable process tests only\n").unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn material(authority: &Value, source: &str, index: usize) -> Value {
    let generation = &authority["generation"];
    let matches = generation["objects"].as_object().unwrap().iter()
        .filter(|(_, value)| value["role"] == "executable" && value["source_sha256"] == source)
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "fixture image must already be uniquely authorized by the disposable verity store");
    let (object, descriptor) = matches[0];
    let schema = if authority["policy"]["schema"] == "climax.execution-store/3" {
        "climax.execution-binding/2"
    } else { "climax.execution-binding/1" };
    let mut binding = descriptor.clone();
    for (name, value) in json!({"schema":schema,"store_id":generation["store_id"],
        "generation_id":generation["generation_id"],"generation_sha256":raw_digest(&canonical(generation).unwrap()),
        "candidate_sha256":generation["candidate_sha256"],"activation_sha256":authority["head_sha256"],
        "object_id":object,"policy_sha256":raw_digest(&canonical(&authority["policy"]).unwrap()),
        "filesystem_uuid":authority["policy"]["filesystem_uuid"],"physical_generation":authority["physical"]["generation"],
        "physical_object":authority["physical"]["objects"][object]}).as_object().unwrap() {
        binding[name] = value.clone();
    }
    json!({"ref":format!("{schema}/{index}"),"digest":raw_digest(&canonical(&binding).unwrap())})
}

fn inputs(root: &Path, authority: &Value, binary: &Path) -> (SyntheticContext, Value, Value, Value) {
    inputs_for(root, authority, binary, "count", 2)
}
fn inputs_for(root: &Path, authority: &Value, binary: &Path, mode: &str, count: usize) -> (SyntheticContext, Value, Value, Value) {
    bound_inputs(root, authority, binary, mode, count, false)
}
fn bound_inputs(root: &Path, authority: &Value, binary: &Path, mode: &str, count: usize, fresh: bool)
    -> (SyntheticContext, Value, Value, Value) {
    let corpus: Value = serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let fixtures = &corpus["fixtures"];
    let mut plan = fixtures["plan"].clone();
    let image = root.join("fixture");
    if fresh {
        plan["operation_id"] = json!("operation-next");
        plan["owner"]["operation_id"] = plan["operation_id"].clone();
        plan["retry"]["key"] = json!("key-next");
    } else {
        fs::copy(binary, &image).unwrap();
        fs::set_permissions(&image, fs::Permissions::from_mode(0o500)).unwrap();
    }
    assert!(fs::metadata(&image).unwrap().len() <= 32 * 1024 * 1024,
        "build a smaller fixture image; two commands share the real 64 MiB preparation bound");
    let source = raw_digest(&fs::read(&image).unwrap());
    let profile = raw_digest(b"M05 synthetic continuation regression");
    plan["identity"]["run_as"]["ref"] = json!(format!("uid-{}", rustix::process::geteuid().as_raw()));
    plan["identity"]["workspace"]["root_identity"] = json!(native::root_identity(root).unwrap());
    plan["identity"]["profile"]["ref"] = json!("m05-disposable-host-user");
    plan["identity"]["profile"]["policy_digest"] = json!(profile);
    plan["components"]["supervisor"]["build_digest"] = json!(raw_digest(&fs::read(std::env::current_exe().unwrap()).unwrap()));
    plan["components"]["supervisor"]["store_uuid"] = json!(format!("continuation-{}", &raw_digest(root.as_os_str().as_encoded_bytes())[..32]));
    let command = json!({"kind":"exec","executable":image,"executable_digest":source,
        "argv":["literal-argv-zero","--climax-m05-fixture",mode,"0"]});
    plan["invocation"]["commands"] = json!(vec![command; count]);
    plan["invocation"]["cwd"] = json!({"path":root,"root_identity":plan["identity"]["workspace"]["root_identity"]});
    plan["invocation"]["environment"] = json!([]);
    plan["material_inputs"] = json!((0..count).map(|i| material(authority, &source, i)).collect::<Vec<_>>());
    let now = native::now_ms().unwrap();
    plan["bounds"]["run_as"] = plan["identity"]["run_as"]["ref"].clone();
    plan["bounds"]["profile_digest"] = json!(profile);
    plan["bounds"]["native_privilege"] = json!("host_user");
    plan["bounds"]["trust"] = json!("trusted_host");
    plan["bounds"]["effects"] = json!(["observe", "workspace_mutate"]);
    plan["bounds"]["limits"]["memory_bytes"] = json!(268435456);
    plan["bounds"]["limits"]["pids"] = json!(4096);
    plan["bounds"]["limits"]["wall_ms"] = json!(10000);
    plan["bounds"]["lifetime"]["deadline_ms"] = json!(now + 600000);
    plan["authority"]["grant"]["not_before_ms"] = json!(now - 1000);
    plan["authority"]["grant"]["expires_ms"] = json!(now + 600000);
    plan["authority"]["max_grant_lifetime_ms"] = json!(700000);
    for field in ["local_ceiling", "workspace_ceiling", "run_as_ceiling"] {
        plan["authority"][field] = plan["bounds"].clone();
    }
    plan["authority"]["grant"]["ceiling"] = plan["bounds"].clone();
    plan["created_ms"] = json!(now - 100);
    plan["invocation_digest"] = json!(digest("invocation", &plan["invocation"]).unwrap());
    let request = json!({"schema":"climax.public-request/1","retry":plan["retry"],"target_identity":plan["identity"],
        "invocation":plan["invocation"],"bounds":plan["bounds"]});
    plan["request_fingerprint"] = json!(digest("request", &request).unwrap());
    let mut t0 = fixtures["t0"].clone();
    t0["retry_slot"] = json!(crate::decisions::retry_slot(&plan["retry"]).unwrap());
    t0["request_fingerprint"] = plan["request_fingerprint"].clone();
    let mut permit = fixtures["t1"].clone();
    for value in [&mut t0, &mut permit] {
        value["owner"] = plan["owner"].clone();
        value["identity"] = plan["identity"].clone();
        value["plan_digest"] = json!(digest("plan", &plan).unwrap());
        value["invocation_digest"] = plan["invocation_digest"].clone();
    }
    if fresh {
        permit["nonce"] = json!("nonce-next");
        permit["attempt_id"] = json!("attempt-next");
    }
    permit["endpoint"] = plan["components"]["supervisor"].clone();
    permit["not_before_ms"] = json!(now - 100);
    permit["expires_ms"] = json!(now + 30000);
    let context = SyntheticContext::decode(&canonical(&json!({"schema":"climax.m05-synthetic/1",
        "writer":plan["components"]["supervisor"],"peer":plan["components"]["broker"],"identity":plan["identity"],
        "root":root,"run_as":plan["bounds"]["run_as"],"profile_digest":profile,"execution_store":authority})).unwrap()).unwrap();
    (context, plan, t0, permit)
}

async fn exercise(base: &Path, authority: &Value, binary: &Path, changed: bool) {
    let scratch = Scratch::new(base, if changed { "changed" } else { "unchanged" });
    let (context, plan, t0, permit) = inputs(&scratch.0, authority, binary);
    let activation = activation_fixture::ActivationFixture::new("supervisor", context.writer().clone(),
        json!({"sequence":0,"digest":"0".repeat(64)}), &["supervisor.physical-journal/1"],
        &["supervisor.physical-journal/1"], &["original-owner-status/1"]);
    let gate = WriterAdmission::open(&activation.path, "supervisor", context.writer()).unwrap();
    // Exactly one slice is checked, then no watch or background maintenance is
    // run. The retained file below is still outside those ancestor-only slices.
    let mut cursor = 0;
    gate.check_background(&mut cursor, usize::MAX).unwrap();
    let store = ReceiptStore::create(&scratch.0.join("receipts"), context.clone()).unwrap();
    let mut supervisor = Supervisor::new(store, None).unwrap();
    let t0_hex = hex(&canonical(&t0).unwrap());
    for action in ["prepare", "start"] {
        let wire = json!({"schema":"climax.supervisor-request/1","action":action,"owner":plan["owner"],
            "attempt_id":permit["attempt_id"],"plan_hex":hex(&canonical(&plan).unwrap()),
            "plan_digest":digest("plan", &plan).unwrap(),"permit_hex":if action == "start" {Some(hex(&canonical(&permit).unwrap()))} else {None},
            "cursor":0,"request_id":format!("continuation-{action}")});
        supervisor.handle(context.peer(), &t0_hex, &canonical(&wire).unwrap(), &[]).unwrap();
    }
    assert!(supervisor.active(), "the first command must really launch");
    let attempt_key = key(&plan["owner"], permit["attempt_id"].as_str().unwrap()).unwrap();
    let mut poll = json!({"schema":"climax.supervisor-request/1","action":"collect","owner":plan["owner"],
        "attempt_id":permit["attempt_id"],"plan_digest":digest("plan",&plan).unwrap(),
        "cursor":0,"request_id":"poll-at-tail"});
    let floor_before = supervisor.store().floor().value();
    let pending = supervisor.online_observation(&attempt_key, &poll);
    poll["cursor"] = json!(1);
    let ahead = supervisor.online_observation(&attempt_key, &poll);
    let unchanged = supervisor.store().floor().value() == floor_before;
    if changed {
        let victim = activation.root.join("releases").join(activation.value["fallback"].as_str().unwrap()).join("fixture.txt");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&victim, b"changed retained package").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o400)).unwrap();
        gate.check_background(&mut cursor, usize::MAX).unwrap();
        assert_eq!(gate.check().unwrap_err(), "activation_changed");
    }
    let mut admissions = 0;
    let mut denied = false;
    let deadline = Instant::now() + Duration::from_secs(12);
    while supervisor.active() && Instant::now() < deadline {
        supervisor.tick_checked(|| {
            admissions += 1;
            let result = gate.check();
            denied |= result.is_err();
            result
        }).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let finished = !supervisor.active();
    // Even a failing assertion below must not leave a live fixture process.
    supervisor.shutdown().await.unwrap();
    assert!(finished, "fixture did not reach physical completion before the bounded test deadline");
    assert_eq!(admissions, 1, "a two-command sequence has exactly one continuation gate");
    assert_eq!(denied, changed);
    let expected = if changed { 1 } else { 2 };
    assert_eq!(fs::read_to_string(scratch.0.join("starts")).unwrap().lines().count(), expected,
        "only admitted fixture commands may write a start marker");
    let attempt = supervisor.store().state().attempt(&key(&plan["owner"], permit["attempt_id"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(pending.unwrap_err(), "output_pending");
    assert_eq!(ahead.unwrap_err(), "outcome_unknown");
    assert!(unchanged, "reading the live tail changed the physical journal");
    if !changed {
        poll["cursor"] = json!(attempt.batches.len());
        let eof = supervisor.online_observation(&attempt_key, &poll).unwrap();
        assert_eq!(eof["response"]["output"]["eof"], true);
        assert_eq!(eof["receipt"]["facts"]["output"], "proven");
    }
    assert_eq!(attempt.command_exits.len(), expected);
    assert_eq!(attempt.native.as_ref().unwrap().as_array().unwrap().len(), expected);
    assert_eq!(attempt.state, if changed { "unknown" } else { "exited" });
}

#[test]
#[ignore = "requires an explicitly provisioned disposable read-only fs-verity fixture; run alone as non-root Linux"]
fn unswept_package_change_prevents_actual_second_command_without_a_watcher() {
    let base = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("disposable test root required"));
    crate::storage::check_root(&base).unwrap();
    let path = PathBuf::from(std::env::var_os("CLIMAX_QUALIFICATION_VERITY_AUTHORITY").expect("disposable verity authority required"));
    assert!(path.starts_with(&base) && path.canonicalize().unwrap() == path);
    let authority: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    for name in ["root", "control"] {
        let path = Path::new(authority[name].as_str().unwrap());
        assert!(path.starts_with(&base) && path.canonicalize().unwrap() == path, "disposable fixture paths only");
    }
    let binary = PathBuf::from(std::env::var_os("CLIMAX_CONTINUATION_FIXTURE_BINARY").expect("built climax-supervisor-fixture required"));
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        exercise(&base, &authority, &binary, false).await;
        exercise(&base, &authority, &binary, true).await;
        for (count,mode) in [(1,"count"),(2,"count"),(1,"signal")] {exercise_exit_race(&base,&authority,&binary,count,mode).await;}
    });
}

// Hold the writer after a real normal exit. The same stop request must
// fence a remaining command but cannot claim to have terminated the last.
async fn exercise_exit_race(base:&Path, authority:&Value, binary:&Path, count:usize, mode:&str) {
    let scratch=Scratch::new(base, "exit-race");
    let root=scratch.0.join("receipts");
    let (context,plan,t0,permit)=inputs_for(&scratch.0,authority,binary,mode,count);
    let mut supervisor=Supervisor::new(ReceiptStore::create(&root,context.clone()).unwrap(),None).unwrap();
    let t0_hex=hex(&canonical(&t0).unwrap());
    let permit_id=raw_digest(&canonical(&permit).unwrap());
    for action in ["prepare","start"] {
        let wire=json!({"schema":"climax.supervisor-request/1","action":action,"owner":plan["owner"],
            "attempt_id":permit["attempt_id"],"plan_hex":hex(&canonical(&plan).unwrap()),
            "plan_digest":digest("plan",&plan).unwrap(),"permit_hex":if action=="start" {Some(hex(&canonical(&permit).unwrap()))} else {None},
            "cursor":0,"request_id":format!("exit-race-{action}")});
        supervisor.handle(context.peer(),&t0_hex,&canonical(&wire).unwrap(),&[]).unwrap();
    }
    let limit=Instant::now()+Duration::from_secs(6);
    loop {
        assert!(Instant::now()<limit);
        if let Some(exit)=supervisor.active.as_ref().unwrap().running.exit().unwrap(){
            assert_eq!(exit,if mode=="count" {"zero"} else {"signal"});break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(supervisor.active_stop.notify(&permit_id,false).unwrap());
    while supervisor.active(){
        assert!(Instant::now()<limit);
        supervisor.tick().await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let id=key(&plan["owner"],permit["attempt_id"].as_str().unwrap()).unwrap();
    let a=supervisor.store.state().attempt(&id).unwrap();
    assert!(a.cancelled);
    assert_eq!(a.command_exit_codes,[if mode=="count" {Some(0)} else {None}]);
    assert_eq!(a.native.as_ref().unwrap().as_array().unwrap().len(),1);
    if mode=="count" {assert_eq!(fs::read_to_string(scratch.0.join("starts")).unwrap().lines().count(),1);}
    let receipt=a.receipt.clone().unwrap();
    let facts=&receipt.value()["facts"];
    assert_eq!(facts["cancel"],if count==1 {"none"} else {"confirmed"});
    assert_eq!(facts["cleanup"],"proven");
    assert_eq!(facts["exit"],if count==2 {"unknown"} else if mode=="count" {"zero"} else {"signal"});
    if count==1 {assert!(!supervisor.active_stop.notify(&permit_id,false).unwrap());}
    let floor=supervisor.store.floor();
    drop(supervisor);
    let state=ReceiptStore::open(&root,context,&floor).unwrap();
    assert_eq!(state.state().attempt(&id).unwrap().receipt.as_ref(),Some(&receipt));
    eprintln!("EXIT_RACE commands={count} started=1 mode={mode} cancel={} reopened=true",facts["cancel"]);
}

#[test]
fn monitor_forwards_escalation() {
    use std::io::Read;
    let (sender,mut receiver)=std::os::unix::net::UnixStream::pair().unwrap();
    let mut target=native::StopTarget::Monitor(sender);
    target.signal(false).unwrap();
    target.signal(true).unwrap();
    drop(target);
    let mut bytes=Vec::new();
    receiver.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes,b"TK");
}

async fn fresh_after_exclusion(s: &mut Supervisor, root: &Path, authority: &Value, binary: &Path) {
    let (context, plan, t0, permit) = bound_inputs(root, authority, binary, "count", 1, true);
    let t0_hex = hex(&canonical(&t0).unwrap());
    for action in ["prepare", "start"] {
        let request = json!({"schema":"climax.supervisor-request/1","action":action,"owner":plan["owner"],
            "attempt_id":permit["attempt_id"],"plan_hex":hex(&canonical(&plan).unwrap()),
            "plan_digest":digest("plan",&plan).unwrap(),
            "permit_hex":if action=="start" {Some(hex(&canonical(&permit).unwrap()))} else {None},
            "cursor":0,"request_id":format!("fresh-{action}")});
        s.handle(context.peer(), &t0_hex, &canonical(&request).unwrap(), &[]).unwrap();
    }
    assert!(s.active());
    let limit = Instant::now() + Duration::from_secs(12);
    while s.active() && Instant::now() < limit {
        s.tick().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    s.shutdown().await.unwrap();
    let next = s.store().state().attempt(&key(&plan["owner"], "attempt-next").unwrap()).unwrap();
    assert_eq!(next.state, "exited");
    assert_eq!(next.command_exits, ["zero"]);
    assert!(next.physical_cleanup_proven());
}

async fn exercise_launch_deadline(base: &Path, authority: &Value, binary: &Path, boundary: &str) {
    let scratch = Scratch::new(base, boundary);
    let (context, plan, t0, permit) = inputs(&scratch.0, authority, binary);
    let store = ReceiptStore::create(&scratch.0.join("receipts"), context.clone()).unwrap();
    let mut supervisor = Supervisor::new(store,
        (boundary == "post-spawn-setup").then(|| "pidfd-failure".to_string())).unwrap();
    supervisor.birth_exclusion_enabled = !matches!(boundary, "legacy-expired" | "valid-deadline");
    let _ = crate::launch_failure::take_reports();
    let t0_hex = hex(&canonical(&t0).unwrap());
    let request = |action: &str| canonical(&json!({"schema":"climax.supervisor-request/1",
        "action":action,"owner":plan["owner"],"attempt_id":permit["attempt_id"],
        "plan_hex":hex(&canonical(&plan).unwrap()),"plan_digest":digest("plan",&plan).unwrap(),
        "permit_hex":if action=="start" {Some(hex(&canonical(&permit).unwrap()))} else {None},
        "cursor":0,"request_id":format!("deadline-{boundary}-{action}")})).unwrap();
    supervisor.handle(context.peer(), &t0_hex, &request("prepare"), &[]).unwrap();
    let expired = plan["bounds"]["lifetime"]["deadline_ms"].as_u64().unwrap();
    // Only the new physical-deadline observation is controlled. Preparation,
    // T1 validation, actual journal consumption and all kernel/material gates
    // use their real clocks. Thus a setup rejection cannot pass this regression.
    let (result, mut gate_checks) = if matches!(boundary, "after-consumption" | "legacy-expired") {
        let clock = crate::launch_deadline::test_check_time(expired, Instant::now());
        let result = supervisor.handle(context.peer(), &t0_hex, &request("start"), &[]);
        (result, clock.observations())
    } else if boundary == "after-command-setup" {
        // Entry is live; only the second, final pre-spawn observation expires.
        let clock = crate::launch_deadline::test_check_sequence(
            native::now_ms().unwrap(), expired, Instant::now());
        let result = supervisor.handle(context.peer(), &t0_hex, &request("start"), &[]);
        (result, clock.observations())
    } else { (supervisor.handle(context.peer(), &t0_hex, &request("start"), &[]), 0) };
    let was_active = supervisor.active();
    let key = key(&plan["owner"], permit["attempt_id"].as_str().unwrap()).unwrap();
    let consumed = supervisor.store().state().attempt(&key).unwrap().consumption.is_some();
    let mut admissions = 0;
    let stop = Instant::now() + Duration::from_secs(12);
    while supervisor.active() && Instant::now() < stop {
        let _clock = if boundary == "continuation" {
            Some(crate::launch_deadline::test_check_time(expired, Instant::now()))
        } else { None };
        let tick = supervisor.tick_checked(|| { admissions += 1; Ok(()) }).await;
        gate_checks += _clock.as_ref().map_or(0, |clock| clock.observations());
        if let Err(error) = tick {
            supervisor.shutdown().await.unwrap();
            panic!("deadline fixture tick failed before its assertions: {error}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let finished = !supervisor.active();
    // Clean every real child before assertions, including an unfixed-subject
    // regression that unexpectedly spawned. Never leave a failing fixture live.
    supervisor.shutdown().await.unwrap();
    result.unwrap();assert!(consumed, "real T1 consumption is a prerequisite");
    assert!(finished, "physical fixture did not finish within its watchdog");
    let attempt = supervisor.store().state().attempt(&key).unwrap();
    if boundary == "post-spawn-setup" {
        assert!(!was_active && attempt.native.is_none());
        assert_eq!(attempt.state, "unknown");
        assert_eq!(attempt.receipt.as_ref().unwrap().value()["facts"]["cleanup"], "unknown");
        assert_eq!(attempt.receipt.as_ref().unwrap().value()["facts"]["residue"], "unknown");
        assert!(supervisor.fenced && !supervisor.update_quiescent());
        // Even a valid digest cannot convert post-spawn uncertainty.
        let mut snapshot = supervisor.store().state().clone();
        let event = json!({"kind":"birth_excluded","key":key,
            "consumption_digest":attempt.receipt.as_ref().unwrap().value()["consumption_digest"]});
        assert!(crate::model::event_capabilities(&event).unwrap()
            .iter().any(|name| name == "supervisor.birth-exclusion/1"));
        let seq = supervisor.store().floor().sequence + 1;
        assert!(snapshot.apply(seq, &event, &context).is_err());
        let before = fs::read(scratch.0.join("starts")).ok();
        supervisor.handle(context.peer(), &t0_hex, &request("start"), &[]).unwrap();
        assert!(!supervisor.active());
        assert_eq!(fs::read(scratch.0.join("starts")).ok(), before);
    } else if boundary == "legacy-expired" {
        assert_eq!(gate_checks, 1);
        assert!(!was_active && attempt.native.is_none() && !scratch.0.join("starts").exists());
        assert!(supervisor.fenced && !supervisor.update_quiescent());
        assert!(attempt.consumption.is_some() && !attempt.physical_cleanup_proven());
        let floor = supervisor.store().floor();
        drop(supervisor);
        let recovered = Supervisor::new(ReceiptStore::open(&scratch.0.join("receipts"),
            context.clone(), &floor).unwrap(), None).unwrap();
        assert!(recovered.fenced && !recovered.update_quiescent());
    } else if boundary == "after-consumption" || boundary == "after-command-setup" {
        assert_eq!(gate_checks, if boundary == "after-command-setup" { 2 } else { 1 },
            "the intended physical gate, not an earlier setup rejection, must be reached");
        assert!(!was_active, "an expired physical gate must not create a child");
        assert!(!scratch.0.join("starts").exists());assert!(attempt.native.is_none());
        assert_eq!(attempt.state, "unknown", "spent consumption must not be retried or relabeled unspent");
        assert!(attempt.physical_cleanup_proven() && !supervisor.fenced);
        assert_eq!(attempt.batch(0).unwrap()["eof"], true);
        let receipt = attempt.receipt.as_ref().unwrap().value().clone();
        assert_eq!(receipt["facts"]["start"], "possible_start");
        assert_eq!(receipt["facts"]["exit"], "unknown");
        let floor = supervisor.store().floor();
        drop(supervisor);
        let mut supervisor = Supervisor::new(ReceiptStore::open(&scratch.0.join("receipts"),
            context.clone(), &floor).unwrap(), None).unwrap();
        assert!(supervisor.update_quiescent() && !supervisor.fenced);
        let attempt = supervisor.store().state().attempt(&key).unwrap();
        assert_eq!(attempt.receipt.as_ref().unwrap().value(), &receipt);
        assert!(attempt.consumption.is_some());
        // Exact replay returns the committed exchange without starting again.
        supervisor.handle(context.peer(), &t0_hex, &request("start"), &[]).unwrap();
        assert!(!supervisor.active() && !scratch.0.join("starts").exists());
        fresh_after_exclusion(&mut supervisor, &scratch.0, authority, binary).await;
        assert_eq!(fs::read_to_string(scratch.0.join("starts")).unwrap().lines().count(), 1);
    } else {
        assert!(was_active, "positive prerequisite: the first real command launched");
        let expected = if boundary == "continuation" { 1 } else { 2 };
        assert_eq!(gate_checks, if boundary == "continuation" { 1 } else { 0 });
        assert_eq!(admissions, 1, "the continuation admission was really reached");
        assert_eq!(fs::read_to_string(scratch.0.join("starts")).unwrap().lines().count(), expected);
        assert_eq!(attempt.command_exits.len(), expected);
        assert_eq!(attempt.native.as_ref().unwrap().as_array().unwrap().len(), expected);
        assert_eq!(attempt.state, if boundary == "continuation" { "unknown" } else { "exited" });
        if boundary == "continuation" {
            // An expired gate reached before spawn proves only that the suffix
            // was skipped. The prefix, T1 consumption and unknown aggregate stay.
            let facts = &attempt.receipt.as_ref().unwrap().value()["facts"];
            assert_eq!(facts["exit"], "unknown");
            assert_eq!(facts["cleanup"], "proven");
            assert_eq!(facts["residue"], "none");
            assert_eq!(facts["output"], "proven");
            assert_eq!(attempt.batch(attempt.batches.len() as u64).unwrap()["eof"], true);
            assert!(supervisor.update_quiescent() && !supervisor.fenced);
            let floor = supervisor.store().floor();
            drop(supervisor);
            let reopened = ReceiptStore::open(&scratch.0.join("receipts"), context.clone(), &floor).unwrap();
            let mut recovered = Supervisor::new(reopened, None).unwrap();
            assert!(recovered.update_quiescent() && !recovered.fenced);
            let original = recovered.store().state().attempt(&key).unwrap();
            assert_eq!(original.state, "unknown");
            assert!(original.consumption.is_some() && original.physical_cleanup_proven());
            recovered.handle(context.peer(), &t0_hex, &request("start"), &[]).unwrap();
            assert!(!recovered.active());
            assert_eq!(fs::read_to_string(scratch.0.join("starts")).unwrap().lines().count(), 1);
            fresh_after_exclusion(&mut recovered, &scratch.0, authority, binary).await;
            assert_eq!(fs::read_to_string(scratch.0.join("starts")).unwrap().lines().count(), 2);
        }
    }
    let reports = crate::launch_failure::take_reports();
    if boundary == "valid-deadline" {
        assert!(reports.is_empty(), "successful launch must not emit a failure");
    } else {
        assert_eq!(reports.len(), 1, "one diagnostic, no replay diagnostic");
        let report = &reports[0];
        assert_eq!(report["attempt_sha256"], raw_digest(key.as_bytes()));
        assert_eq!(report["command_index"], if boundary == "continuation" { 1 } else { 0 });
        if boundary == "post-spawn-setup" {
            assert_eq!(report["stage"], "native_post_spawn");
            assert_eq!(report["category"], "injected_setup_failure");
        } else {
            assert_eq!(report["stage"], "native_deadline");
            assert_eq!(report["category"], "authority_denied");
        }
    }
}

#[test]
#[ignore = "requires the existing disposable read-only fs-verity continuation fixture; run alone as non-root Linux"]
fn physical_deadlines_survive_consumption_and_continuation_without_new_birth() {
    let base = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("disposable test root required"));
    crate::storage::check_root(&base).unwrap();
    let path = PathBuf::from(std::env::var_os("CLIMAX_QUALIFICATION_VERITY_AUTHORITY").expect("disposable verity authority required"));
    assert!(path.starts_with(&base) && path.canonicalize().unwrap() == path);
    let authority: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for name in ["root", "control"] {
        let path = Path::new(authority[name].as_str().unwrap());
        assert!(path.starts_with(&base) && path.canonicalize().unwrap() == path);
    }
    let binary = PathBuf::from(std::env::var_os("CLIMAX_CONTINUATION_FIXTURE_BINARY").expect("built fixture image required"));
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        exercise_launch_deadline(&base, &authority, &binary, "valid-deadline").await;
        exercise_launch_deadline(&base, &authority, &binary, "legacy-expired").await;
        exercise_launch_deadline(&base, &authority, &binary, "after-consumption").await;
        exercise_launch_deadline(&base, &authority, &binary, "after-command-setup").await;
        exercise_launch_deadline(&base, &authority, &binary, "post-spawn-setup").await;
        exercise_launch_deadline(&base, &authority, &binary, "continuation").await;
    });
}

#[test]
#[ignore = "requires an owned disposable read-only fs-verity fixture; run alone"]
fn issued_stop_interrupts_precommit_writer_and_settles_original() {
    use std::sync::{Arc, mpsc};
    use rustix::process::{Pid, PidfdFlags, WaitId, WaitIdOptions};
    use std::os::fd::AsFd;

    let base = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
    let source = PathBuf::from(std::env::var_os("CLIMAX_QUALIFICATION_VERITY_AUTHORITY").unwrap());
    assert!(source.starts_with(&base) && source.canonicalize().unwrap() == source);
    let authority: Value = serde_json::from_slice(&fs::read(source).unwrap()).unwrap();
    for name in ["root", "control"] { assert!(Path::new(authority[name].as_str().unwrap()).starts_with(&base)); }
    let binary = PathBuf::from(std::env::var_os("CLIMAX_CONTINUATION_FIXTURE_BINARY").unwrap());
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        for stage in ["sqlite_commit","book_prepare","before_stop_bind"] {
        let scratch = Scratch::new(&base, stage);
        let (context, plan, t0, permit) = inputs_for(&scratch.0,&authority,&binary,"ignore-term",1);
        let activation = activation_fixture::ActivationFixture::new("supervisor",context.writer().clone(),
            json!({"sequence":0,"digest":"0".repeat(64)}), &["supervisor.physical-journal/1"],
            &["supervisor.physical-journal/1"], &["original-owner-issued-cancel/1"]);
        let gate = WriterAdmission::open(&activation.path, "supervisor", context.writer()).unwrap();
        let root = scratch.0.join("receipts");
        let mut supervisor = Supervisor::new(ReceiptStore::create(&root,context.clone()).unwrap(), None).unwrap();
        let t0_hex = hex(&canonical(&t0).unwrap());
        let request = |action: &str| canonical(&json!({"schema":"climax.supervisor-request/1","action":action,
            "owner":plan["owner"],"attempt_id":permit["attempt_id"],"plan_hex":hex(&canonical(&plan).unwrap()),
            "plan_digest":digest("plan",&plan).unwrap(),"permit_hex":if action=="start"{Some(hex(&canonical(&permit).unwrap()))}else{None},
            "cursor":0,"request_id":format!("stalled-{action}")})).unwrap();
        let early = stage=="before_stop_bind";
        supervisor.handle(context.peer(),&t0_hex,&request("prepare"),&[]).unwrap();
        if !early {supervisor.handle(context.peer(),&t0_hex,&request("start"),&[]).unwrap();}
        let children=fs::canonicalize("/proc/thread-self/children").unwrap();
        let stop_state=supervisor.active_stop.clone();
        let socket = scratch.0.join("broker.sock");
        let endpoint = Arc::new(climax_ipc::Endpoint::bind(&socket).unwrap());
        let listener = std::os::unix::net::UnixListener::from(rustix::io::dup(&endpoint.listener).unwrap());
        let peer = Arc::new(climax_ipc::Peer::pin(&json!({"pid":std::process::id(),
            "uid":rustix::process::geteuid().as_raw(),"gid":rustix::process::getegid().as_raw(),
            "start_ticks":native::process_identity(std::process::id()).unwrap().1})).unwrap());
        let (shutdown, closed) = tokio::sync::oneshot::channel();
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let (sender,recipient) = (context.peer().clone(),context.writer().clone());
        let stop = supervisor.active_stop.clone();
        let server_peer = peer.clone();
        let server = std::thread::spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
            .block_on(async { crate::production::receive_controls(tokio::net::UnixListener::from_std(listener).unwrap(),
                endpoint, server_peer, tx, closed, stop, Arc::new(move ||gate.require_recovery("original-owner-issued-cancel/1")),
                sender, recipient).await.unwrap() }));
        let (locked,ready) = mpsc::channel();
        let (unlock,released) = mpsc::channel();
        crate::storage::pause_next_write(stage,locked,released);
        let original = request("cancel");
        let ordinary = canonical(&json!({"schema":"climax.local-call/1","sender":context.peer(),"recipient":context.writer(),
            "t0_hex":t0_hex,"request_hex":hex(&original),"stdin_hex":""})).unwrap();
        let notice = json!({"schema":"climax.local-issued-stop/1","sender":context.peer(),"recipient":context.writer(),
            "permit_sha256":raw_digest(&canonical(&permit).unwrap())});
        let observer = std::thread::spawn(move || {
            ready.recv_timeout(Duration::from_secs(4)).unwrap();
            let pid=fs::read_to_string(&children).unwrap().trim().parse::<i32>().unwrap();
            let child=rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(),PidfdFlags::empty()).unwrap();
            let until=Instant::now()+Duration::from_secs(2);
            loop {
                let status=fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
                let ignored=status.lines().find_map(|line|line.strip_prefix("SigIgn:")).unwrap();
                if u64::from_str_radix(ignored.trim(),16).unwrap() & (1<<14) != 0 { break; }
                assert!(Instant::now()<until);std::thread::sleep(Duration::from_millis(2));
            }
            let status = || rustix::process::waitid(WaitId::PidFd(child.as_fd()),
                WaitIdOptions::EXITED|WaitIdOptions::NOWAIT|WaitIdOptions::NOHANG).unwrap();
            let started=Instant::now();
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let send = |v: Value| { let path=&socket; let peer=&peer; async move {
                    let stream=climax_ipc::connect(path,peer).await.unwrap();
                    climax_ipc::write_frame(&stream,&canonical(&v).unwrap()).await.unwrap();
                }};
                // Stale notifications through the full queue bound must
                // neither stop this child nor exclude its own notice.
                for i in 1..=climax_ipc::QUEUE {
                    assert!(!stop_state.notify(&format!("{i:064x}"),false).unwrap());
                }
                let mut wrong=notice.clone();wrong["permit_sha256"]=json!("0".repeat(64));
                send(wrong).await;
                tokio::time::sleep(Duration::from_millis(15)).await;
                assert!(status().is_none());
                let stream=climax_ipc::connect(&socket,&peer).await.unwrap();
                climax_ipc::write_frame(&stream,&ordinary).await.unwrap();
                let requested=notice["permit_sha256"].as_str().unwrap().to_owned();
                send(notice).await;
                if early {
                    // Hold the writer after spawn until TERM and escalation have
                    // both arrived, so a lost pre-bind notice cannot pass.
                    while stop_state.0.lock().unwrap().early.get(&requested)!=Some(&true) {
                        assert!(started.elapsed()<Duration::from_secs(2));
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    assert!(status().is_none());
                    unlock.send(()).unwrap();
                }
                loop {
                    if let Some(exit)=status() { assert!(exit.killed() && exit.terminating_signal()==Some(9)); break; }
                    assert!(started.elapsed()<Duration::from_secs(2),"writer still holds lock");
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            });
            let elapsed=started.elapsed();
            if !early {unlock.send(()).unwrap();}
            (pid,elapsed)
        });

        let until=Instant::now()+Duration::from_secs(4);
        let work=if early {"start"} else {"status"};
        supervisor.handle(context.peer(),&t0_hex,&request(work),&[]).unwrap();
        let (pid,elapsed)=observer.join().unwrap();
        assert_eq!(supervisor.active.as_ref().unwrap().running.identity["pid"],pid);
        let queued=rx.try_recv().unwrap();
        assert!(queued.needs_processing());
        let response=crate::ipc::control(&mut supervisor,&queued.raw);
        assert!(response["error"].is_null(),"{response}");
        while supervisor.active() { assert!(Instant::now()<until); supervisor.tick().await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await; }
        let k=key(&plan["owner"],permit["attempt_id"].as_str().unwrap()).unwrap();
        let attempt=supervisor.store.state().attempt(&k).unwrap();
        let receipt=attempt.receipt.clone().unwrap();
        assert_eq!(receipt.value()["facts"]["cancel"],"confirmed");
        assert_eq!(receipt.value()["facts"]["cleanup"],"proven");
        assert_eq!(receipt.value()["facts"]["exit"],"signal");
        assert_eq!(attempt.native.as_ref().unwrap().as_array().unwrap().len(),1);
        assert_eq!(attempt.stdout,b"ignoring-term\n");
        let floor=supervisor.store.floor(); drop(supervisor);
        let reopened=ReceiptStore::open(&root,context.clone(),&floor).unwrap();
        assert_eq!(reopened.state().attempt(&k).unwrap().receipt.as_ref(),Some(&receipt));
        println!("PRECOMMIT_STOP stage={stage} pid={pid} notification_to_exit_ms={} receipt_sha256={} original={} floor={}",
            elapsed.as_millis(),raw_digest(receipt.original_bytes()),k,floor.sequence);
        shutdown.send(()).unwrap();server.join().unwrap();
        }
    });
}
