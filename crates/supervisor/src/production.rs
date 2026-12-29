//! Production Linux physical writer. No broker writer or synthetic faults.
use crate::{
    model::SyntheticContext,
    storage::{Floor, ReceiptStore},
    supervisor::Supervisor,
};
use climax_contracts::{
    canonical::{canonical, raw_digest, unhex},
    schema::{Record, validate},
};
use climax_ipc::{
    self as ipc, Endpoint, Peer, Pipe, Result, err, keys, need, production as disk, text, uint,
};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot};
#[path = "supervisor_checkpoint.rs"]
mod checkpoint;
pub(crate) struct Request {
    pub(crate) raw: Vec<u8>,
    reply: oneshot::Sender<Value>,
}
impl Request {
    pub(crate) fn needs_processing(&self) -> bool {
        if !self.reply.is_closed() {
            return true;
        }
        // The verified broker can lose its reply while the physical writer is
        // busy. Finish only its queued original cancellation. The ordinary
        // runtime, owner, T0, plan and exchange-conflict checks still follow.
        let cancellation = || -> Result<bool> {
            let call = ipc::decode(&self.raw)?;
            if !matches!(call["schema"].as_str(), Some("climax.local-call/1" | "climax.local-call/2")) {
                return Ok(false);
            }
            let raw = unhex(text(&call["request_hex"])?)?;
            let request = climax_contracts::wire::decode(&raw, "supervisor-request", false)?;
            Ok(request.value()["action"] == "cancel")
        };
        cancellation().unwrap_or(false)
    }
}
pub fn entry() -> Result<()> {
    // Compiled capability metadata has no state or execution entrance. Every
    // other verb retains the qualified host/platform boundary.
    let args=std::env::args().skip(1).collect::<Vec<_>>();
    let custody_metadata=args.as_slice()==["--host-custody-capabilities"];
    let replacement_metadata=args.as_slice()==["--execution-replacement-capabilities"];
    let metadata_only = custody_metadata || replacement_metadata || args.as_slice()==["--reader-capabilities"];
    let writer=args.is_empty() || args.len()==1 && matches!(args[0].as_str(),"--online"|"--initialize-online"|"--recover-store"|"--stage-execution-replacement");
    let _birth_custody=if writer { ipc::host_custody::inherited_descriptor()? } else { None };
    need(
        metadata_only || climax_ipc::platform::current().is_ok(),
        "unsupported_platform",
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?
        .block_on(async {
            if custody_metadata {
                return Pipe::new(std::io::stdout())?.write(&json!({"schema":ipc::host_custody::CONTRACT,"domain":"supervisor"})).await;
            }
            if replacement_metadata {
                return Pipe::new(std::io::stdout())?.write(&json!({"schema":"climax.execution-replacement/1","domain":"supervisor"})).await;
            }
            if std::env::args().skip(1).eq(["--reader-capabilities"]) {
                Pipe::new(std::io::stdout())?.write(&json!({
                    "schema":"climax.reader-capabilities/1","domain":"supervisor",
                    "store_format":"climax.production-physical-receipts/1",
                    "reads":crate::model::READER_CAPABILITIES,
                    "writes":crate::model::READER_CAPABILITIES,
                    "recovery":["original-owner-status/1","original-owner-collect/1","original-owner-issued-cancel/1"]
                })).await
            } else if std::env::args().skip(1).eq(["--recover-store"]) {
                checkpoint::run().await
            } else if std::env::args().skip(1).eq(["--verify-store"]) {
                verify_store(false, false).await
            } else if std::env::args().skip(1).eq(["--inspect-store"]) {
                verify_store(false, true).await
            } else if std::env::args().skip(1).eq(["--inspect-store-online"]) {
                verify_store(true, true).await
            } else if args.as_slice() == ["--stage-execution-replacement"] {
                stage_execution_replacement().await
            } else {
                if std::env::args().skip(1).eq(["--initialize-online"]) {
                    return initialize_online().await;
                }
                if std::env::args().skip(1).eq(["--verify-store-online"]) {
                    return verify_store(true, false).await;
                }
                let online = std::env::args().skip(1).eq(["--online"]);
                need(online || std::env::args().len() == 1, "arguments")?;
                run(online).await
            }
        })
}
fn context(raw: &[u8], online: bool) -> Result<SyntheticContext> {
    if online { SyntheticContext::decode_production_online(raw) }
    else { SyntheticContext::decode_production(raw) }
}
// Offline creation of the sole physical owner. No IPC/admission endpoint is
// exposed until the package has completed native host security selection.
async fn initialize_online() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(&input.read().await?)?;
    disk::writer_config_keys(&cfg, &["context", "state", "image", "compatibility"])?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    need(cfg["context"]["schema"] == "climax.supervisor-online-context/1", "native_context_required")?;
    let ctx = context(&canonical(&cfg["context"])?, true)?;
    let state = Path::new(text(&cfg["state"])?);
    ipc::private_root(state)?;
    let floor = state.join("supervisor-floor.json");
    let root = Path::new(ctx.root()).join("receipts");
    let context_digest = raw_digest(&canonical(ctx.value())?);
    let admission = disk::InitializationAdmission::open(disk::activation_path(&cfg)?.ok_or("activation_required")?,
        "supervisor", ctx.writer(), &root, &floor, Some(&context_digest))?;
    admission.require_compatibility(&cfg["compatibility"])?;
    let store = ReceiptStore::create_or_resume_production(&admission, ctx)?;
    output.write(&json!({"initialized":true,"floor":store.floor().value(),"writer":store.context().writer()})).await?;
    let _ = input.read().await;
    admission.check()?;
    store.checkpoint()
}

async fn stage_execution_replacement() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(&tokio::time::timeout(Duration::from_secs(20), input.read())
        .await.map_err(|_| "bootstrap_timeout")??)?;
    keys(&cfg, &["root", "fence", "image", "compatibility", "context"])?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let root = Path::new(text(&cfg["root"])?);
    let admission = disk::ExecutionReplacement::open(root, &cfg["fence"])?;
    let ctx = context(&canonical(&cfg["context"])?, true)?;
    let active = disk::load(&root.join("lifecycle/activation.json"))?;
    need(active["domains"]["supervisor"]["owner"] == *ctx.writer(), "replacement_owner_changed")?;
    let context_digest = raw_digest(&canonical(ctx.value())?);
    let (_, floor) = ReceiptStore::stage_replacement(text(&cfg["fence"]["transaction_id"])?, ctx, &context_digest)?;
    admission.check()?;
    output.write(&json!({"after":floor.value()})).await
}

async fn verify_store(online: bool, detailed: bool) -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(
        &tokio::time::timeout(Duration::from_secs(20), input.read())
            .await
            .map_err(|_| "bootstrap_timeout")??,
    )?;
    keys(&cfg, &["context", "state", "image", "compatibility"])?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let ctx = context(&canonical(&cfg["context"])?, online)?;
    let state = Path::new(text(&cfg["state"])?);
    let root = Path::new(ctx.root()).join("receipts");
    let floor_path = state.join("supervisor-floor.json");
    let observed_floor = disk::load(&floor_path)?;
    let result = ReceiptStore::inspect(&root, &ctx, &Floor::decode(&observed_floor)?);
    let store = match result {
        Ok(value) => value,
        Err(error) if detailed => {
            output.write(&disk::inspection_failure("supervisor", ctx.writer(), &error)).await?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")?;
    let quiescent = store.state().attempts.values().all(|a| a.update_quiescent());
    let proof = json!({"floor":store.floor().value(),"quiescent":quiescent,
        "attempts":store.state().attempts.len()});
    let mut report = store.report();
    report["proof"] = proof.clone();
    output.write(if detailed { &report } else { &proof }).await?;
    // Legacy verifier aliases are now read-only too. No checkpoint, migration,
    // floor save, writer lease, Supervisor or admission endpoint is constructed.
    while let Ok(raw) = input.read().await {
        need(detailed && ipc::decode(&raw)? == json!({"action":"check"}), "arguments")?;
        store.check()?;
        need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")?;
        output.write(&json!({"unchanged":true})).await?;
    }
    store.check()?;
    need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")
}



fn current_policy_identity(ctx: &SyntheticContext, raw: &[u8]) -> Result<Option<Value>> {
    let Some(path) = ctx.policy_enrollment() else {
        return Ok(None);
    };
    let call = ipc::decode(raw)?;
    if call["schema"] == "climax.local-fence-request/1" {
        return Ok(None);
    }
    keys(
        &call,
        &["schema", "sender", "recipient", "t0_hex", "request_hex", "stdin_hex"],
    )?;
    need(call["schema"] == "climax.local-call/1", "unsupported_version")?;
    let request = Record::decode(
        &unhex(text(&call["request_hex"])?)?,
        "supervisor-request",
        false,
    )?;
    let q = request.value();
    if q["action"] != "prepare" && q["action"] != "start" {
        return Ok(None);
    }
    let plan = Record::decode(&unhex(text(&q["plan_hex"])?)?, "plan", true)?;
    let p = plan.value();
    let e = disk::load(Path::new(path))?;
    let active_digest = raw_digest(&canonical(&e)?);
    need(
        ctx.policy_digest() == Some(active_digest.as_str()),
        "stale_identity",
    )?;
    keys(
        &e,
        &[
            "schema",
            "hostname",
            "identity",
            "components",
            "authority",
            "native_authorities",
            "external_identity",
            "workspace",
            "executables",
            "execution_store",
            "admissions",
            "new_retry_domain",
        ],
    )?;
    need(e["schema"] == "climax.host-enrollment/2", "unsupported_enrollment")?;
    // The ordinary broker path retains the top-level enrollment identity across
    // external-policy adoption. Select its lane by exact trusted identity, never
    // a caller flag or principal-only match. None retains the supervisor's
    // original context-identity, grant and physical-admission checks.
    if p["identity"] == e["identity"] {
        need(e["identity"] == ctx.value()["identity"], "stale_identity")?;
        return Ok(None);
    }
    let policy = &e["external_identity"];
    keys(
        policy,
        &[
            "schema",
            "policy_epoch",
            "fingerprint_key_id",
            "not_before",
            "expires",
            "providers",
            "bindings",
        ],
    )?;
    need(
        policy["schema"] == "climax.external-identity-config/1",
        "unsupported_version",
    )?;
    let epoch = uint(&policy["policy_epoch"])?;
    let now = u64::try_from(ipc::now_ms()?).map_err(err)?;
    need(
        uint(&policy["not_before"])? <= now && now < uint(&policy["expires"])?,
        "authority_denied",
    )?;
    need(p["identity"]["policy_epoch"].as_str() == Some(epoch.to_string().as_str()), "stale_identity")?;
    let authorities = e["native_authorities"].as_array().ok_or("schema_invalid")?;
    let current: Vec<_> = authorities
        .iter()
        .filter(|row| row["identity"] == p["identity"])
        .collect();
    need(current.len() == 1, "stale_identity")?;
    keys(current[0], &["identity", "authority"])?;
    validate(&current[0]["identity"], "identity")?;
    validate(&current[0]["authority"], "authority_snapshot")?;
    need(
        current[0]["authority"]["membership_mode"] == "standalone"
            && current[0]["authority"]["approval"] == "standing"
            && current[0]["authority"]["grant"]["principal"] == p["identity"]["principal"]
            && current[0]["authority"]["grant"]["host_ref"] == p["identity"]["host_ref"]
            && current[0]["authority"]["grant"]["host_generation"]
                == p["identity"]["host_generation"]
            && current[0]["authority"]["grant"]["policy_epoch"] == p["identity"]["policy_epoch"],
        "authority_denied",
    )?;
    let target = json!({
        "project_id":p["identity"]["principal"]["project"],
        "host_ref":p["identity"]["host_ref"],
        "host_generation":p["identity"]["host_generation"]
    });
    let bindings = policy["bindings"].as_array().ok_or("schema_invalid")?;
    let rows: Vec<_> = bindings
        .iter()
        .filter(|row| {
            row["principal"] == p["identity"]["principal"]
                && row["targets"]
                    .as_array()
                    .is_some_and(|targets| targets.contains(&target))
        })
        .collect();
    need(rows.len() == 1, "authority_denied")?;
    let row = rows[0];
    need(
        row["enabled"] == true
            && row["capabilities"]["execute"] == true
            && row["not_before"].as_u64().is_some_and(|v| v <= now)
            && row["expires"].as_u64().is_some_and(|v| now < v),
        "authority_denied",
    )?;
    Ok(Some(current[0]["identity"].clone()))
}

// Prepare can yield to the original operator's reference read. The broker
// may advance its floor while the authenticated policy read is in flight.
// Verify one snapshot at receipt, without moving local time up to its floor.
struct PolicySnapshot(Value);
impl climax_host_channel::online::CurrentPolicyReader for PolicySnapshot {
    fn selected(&self) -> climax_host_channel::Result<Value> { Ok(self.0.clone()) }
}

fn execution_snapshot(
    reader: &impl climax_host_channel::online::CurrentPolicyReader,
    mut clock: impl FnMut() -> Result<i64>,
) -> Result<(PolicySnapshot, climax_contracts::authorization::Time)> {
    let before = clock()?;
    let selected = reader.selected()?;
    let after = clock()?;
    need(before >= 0 && after >= before, "untrusted_time")?;
    Ok((PolicySnapshot(selected), climax_contracts::authorization::Time {
        now_ms: after.try_into().map_err(err)?,
        skew_ms: 0,
    }))
}

fn fresh_wire(wire: &Value) -> Result<bool> {
    if ["climax.local-fence-request/1", "climax.local-fence-request/2"].contains(&wire["schema"].as_str().unwrap_or("")) {
        return Ok(wire["kind"] == "retry");
    }
    let request = climax_contracts::wire::decode(&unhex(text(&wire["request_hex"])?)?, "supervisor-request", false)?;
    Ok(["prepare", "start"].contains(&text(&request.value()["action"])?))
}

fn fenced_retirement(runtime: &disk::RuntimePin) -> Result<bool> {
    match runtime.require_dispatch_with("supervisor.retained-checkpoint/1", &["supervisor.fenced-retirement/2"]) {
        Ok(()) => Ok(true),
        Err(error) if error == "activation_required" || error == "activation_capability" => {
            runtime.require_dispatch("supervisor.retained-checkpoint/1")?;
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

fn admit_wire(birth_exclusion: &mut bool, runtime: &disk::RuntimePin, separated_workload: bool, stable_material: bool, wire: &Value) -> Result<()> {
    *birth_exclusion = false;
    if ["climax.local-fence-request/1","climax.local-fence-request/2"].contains(&wire["schema"].as_str().unwrap_or("")) {
        if wire["kind"] == "retry" { return runtime.require_dispatch("supervisor.physical-journal/1"); }
        return runtime.require_recovery("original-owner-issued-cancel/1", !wire["permit_hex"].is_null());
    }
    let request = climax_contracts::wire::decode(&unhex(text(&wire["request_hex"])?)?, "supervisor-request", false)?;
    match text(&request.value()["action"])? {
        "prepare" | "start" => {
            let mut writes = Vec::new();
            if separated_workload { writes.push("supervisor.separated-workload/2"); }
            if stable_material { writes.push("supervisor.material-identity/2"); }
            // A predecessor publisher can select this reader without
            // enabling the optional event. Keep all mandatory writes gated.
            writes.push("supervisor.birth-exclusion/1");
            match runtime.require_dispatch_with("supervisor.native-execution/2", &writes) {
                Ok(()) => { *birth_exclusion = true; Ok(()) }
                Err(error) if error == "activation_required" || error == "activation_capability" => {
                    writes.pop();
                    runtime.require_dispatch_with("supervisor.native-execution/2", &writes)
                }
                Err(error) => Err(error),
            }
        },
        "cancel" => runtime.require_recovery("original-owner-issued-cancel/1", false),
        "collect" => runtime.require_recovery("original-owner-collect/1", false),
        _ => runtime.require_recovery("original-owner-status/1", false),
    }
}

async fn run(online: bool) -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    // The native launcher sends our configuration after the broker verifies
    // its durable history. Its bounded cohort startup and pipe closure own this
    // wait, as they do for the broker; a second 15s timer races valid replay.
    let raw = if online {
        input.read().await?
    } else {
        tokio::time::timeout(Duration::from_secs(15), input.read())
            .await
            .map_err(|_| "bootstrap_timeout")??
    };
    let cfg = ipc::decode(&raw)?;
    let mut fields = vec!["hostname", "context", "peer", "socket", "state", "initialize"];
    if online { fields.extend(["policy_socket", "clock_uncertainty_ms"]); }
    disk::writer_config_keys(&cfg, &fields)?;
    disk::hostname(&cfg["hostname"])?;
    need(cfg["initialize"].is_boolean(), "schema_invalid")?;
    need(cfg["initialize"] == false, "explicit_native_initialization_required")?;
    let ctx = context(&canonical(&cfg["context"])?, online)?;
    let state = Path::new(text(&cfg["state"])?);
    let runtime = Arc::new(
        disk::RuntimePin::open_with_activation(state, "supervisor", ctx.writer(), false, disk::activation_path(&cfg)?)?);
    let workload_binding = ctx.value().get("workload").map(|workload| {
        crate::execution_store::preflight(&ctx.value()["execution_store"]).map_err(err)?;
        crate::workload_client::DeploymentBinding::open(workload, runtime.clone()).map(Arc::new)
    }).transpose()?;
    ipc::private_root(state)?;
    let floor_path = state.join("supervisor-floor.json");
    let root = Path::new(ctx.root()).join("receipts");
    let observed_floor = disk::load(&floor_path)?;
    runtime.check_floor(&observed_floor)?;
    let mut store = ReceiptStore::open_capacity_checked(&root, ctx, &Floor::decode(&observed_floor)?, floor_path.clone(), || {
        runtime.check()?;
        if let Some(binding) = &workload_binding { binding.check()?; }
        need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")
    })?;
    if let Some(binding) = workload_binding { store.attach_workload_binding(binding)?; }
    let peer = Arc::new(Peer::pin(&cfg["peer"])?);
    let endpoint = if online {
        Endpoint::bind_owned(Path::new(text(&cfg["socket"])?))?
    } else {
        Endpoint::bind(Path::new(text(&cfg["socket"])?))?
    };
    let reader = if online {
        let path = Path::new(text(&cfg["policy_socket"])?);
        ipc::private_root(path.parent().ok_or("unsafe_root")?)?;
        need(uint(&cfg["clock_uncertainty_ms"])? <= 60_000, "untrusted_time")?;
        Some(ipc::online::PolicyReader::new(
            std::os::unix::net::UnixStream::connect(path).map_err(err)?,
            Peer::pin(&cfg["peer"])?))
            .transpose()?
    } else { None };
    let mut s = Supervisor::new(store, None)?;
    output
        .write(
            &json!({"ready":true,"writer":s.context().writer(),"floor":s.store().floor().value(),"runtime":runtime.value(),"safe_update":ipc::safe_update::CONTROL}),
        )
        .await?;
    let (tx, mut rx) = mpsc::channel::<Request>(ipc::QUEUE);
    // SQLite and Book remain on the sole writer. Register the listener on a
    // different reactor so a synchronous write cannot prevent physical stop.
    let endpoint = Arc::new(endpoint);
    let listener = std::os::unix::net::UnixListener::from(rustix::io::dup(&endpoint.listener).map_err(err)?);
    let (shutdown_ingress, closed) = oneshot::channel();
    let ingress_endpoint = endpoint.clone();
    let ingress_peer = peer.clone();
    let ingress_runtime = runtime.clone();
    let authorize_stop = Arc::new(move || ingress_runtime.require_recovery("original-owner-issued-cancel/1", false));
    let stop = s.active_stop.clone();
    let sender = s.context().peer().clone();
    let recipient = s.context().writer().clone();
    let mut ingress = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(err)?
            .block_on(async move {
                let listener = tokio::net::UnixListener::from_std(listener).map_err(err)?;
                receive_controls(listener, ingress_endpoint, ingress_peer, tx, closed,
                    stop, authorize_stop, sender, recipient).await
            })
    });
    // Output, exit and cleanup deadlines retain their 5 ms active cadence.
    // No execution timer runs while idle. Custody is a separate bounded sweep
    // plus event hints, with complete synchronous checks at every admission.
    let mut ticks = tokio::time::interval(Duration::from_millis(5));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut maintenance = tokio::time::interval(Duration::from_millis(100));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut maintenance_cursor = 0;
    let mut watch = runtime.watch().ok();
    // A watcher setup error may mean resource exhaustion; it must not hide
    // an authoritative pin failure encountered during post-registration check.
    runtime.check()?;
    let peer_exit = tokio::io::unix::AsyncFd::new(rustix::io::dup(peer.death_fd()).map_err(err)?).map_err(err)?;
    let mut control = ipc::safe_update::Reader::new(input);
    let mut fence = ipc::safe_update::Fence::default();
    let mut control_live = true;
    let mut safe_stopped = false;
    let result:Result<()>=async {
        loop {tokio::select! {biased;
            message=control.receive(),if control_live=>{
                let raw = match message { Some(Ok(raw)) => raw, _ => break };
                // Only this inherited launcher pipe may alter the transient
                // update gate. Malformed commands never enter normal shutdown.
                if let Ok(mut reply) = fence.request("supervisor", &raw, s.update_quiescent()) {
                    let stopping = reply["action"] == "stop" && reply["status"] == "stopping";
                    if stopping && s.checkpoint_quiescent().is_err() {
                        reply["status"] = json!("unavailable");
                    } else if stopping {
                        safe_stopped = true;
                    }
                    if output.write(&reply).await.is_err() {
                        fence.abandon_uncommitted();
                        control_live = false;
                    }
                    if safe_stopped { break; }
                }
            },
            changed=async { match &watch { Some(w) => w.changed().await, None => std::future::pending().await } }=>{
                // Events never grant authority. Overflow/read failure retires
                // the hint only after an immediate complete authoritative check.
                runtime.check()?;
                if changed.unwrap_or(true) { watch = None; }
            },
            exited=peer_exit.readable()=>{drop(exited.map_err(err)?);break;},
            // Due custody work outranks continuously-ready active output ticks.
            _=maintenance.tick()=>{
                runtime.check_background(&mut maintenance_cursor,50)?;endpoint.check()?;
                if online && !runtime.recovery_only() {
                    s.maintain_retention(ipc::now_ms()?, || {
                        if runtime.require_dispatch("supervisor.retained-checkpoint/1").is_err() {
                            return Ok(None);
                        }
                        fenced_retirement(&runtime).map(Some)
                    })?;
                }
            },
            _=ticks.tick(),if s.active()=>{s.tick_checked(|| runtime.check()).await?;},
            ended=&mut ingress=>{ ended.map_err(err)??; return Err("ingress_closed".into()); },
            Some(r)=rx.recv()=>{
                if r.needs_processing(){
                    peer.alive()?;
                    endpoint.check()?;
                    let wire = ipc::decode(&r.raw)?;
                    if online && wire["schema"].as_str().is_some_and(|schema|
                        ["climax.local-retire-result/2","climax.local-result-size/2","climax.local-result-output/2"].contains(&schema)) {
                        let result = (|| -> Result<Value> {
                            runtime.require_dispatch("supervisor.retained-checkpoint/1")?;
                            let output=wire["schema"]=="climax.local-result-output/2";
                            if output {
                                keys(&wire,&["schema","sender","recipient","owner","attempt_id"])?;
                                validate(&wire["attempt_id"],"id")?;
                            } else {keys(&wire,&["schema","sender","recipient","owner"])?;}
                            let owner=&wire["owner"];
                            validate(owner,"owner")?;
                            need(wire["sender"]==*s.context().peer() && wire["recipient"]==*s.context().writer()
                                && owner["broker_ref"]==wire["sender"]["ref"]
                                && owner["broker_generation"]==wire["sender"]["generation"]
                                && owner["store_uuid"]==wire["sender"]["store_uuid"]
                                && owner["store_generation"]==wire["sender"]["store_generation"],"binding_mismatch")?;
                            if output {
                                return Ok(json!({"output":s.retained_output(owner,text(&wire["attempt_id"])?)?}));
                            }
                            if wire["schema"]=="climax.local-result-size/2" {
                                return Ok(json!({"retained_bytes":s.store().result_bytes(owner)?}));
                            }
                            s.retire_completed(owner,ipc::now_ms()?,fenced_retirement(&runtime)?)?;
                            Ok(json!({"retired":true}))
                        })();
                        let (result,error)=match result{Ok(value)=>(value,Value::Null),Err(error)=>(Value::Null,json!(error))};
                        let response=json!({"schema":"climax.local-reply/2","sender":s.context().writer(),
                            "recipient":s.context().peer(),"request_digest":raw_digest(&r.raw),
                            "floor":s.store().floor().value(),"result":result,"error":error});
                        let _=r.reply.send(response);
                        continue;
                    }
                    let admission = (|| -> Result<_> {
                        let fresh = fresh_wire(&wire)?;
                        if fresh { fence.require_admission()?; }
                        let separated = s.context().durable_value().get("workload").is_some();
                        let stable = s.context().value()["execution_store"]["policy"]["schema"] == "climax.execution-store/3";
                        admit_wire(&mut s.birth_exclusion_enabled, &runtime, separated, stable, &wire)?;
                        s.principal_exclusion_enabled = separated && wire["kind"] == "prestart"
                            && wire["permit_hex"].is_null()
                            && runtime.require_new_write(crate::model::PRINCIPAL_EXCLUSION).is_ok();
                        if fresh && wire["schema"] == "climax.local-call/2" && let Some(reader) = &reader {
                            need(wire["sender"] == *s.context().peer()
                                && wire["recipient"] == *s.context().writer(), "stale_identity")?;
                            return execution_snapshot(reader, ipc::now_ms).map(Some);
                        }
                        Ok(None)
                    })();
                    let response = if let Err(error) = admission {
                        json!({"schema":if wire["schema"].as_str().is_some_and(|v|v.ends_with("/2")){"climax.local-reply/2"}else{"climax.local-reply/1"},
                            "sender":s.context().writer(),"recipient":s.context().peer(),"request_digest":raw_digest(&r.raw),
                            "floor":s.store().floor().value(),"result":null,"error":error})
                    } else if let Ok(Some((selected, time))) = admission {
                        crate::ipc::control_online(&mut s, &r.raw, &selected, time)
                    } else if let Some(reader) = &reader {
                        if ["climax.local-call/2", "climax.local-fence-request/2"].contains(&text(&wire["schema"])?) {
                            crate::ipc::control_online(&mut s, &r.raw, reader,
                                climax_contracts::authorization::Time {
                                    now_ms: ipc::now_ms()?.try_into().map_err(err)?,
                                    skew_ms: 0 })
                        } else {
                            // No old ordinary start/prepare entrance after native selection.
                            // Existing history and cleanup still use their original bytes.
                            let allowed = wire["schema"] == "climax.local-fence-request/1" || (wire["schema"] == "climax.local-call/1"
                                && climax_contracts::wire::decode(&unhex(text(&wire["request_hex"])?)?, "supervisor-request", false)
                                    .is_ok_and(|q| !["prepare", "start"].contains(&q.value()["action"].as_str().unwrap_or(""))));
                            crate::ipc::control_with_current(&mut s, &r.raw,
                                if allowed { Ok(None) } else { Err("native_policy_selected".into()) })
                        }
                    } else {
                        let current=current_policy_identity(s.context(),&r.raw);
                        crate::ipc::control_with_current(&mut s,&r.raw,current)
                    };
                    let _=r.reply.send(response);
                }
            },
        }}Ok(())
    }.await;
    drop(control);
    let _ = shutdown_ingress.send(());
    if !ingress.is_finished() { ingress.await.map_err(err)??; }
    // The deliberate update path has already checkpointed real quiescence.
    // It must never execute normal_shutdown, which is an explicit cancel path.
    if safe_stopped { return result; }
    let shutdown = s.shutdown().await;
    result?;
    shutdown
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn receive_controls(listener: tokio::net::UnixListener, endpoint: Arc<Endpoint>, peer: Arc<Peer>,
    tx: mpsc::Sender<Request>, mut shutdown: oneshot::Receiver<()>, stop: crate::supervisor::ActiveStop,
    authorize_stop: Arc<dyn Fn() -> Result<()> + Send + Sync>, sender: Value, recipient: Value) -> Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    let ordinary = Arc::new(tokio::sync::Semaphore::new(ipc::MAX_CONNECTIONS));
    let writer = Arc::new(tokio::sync::Semaphore::new(1));
    loop { tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        Some(_) = connections.join_next(), if !connections.is_empty() => {},
        accepted = listener.accept() => {
            let (stream, _) = accepted.map_err(err)?;
            if connections.len() >= ipc::MAX_CONNECTIONS + 1 || peer.verify(&stream).is_err() { continue; }
            let (endpoint, peer, tx, stop, authorize_stop, ordinary) =
                (endpoint.clone(), peer.clone(), tx.clone(), stop.clone(), authorize_stop.clone(), ordinary.clone());
            let (sender, recipient) = (sender.clone(), recipient.clone());
            let writer = writer.clone();
            connections.spawn(async move {
                let raw = ipc::read_broker_frame(&stream, &writer).await?;
                peer.verify(&stream)?;
                let wire = ipc::decode(&raw)?;
                if wire["schema"] == "climax.local-issued-stop/1" {
                    keys(&wire, &["schema","sender","recipient","permit_sha256"])?;
                    need(wire["sender"] == sender && wire["recipient"] == recipient, "binding_mismatch")?;
                    validate(&wire["permit_sha256"],"digest")?;
                    let permit = text(&wire["permit_sha256"])?;
                    endpoint.check()?;
                    authorize_stop()?;
                    if stop.notify(permit, false)? {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        // The same permit may have exited. The handle is disarmed
                        // under its lock before wait(), including emergency cleanup.
                        stop.notify(permit, true)?;
                    }
                    return Ok(());
                }
                let _slot = ordinary.try_acquire().map_err(|_|"queue_full")?;
                let (reply, receive) = oneshot::channel();
                tx.try_send(Request { raw, reply }).map_err(|_|"queue_full")?;
                let value = tokio::time::timeout(ipc::CALL_TIMEOUT, receive).await.map_err(|_|"ipc_timeout")?.map_err(err)?;
                peer.verify(&stream)?;
                ipc::write_frame(&stream, &canonical(&value)?).await
            });
        }
    }}
}

#[cfg(test)]
#[path = "production_policy_tests.rs"]
mod policy_tests;

#[cfg(test)]
#[path = "production_idle_tests.rs"]
mod idle_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a disposable admission operation fixture"]
    fn seed_prepared_journal() {
        assert_eq!(
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap()
                .trim(),
            "climax-fixture"
        );
        let root = std::path::PathBuf::from(std::env::var_os("CLIMAX_PRODUCTION_ROOT").unwrap());
        let task = std::path::PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
        assert!(
            (task.starts_with("/var/lib/climax-test/isolated/t041")
                || task.starts_with("/var/lib/climax-test/isolated/t042")
                || task.starts_with("/var/lib/climax-test/isolated/t047")
                || task.starts_with("/var/lib/climax-test/isolated/t062"))
                && root.starts_with(&task)
        );
        let e = disk::load(&root.join("config/enrollment.json")).unwrap();
        let seed = disk::load(&root.join("seed.json")).unwrap();
        assert_eq!(e["admissions"], false);
        assert!(e["execution_store"].is_null());
        let context = json!({"schema":"climax.supervisor-context/1","writer":e["components"]["supervisor"],"peer":e["components"]["broker"],"identity":e["identity"],"root":e["workspace"],"run_as":e["identity"]["run_as"]["ref"],"profile_digest":e["identity"]["profile"]["policy_digest"]});
        let ctx = SyntheticContext::decode_production(&canonical(&context).unwrap()).unwrap();
        let path = root.join("workspace/receipts");
        let floor_path = root.join("state/supervisor-floor.json");
        let mut store = ReceiptStore::open(
            &path,
            ctx.clone(),
            &Floor::decode(&disk::load(&floor_path).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(
            ReceiptStore::open(&path, ctx, &store.floor()).is_err(),
            "physical one writer"
        );
        store
            .attach_production_floor(floor_path.clone(), false)
            .unwrap();
        // Synthetic preparation only. No native preparation, T1 or launch occurs.
        store.append(json!({"kind":"prepare","plan_hex":climax_contracts::canonical::hex(&canonical(&seed["plan"]).unwrap()),"t0_hex":climax_contracts::canonical::hex(&canonical(&seed["t0"]).unwrap()),"attempt_id":"a-qualification-reserved"})).unwrap();
        assert_eq!(store.floor().sequence, 1);
        assert_eq!(disk::load(&floor_path).unwrap(), store.floor().value());
        store.checkpoint().unwrap();
    }
}

#[cfg(test)]
mod safe_update_tests {
    use super::*;
    use climax_contracts::canonical::hex;
    #[test]
    fn closed_reply_keeps_only_the_original_cancel_on_the_validated_dispatch_path() {
        for (version, corpus) in [(1, include_str!("../../../tests/conformance/climax/v1/corpus.json")),
                                  (2, include_str!("../../../tests/conformance/climax/v2/corpus.json"))] {
            let corpus: Value = serde_json::from_str(corpus).unwrap();
            for action in ["cancel", "prepare", "start", "collect", "status", "destroy"] {
                let mut control = corpus["fixtures"]["supervisor-request"].clone();
                control["action"] = json!(action);
                let raw = canonical(&json!({"schema":format!("climax.local-call/{version}"),
                    "request_hex":hex(&canonical(&control).unwrap())})).unwrap();
                let (reply, receiver) = oneshot::channel();
                let request = Request { raw, reply };
                assert!(request.needs_processing());
                drop(receiver);
                assert_eq!(request.needs_processing(), action == "cancel");
            }
        }
        let (reply, receiver) = oneshot::channel();
        drop(receiver);
        assert!(!Request { raw:b"invalid".to_vec(), reply }.needs_processing());
    }

    #[test]
    fn safe_update_fences_both_native_and_original_late_prepare_start_retry() {
        let mut gate = ipc::safe_update::Fence::default();
        gate.request("supervisor", &canonical(&json!({"schema":ipc::safe_update::CONTROL,
            "action":"fence","token":"a".repeat(64)})).unwrap(), true).unwrap();
        for corpus in [include_str!("../../../tests/conformance/climax/v1/corpus.json"),
            include_str!("../../../tests/conformance/climax/v2/corpus.json")] {
            let corpus: Value = serde_json::from_str(corpus).unwrap();
            for action in ["prepare", "start", "status", "cancel", "collect"] {
                let mut request = corpus["fixtures"]["supervisor-request"].clone();
                request["action"] = json!(action);
                let raw = canonical(&json!({"schema":"climax.local-call/2",
                    "request_hex":hex(&canonical(&request).unwrap())})).unwrap();
                let fresh = fresh_wire(&ipc::decode(&raw).unwrap()).unwrap();
                assert_eq!(fresh, ["prepare", "start"].contains(&action));
                assert_eq!((!fresh || gate.require_admission().is_ok()), !["prepare", "start"].contains(&action));
            }
        }
        for schema in ["climax.local-fence-request/1", "climax.local-fence-request/2"] {
            for kind in ["retry", "prestart"] {
                let raw = canonical(&json!({"schema":schema,"kind":kind})).unwrap();
                assert_eq!(fresh_wire(&ipc::decode(&raw).unwrap()).unwrap(), kind == "retry");
            }
        }
    }
}
