//! M06 authenticated local entrance; the supervisor remains the physical writer.
use crate::{
    model::SyntheticContext,
    storage::{Floor, ReceiptStore},
    supervisor::Supervisor,
};
use climax_contracts::canonical::{canonical, raw_digest, unhex};
use climax_ipc::{self as ipc, Endpoint, Peer, Pipe, Result, err, keys, need, text};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot};
struct Request {
    raw: Vec<u8>,
    reply: oneshot::Sender<Value>,
}
pub fn entry() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let recovery = args.get(1).is_some_and(|a| a == "--synthetic-m17-recovery");
    let m17 = recovery || args.get(1).is_some_and(|a| a == "--synthetic-m17");
    need(
        args.len() == 3 && (args[1] == "--synthetic-ipc" || m17),
        "usage: climax-supervisor-ipc --synthetic-ipc ROOT",
    )?;
    ipc::private_root(Path::new(&args[2]))?;
    if m17 {
        need(
            args[2]
                == if recovery {
                    "/var/lib/climax-test/verity/verity-recovery/reports/native/s"
                } else {
                    "/var/lib/climax-test/verity/reports/native/s"
                },
            "unsafe_m17_root",
        )?;
        need(
            ipc::read_regular(&Path::new(&args[2]).join("TASK-OWNED-M17"), 1024)?
                == b"verity m17_test_only; admission disabled\n",
            "not_m17_synthetic",
        )?;
    }
    need(
        ipc::read_regular(&Path::new(&args[2]).join("TASK-OWNED-M06"), 1024)?
            == b"Climax M06 disposable local IPC only\n",
        "not_m06_synthetic",
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?
        .block_on(run(Path::new(&args[2]), m17))
}
async fn run(root: &Path, m17: bool) -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let raw = tokio::time::timeout(Duration::from_secs(10), input.read())
        .await
        .map_err(|_| "bootstrap_timeout")??;
    let cfg = ipc::decode(&raw)?;
    let mut fields = vec!["context", "peer", "socket", "floor", "fault"];
    if cfg.get("linux_admissions_enabled").is_some() {
        fields.push("linux_admissions_enabled");
        need(
            cfg["linux_admissions_enabled"].is_boolean() && cfg["context"].get("linux").is_some(),
            "schema_invalid",
        )?;
    }
    keys(&cfg, &fields)?;
    let ctx = SyntheticContext::decode(&canonical(&cfg["context"])?)?;
    need(Path::new(ctx.root()) == root, "binding_mismatch")?;
    need(
        ctx.writer()["build_digest"]
            == raw_digest(&ipc::read_regular(
                &std::env::current_exe().map_err(err)?,
                67_108_864,
            )?),
        "stale_identity",
    )?;
    let peer = Arc::new(Peer::pin(&cfg["peer"])?);
    let path = root.join(text(&cfg["socket"])?);
    if m17 {
        need(
            path == Path::new("/run/user/1001/climax-m17-verity/supervisor.sock"),
            "unsafe_m17_endpoint",
        )?;
    } else {
        need(path.parent() == Some(root), "unsafe_endpoint")?;
    }
    let endpoint = Endpoint::bind(&path)?;
    let store = if cfg["floor"].is_null() {
        ReceiptStore::create(&root.join("receipts"), ctx)?
    } else {
        ReceiptStore::open(&root.join("receipts"), ctx, &Floor::decode(&cfg["floor"])?)?
    };
    need(
        cfg["fault"].is_null() || cfg["fault"].is_string(),
        "schema_invalid",
    )?;
    let fault = cfg["fault"].as_str().map(String::from);
    if let Some(f) = &fault {
        need(
            [
                "after-control",
                "after-fence",
                "after-consume",
                "after-spawn",
                "after-native",
                "after-finish",
                "drop-reply",
                "delay-reply",
                "brief-reply",
                "wrong-request-digest",
                "wrong-receipt-reference",
                "wrong-receipt-owner",
                "wrong-consumption",
                "false-terminal",
                "wrong-writer",
                "wrong-fence-request",
                "wrong-fence-owner",
                "wrong-fence-sequence",
                "wrong-fence-facts",
            ]
            .contains(&f.as_str()),
            "invalid_fault",
        )?;
    }
    let mut s = Supervisor::new(store, fault.clone())?;
    if cfg["linux_admissions_enabled"] == false {
        s.disable_linux_admissions();
    }
    output
        .write(&json!({"ready":true,"floor":s.store().floor().value()}))
        .await?;
    let (tx, mut rx) = mpsc::channel::<Request>(ipc::QUEUE);
    let mut connections = tokio::task::JoinSet::new();
    let mut ticks = tokio::time::interval(Duration::from_millis(2));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Driver EOF is an explicit synthetic lifetime boundary; connection EOF is not.
    let stop = tokio::spawn(async move { input.read().await });
    let mut stop = stop;
    let result:Result<()>=async {
        loop {tokio::select!{biased;
            _=ticks.tick()=>{s.tick().await?;endpoint.check()?;},
            _=&mut stop=>{break;},
            Some(_)=connections.join_next(),if !connections.is_empty()=>{},
            Some(r)=rx.recv()=>{
                if r.reply.is_closed(){continue;}
                peer.alive()?;
                let response=control(&mut s,&r.raw);
                // Observing a closed reply channel cannot roll back physical consumption.
                let _=r.reply.send(response);
            },
            accept=endpoint.listener.accept()=>{
                let (stream,_)=accept.map_err(err)?;
                if connections.len()>=ipc::MAX_CONNECTIONS || peer.verify(&stream).is_err(){continue;}
                let peer=peer.clone();let tx=tx.clone();let fault=fault.clone();
                connections.spawn(async move {
                    let raw=ipc::read_request_frame(&stream).await?;peer.verify(&stream)?;
                    let (reply,receive)=oneshot::channel();
                    tx.try_send(Request{raw,reply}).map_err(|_|"queue_full")?;
                    let mut value=tokio::time::timeout(ipc::CALL_TIMEOUT,receive).await.map_err(|_|"ipc_timeout")?.map_err(err)?;
                    if fault.as_deref()==Some("drop-reply"){return Ok::<(),String>(());}
                    if fault.as_deref()==Some("delay-reply"){tokio::time::sleep(Duration::from_secs(4)).await;}
                    if fault.as_deref()==Some("brief-reply"){tokio::time::sleep(Duration::from_millis(800)).await;}
                    // Synthetic wire-corruption probes do not alter the physical journal.
                    if !value["result"]["receipt"].is_null(){
                        match fault.as_deref(){
                            Some("wrong-request-digest")=>value["request_digest"]=json!("0".repeat(64)),
                            Some("wrong-receipt-reference")=>value["result"]["response"]["receipt_digest"]=json!("0".repeat(64)),
                            Some("wrong-receipt-owner")=>value["result"]["receipt"]["owner"]["operation_id"]=json!("wrong-owner"),
                            Some("wrong-consumption")=>{
                                value["result"]["consumption"]["attempt_id"]=json!("wrong-attempt");
                                value["result"]["receipt"]["consumption_digest"]=json!(climax_contracts::canonical::digest("consumption",&value["result"]["consumption"])?);
                                value["result"]["response"]["receipt_digest"]=json!(climax_contracts::canonical::digest("receipt",&value["result"]["receipt"])?);
                            },
                            Some("false-terminal")=>value["result"]["response"]["terminal"]=json!(true),
                            Some("wrong-writer")=>value["result"]["response"]["writer"]["generation"]=json!("wrong-generation"),
                            _=>{}
                        }
                    }
                    if value["result"]["schema"]=="climax.local-fence/1" {
                        match fault.as_deref(){
                            Some("wrong-fence-request")=>value["result"]["request"]["attempt_id"]=json!("wrong-attempt"),
                            Some("wrong-fence-owner")=>value["result"]["owner"]["operation_id"]=json!("wrong-owner"),
                            Some("wrong-fence-sequence")=>value["result"]["sequence"]=json!(0),
                            Some("wrong-fence-facts")=>value["result"]["dispatch_fenced"]=json!(false),
                            _=>{}
                        }
                    }
                    peer.verify(&stream)?;ipc::write_frame(&stream,&canonical(&value)?).await
                });
            }
        }}Ok(())
    }.await;
    stop.abort();
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    let cleanup = s.shutdown().await;
    result?;
    cleanup
}
pub(crate) fn control(s: &mut Supervisor, raw: &[u8]) -> Value {
    control_with_current(s, raw, Ok(None))
}
pub(crate) fn control_with_current(
    s: &mut Supervisor,
    raw: &[u8],
    current_identity: Result<Option<Value>>,
) -> Value {
    let result: Result<Value> = (|| {
        let current_identity = current_identity?;
        let v = ipc::decode(raw)?;
        if v["schema"] == "climax.local-fence-request/1" {
            return s.fence(&v);
        }
        keys(
            &v,
            &[
                "schema",
                "sender",
                "recipient",
                "t0_hex",
                "request_hex",
                "stdin_hex",
            ],
        )?;
        need(v["schema"] == "climax.local-call/1", "unsupported_version")?;
        need(
            v["sender"] == *s.context().peer() && v["recipient"] == *s.context().writer(),
            "stale_identity",
        )?;
        let request = unhex(text(&v["request_hex"])?)?;
        let stdin = unhex(text(&v["stdin_hex"])?)?;
        let peer = s.context().peer().clone();
        s.handle_with_current(
            &peer,
            text(&v["t0_hex"])?,
            &request,
            &stdin,
            current_identity.as_ref(),
        )
    })();
    let mut v = json!({"schema":"climax.local-reply/1","sender":s.context().writer(),"recipient":s.context().peer(),"request_digest":raw_digest(raw),"floor":s.store().floor().value(),"result":null,"error":null});
    match result {
        Ok(r) => v["result"] = r,
        Err(e) => v["error"] = json!(e),
    };
    v
}

#[cfg(test)]
#[path = "inspection_tests.rs"]
mod inspection_tests;

/// Native local entrance. The listener verifies its pinned broker peer before
/// invoking this dispatcher; prepare/start additionally read protected policy.
pub fn control_online(
    s: &mut Supervisor,
    raw: &[u8],
    reader: &impl climax_host_channel::online::CurrentPolicyReader,
    time: climax_contracts::authorization::Time,
) -> Value {
    let result: Result<Value> = (|| {
        let v = ipc::decode(raw)?;
        if v["schema"] == "climax.local-fence-request/2" {
            return s.fence(&v);
        }
        keys(
            &v,
            &[
                "schema",
                "sender",
                "recipient",
                "t0_hex",
                "request_hex",
                "stdin_hex",
            ],
        )?;
        need(v["schema"] == "climax.local-call/2", "unsupported_version")?;
        need(
            v["sender"] == *s.context().peer() && v["recipient"] == *s.context().writer(),
            "stale_identity",
        )?;
        let peer = s.context().peer().clone();
        s.handle_online(
            &peer,
            text(&v["t0_hex"])?,
            &unhex(text(&v["request_hex"])?)?,
            &unhex(text(&v["stdin_hex"])?)?,
            reader,
            time,
        )
    })();
    let mut v = json!({"schema":"climax.local-reply/2","sender":s.context().writer(),"recipient":s.context().peer(),"request_digest":raw_digest(raw),"floor":s.store().floor().value(),"result":null,"error":null});
    match result {
        Ok(r) => v["result"] = r,
        Err(e) => v["error"] = json!(e),
    };
    v
}
