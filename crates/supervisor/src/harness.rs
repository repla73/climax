//! Explicit synthetic development harness, not M06 authenticated IPC.
//! Inherited anonymous pipes only. Bounded input/output queues cannot block lifecycle ticks.
use crate::{
    Result, err,
    model::{SyntheticContext, keys},
    need,
    storage::{Floor, ReceiptStore},
    supervisor::Supervisor,
};
use climax_contracts::canonical::{canonical, parse, unhex};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::OFlags,
};
use serde_json::{Value, json};
use std::{io::Read, path::Path, time::Duration};
use tokio::{io::unix::AsyncFd, sync::mpsc};
const FRAME: usize = 1048576;
const MARKER: &[u8] = b"Climax M05 disposable process tests only\n";
pub fn entry() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    need(
        (3..=5).contains(&args.len())
            && ["--synthetic-create", "--synthetic-reopen"].contains(&args[1].as_str()),
        "usage: climax-supervisor --synthetic-create ROOT | --synthetic-reopen ROOT FLOOR_JSON [CRASH_POINT]",
    )?;
    need(
        if args[1] == "--synthetic-create" {
            args.len() == 3 || args.len() == 4
        } else {
            args.len() == 4 || args.len() == 5
        },
        "invalid_arguments",
    )?;
    let root = Path::new(&args[2]);
    crate::storage::check_root(root)?;
    need(
        read_owned(&root.join("TASK-OWNED-M05"), 1024)? == MARKER,
        "not_m05_synthetic",
    )?;
    let context = SyntheticContext::decode(&read_owned(&root.join("synthetic.json"), FRAME)?)?;
    need(Path::new(context.root()) == root, "binding_mismatch")?;
    need(
        context.writer()["build_digest"]
            == climax_contracts::canonical::raw_digest(&read_owned(
                &std::env::current_exe().map_err(err)?,
                67108864,
            )?),
        "stale_identity",
    )?;
    let store = if args[1] == "--synthetic-create" {
        ReceiptStore::create(&root.join("receipts"), context)?
    } else {
        let floor = Floor::decode(&parse(
            args.get(3).ok_or("missing_recovery_floor")?.as_bytes(),
        )?)?;
        ReceiptStore::open(&root.join("receipts"), context, &floor)?
    };
    let crash = if args[1] == "--synthetic-create" {
        args.get(3)
    } else {
        args.get(4)
    }
    .cloned();
    if let Some(point) = &crash {
        need(
            [
                "after-control",
                "after-consume",
                "after-spawn",
                "after-native",
                "after-finish",
                "sqlite-full",
                "pidfd-failure",
                "delay-cleanup",
            ]
            .contains(&point.as_str()),
            "invalid_fault",
        )?;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?;
    runtime.block_on(serve(Supervisor::new(store, crash)?))
}
fn read_owned(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut f = crate::native::open_regular(path)?;
    let m = f.metadata().map_err(err)?;
    need(m.is_file() && m.len() <= limit as u64, "bounds_exceeded")?;
    let mut raw = Vec::new();
    f.by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(err)?;
    need(raw.len() <= limit, "bounds_exceeded")?;
    Ok(raw)
}
fn async_pipe(fd: impl AsFd) -> Result<AsyncFd<OwnedFd>> {
    let stat = rustix::fs::fstat(&fd).map_err(err)?;
    need(
        stat.st_mode & libc::S_IFMT == libc::S_IFIFO,
        "synthetic_pipe_required",
    )?;
    let owned = rustix::io::dup(fd).map_err(err)?;
    rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC).map_err(err)?;
    let flags = rustix::fs::fcntl_getfl(&owned).map_err(err)?;
    rustix::fs::fcntl_setfl(&owned, flags | OFlags::NONBLOCK).map_err(err)?;
    AsyncFd::new(owned).map_err(err)
}
async fn read_frames(fd: AsyncFd<OwnedFd>, tx: mpsc::Sender<Result<Vec<u8>>>) {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let result = async {
            let mut ready = fd.readable().await.map_err(err)?;
            match ready
                .try_io(|fd| rustix::io::read(fd.get_ref(), &mut buf).map_err(std::io::Error::from))
            {
                Ok(r) => r.map(Some).map_err(err),
                Err(_) => Ok(None),
            }
        }
        .await;
        match result {
            Ok(None) => continue,
            Ok(Some(0)) => {
                if !bytes.is_empty() {
                    let _ = tx.send(Err("incomplete_frame".into())).await;
                }
                break;
            }
            Ok(Some(n)) => {
                for byte in &buf[..n] {
                    if *byte == b'\n' {
                        if tx.send(Ok(std::mem::take(&mut bytes))).await.is_err() {
                            return;
                        }
                    } else {
                        bytes.push(*byte);
                        if bytes.len() > FRAME {
                            let _ = tx.send(Err("bounds_exceeded".into())).await;
                            return;
                        }
                    }
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                break;
            }
        }
    }
}
async fn write_frames(fd: AsyncFd<OwnedFd>, mut rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
    while let Some(raw) = rx.recv().await {
        let mut rest = &raw[..];
        while !rest.is_empty() {
            let mut ready = fd.writable().await.map_err(err)?;
            match ready
                .try_io(|fd| rustix::io::write(fd.get_ref(), rest).map_err(std::io::Error::from))
            {
                Ok(Ok(0)) => return Err("output_closed".into()),
                Ok(Ok(n)) => rest = &rest[n..],
                Ok(Err(e)) => return Err(err(e)),
                Err(_) => {}
            }
        }
    }
    Ok(())
}
fn enqueue(tx: &mpsc::Sender<Vec<u8>>, value: Value) -> Result<()> {
    let mut raw = canonical(&value)?;
    need(raw.len() <= FRAME, "bounds_exceeded")?;
    raw.push(b'\n');
    // A dropped delivery changes no durable replay response and grants no retry.
    match tx.try_send(raw) {
        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
        Err(_) => Err("output_closed".into()),
    }
}
async fn serve(mut supervisor: Supervisor) -> Result<()> {
    let input = async_pipe(std::io::stdin())?;
    let output = async_pipe(std::io::stdout())?;
    let (itx, mut irx) = mpsc::channel(8);
    let (otx, orx) = mpsc::channel(8);
    let reader = tokio::spawn(read_frames(input, itx));
    let writer = tokio::spawn(write_frames(output, orx));
    enqueue(
        &otx,
        json!({"schema":"climax.m05-harness/1","floor":supervisor.store().floor().value(),"writer":supervisor.context().writer()}),
    )?;
    let mut timer = tokio::time::interval(Duration::from_millis(2));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut failure = None;
    loop {
        tokio::select! {
            biased;
            _=timer.tick()=>{if let Err(e)=supervisor.tick().await{failure=Some(e);break;}},
            frame=irx.recv()=>{
                let Some(frame)=frame else{break};
                let result=match frame{Ok(raw)=>control(&mut supervisor,&raw),Err(e)=>Err(e)};
                let value=match result{Ok(result)=>json!({"result":result,"floor":supervisor.store().floor().value()}),Err(e)=>json!({"error":e,"floor":supervisor.store().floor().value()})};
                if let Err(e)=enqueue(&otx,value){failure=Some(e);break;}
            }
        }
    }
    reader.abort();
    let cleanup = supervisor.shutdown().await;
    drop(otx);
    // On timeout runtime teardown closes the nonblocking writer and its bounded queue.
    if let Ok(result) = tokio::time::timeout(Duration::from_millis(200), writer).await {
        result.map_err(err)??;
    }
    if let Some(e) = failure {
        return Err(e);
    }
    cleanup
}
fn control(supervisor: &mut Supervisor, raw: &[u8]) -> Result<Value> {
    let v = parse(raw)?;
    keys(&v, &["peer", "t0_hex", "request_hex", "stdin_hex"])?;
    for field in ["t0_hex", "request_hex", "stdin_hex"] {
        climax_contracts::schema::validate(&v[field], "hex")?;
    }
    let request = unhex(crate::text(&v["request_hex"]))?;
    let stdin = unhex(crate::text(&v["stdin_hex"]))?;
    supervisor.handle(&v["peer"], crate::text(&v["t0_hex"]), &request, &stdin)
}
