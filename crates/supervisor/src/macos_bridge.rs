//! Anonymous-XPC Rust endpoint. Swift authenticates the native peer and forwards
//! one bounded opaque `climax.local-call/1` byte string; this module alone parses
//! canonical authority and invokes the accepted supervisor/journal path.
use crate::{
    Result, err,
    model::{SyntheticContext, keys},
    need,
    storage::{Floor, ReceiptStore},
    supervisor::Supervisor,
};
use climax_contracts::{
    canonical::{canonical, parse, raw_digest, unhex},
    schema::validate,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};
use tokio::sync::mpsc;

const MAX_FRAME: usize = 1_048_576;
const MAX_BINARY: usize = 67_108_864;
const MARKER: &[u8] = b"Climax M11 GitHub Actions native qualification only\n";

pub fn entry() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let (root_arg, floor_arg, fault) = match args.as_slice() {
        [_, mode, root] if mode == "--m11-create" => (root.as_str(), None, None),
        [_, mode, root, fault] if mode == "--m11-create" => {
            need(fault == "after-control", "unsupported_m11_fault")?;
            (root.as_str(), None, Some(fault.clone()))
        }
        [_, mode, root, floor] if mode == "--m11-reopen" => {
            (root.as_str(), Some(floor.as_str()), None)
        }
        [_, mode, root, floor, fault] if mode == "--m11-reopen" => {
            need(fault == "after-control", "unsupported_m11_fault")?;
            (root.as_str(), Some(floor.as_str()), Some(fault.clone()))
        }
        _ => {
            return Err(
                "usage: climax-supervisor-macos-bridge --m11-create ROOT [after-control] | --m11-reopen ROOT FLOOR_JSON [after-control]"
                    .into(),
            );
        }
    };
    let root = Path::new(root_arg);
    crate::storage::check_root(root)?;
    need(
        read_owned(&root.join("TASK-OWNED-M11"), 1024)? == MARKER,
        "not_m11_native_qualification",
    )?;
    let context = SyntheticContext::decode(&read_owned(&root.join("synthetic.json"), MAX_FRAME)?)?;
    need(
        context.macos.is_some() && context.linux.is_none() && Path::new(context.root()) == root,
        "macos_installation_required",
    )?;
    verify_bridge_identity(root, &context)?;
    let store = if let Some(floor_raw) = floor_arg {
        let floor_value = parse(floor_raw.as_bytes())?;
        need(
            canonical(&floor_value)? == floor_raw.as_bytes(),
            "canonical_mismatch",
        )?;
        let floor = Floor::decode(&floor_value)?;
        ReceiptStore::open(&root.join("receipts"), context, &floor)?
    } else {
        ReceiptStore::create(&root.join("receipts"), context)?
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?
        .block_on(serve(Supervisor::new(store, fault)?))
}

fn verify_bridge_identity(root: &Path, context: &SyntheticContext) -> Result<()> {
    let executable = fs::canonicalize(std::env::current_exe().map_err(err)?).map_err(err)?;
    need(executable.starts_with(root), "bridge_identity_mismatch")?;
    let metadata = fs::symlink_metadata(&executable).map_err(err)?;
    need(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.nlink() == 1
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o6000 == 0,
        "bridge_identity_mismatch",
    )?;
    let bytes = read_owned(&executable, MAX_BINARY)?;
    need(
        context.writer()["build_digest"] == raw_digest(&bytes),
        "bridge_identity_mismatch",
    )
}

fn read_owned(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut file = crate::native::open_regular(path)?;
    let metadata = file.metadata().map_err(err)?;
    need(
        metadata.is_file() && metadata.len() <= limit as u64,
        "bounds_exceeded",
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    need(bytes.len() <= limit, "bounds_exceeded")?;
    Ok(bytes)
}

fn read_frame(input: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    let mut first = [0u8; 1];
    match input.read(&mut first).map_err(err)? {
        0 => return Ok(None),
        1 => length[0] = first[0],
        _ => unreachable!(),
    }
    input.read_exact(&mut length[1..]).map_err(err)?;
    let size = u32::from_be_bytes(length) as usize;
    need(size > 0 && size <= MAX_FRAME, "bounds_exceeded")?;
    let mut raw = vec![0u8; size];
    input.read_exact(&mut raw).map_err(err)?;
    Ok(Some(raw))
}

fn write_frame(output: &mut impl Write, success: bool, payload: &[u8]) -> Result<()> {
    need(
        !payload.is_empty() && payload.len() <= MAX_FRAME,
        "bounds_exceeded",
    )?;
    output.write_all(&[u8::from(success)]).map_err(err)?;
    output
        .write_all(&(payload.len() as u32).to_be_bytes())
        .map_err(err)?;
    output.write_all(payload).map_err(err)?;
    output.flush().map_err(err)
}

fn reader_thread(tx: mpsc::Sender<Result<Vec<u8>>>) {
    let mut input = std::io::stdin().lock();
    loop {
        match read_frame(&mut input) {
            Ok(Some(raw)) => {
                if tx.blocking_send(Ok(raw)).is_err() {
                    return;
                }
            }
            Ok(None) => return,
            Err(error) => {
                let _ = tx.blocking_send(Err(error));
                return;
            }
        }
    }
}

fn writer_thread(mut rx: mpsc::Receiver<(bool, Vec<u8>)>) {
    let mut output = std::io::stdout().lock();
    while let Some((success, payload)) = rx.blocking_recv() {
        if write_frame(&mut output, success, &payload).is_err() {
            return;
        }
    }
}

async fn serve(mut supervisor: Supervisor) -> Result<()> {
    let (input_tx, mut input_rx) = mpsc::channel(8);
    let (output_tx, output_rx) = mpsc::channel(8);
    // A blocking stdin reader is intentionally detached. If the supervisor fails,
    // joining it would deadlock until the Swift parent closes the pipe. Process
    // teardown closes the descriptor; no state authority lives in this thread.
    let _reader = std::thread::spawn(move || reader_thread(input_tx));
    let writer = std::thread::spawn(move || writer_thread(output_rx));
    let mut timer = tokio::time::interval(Duration::from_millis(2));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut failure = None;
    loop {
        tokio::select! {
            biased;
            _ = timer.tick() => {
                if let Err(error) = supervisor.tick().await {
                    failure = Some(error);
                    break;
                }
            }
            frame = input_rx.recv() => {
                let Some(frame) = frame else { break; };
                let response = match frame {
                    Ok(raw) => match local_call(&mut supervisor, &raw) {
                        Ok(value) => (true, canonical(&value)?),
                        Err(error) => {
                            let text = error.to_string();
                            need(text.is_ascii() && !text.is_empty() && text.len() <= 256, "bridge_error_bounds")?;
                            (false, text.into_bytes())
                        }
                    },
                    Err(error) => {
                        let text = error.to_string();
                        need(text.is_ascii() && !text.is_empty() && text.len() <= 256, "bridge_error_bounds")?;
                        (false, text.into_bytes())
                    }
                };
                output_tx.try_send(response).map_err(|_| "bridge_output_backpressure")?;
            }
        }
    }
    let cleanup = supervisor.shutdown().await;
    drop(output_tx);
    let _ = writer.join();
    if let Some(error) = failure {
        return Err(error);
    }
    cleanup
}

fn local_call(supervisor: &mut Supervisor, raw: &[u8]) -> Result<Value> {
    need(!raw.is_empty() && raw.len() <= MAX_FRAME, "bounds_exceeded")?;
    let value = parse(raw)?;
    need(canonical(&value)? == raw, "canonical_mismatch")?;
    keys(
        &value,
        &[
            "schema",
            "sender",
            "recipient",
            "t0_hex",
            "request_hex",
            "stdin_hex",
        ],
    )?;
    need(
        value["schema"] == "climax.local-call/1",
        "unsupported_version",
    )?;
    need(
        value["sender"] == *supervisor.context().peer()
            && value["recipient"] == *supervisor.context().writer(),
        "stale_identity",
    )?;
    for field in ["t0_hex", "request_hex", "stdin_hex"] {
        validate(&value[field], "hex")?;
    }
    let t0 = value["t0_hex"].as_str().ok_or("schema_invalid")?;
    let request = unhex(value["request_hex"].as_str().ok_or("schema_invalid")?)?;
    let stdin = unhex(value["stdin_hex"].as_str().ok_or("schema_invalid")?)?;
    let peer = supervisor.context().peer().clone();
    let result = supervisor.handle(&peer, t0, &request, &stdin);
    let mut reply = json!({
        "schema":"climax.local-reply/1",
        "sender":supervisor.context().writer(),
        "recipient":supervisor.context().peer(),
        "request_digest":raw_digest(raw),
        "floor":supervisor.store().floor().value(),
        "result":null,
        "error":null
    });
    match result {
        Ok(value) => reply["result"] = value,
        Err(error) => reply["error"] = json!(error),
    }
    Ok(reply)
}
