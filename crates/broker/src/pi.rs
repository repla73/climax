//! M07 inherited-pipe adapter and broker-written NON-authoritative Pi projection
//! journal. Neither this journal nor a Pi response is a grant/receipt/T2.
use climax_contracts::{
    canonical::{canonical, digest, hex, parse, raw_digest, unhex},
    schema::{Record, validate},
};
use climax_ipc::{self as ipc, Peer, Pipe, Result, err, keys, need, text, uint};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
const MAX_RECORDS: usize = 256;
const MAX_BYTES: usize = 33_554_432;
const ADAPTER: &str = "climax.pi-adapter/1:pi-0.85.1:deterministic";

struct Journal {
    file: File,
    records: Vec<Value>,
    sequence: u64,
    digest: String,
    bytes: usize,
}
/// Offline inspection holds the existing shared projection lock without Pi IPC
/// or journal append. It cannot grant, settle, consume or create a request.
pub(crate) struct UpgradeJournal(Journal, Option<(std::path::PathBuf, Value)>);
fn inspection_binding(path: &Path) -> Result<Value> {
    let m = std::fs::symlink_metadata(path).map_err(err)?;
    need(m.is_file() && !m.file_type().is_symlink() && m.nlink() == 1,
        "unsafe_pi_journal")?;
    let raw = ipc::read_regular(path, MAX_BYTES)?;
    Ok(json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),
        "mode":m.mode(),"bytes":m.len(),"modified":[m.mtime(),m.mtime_nsec()],
        "changed":[m.ctime(),m.ctime_nsec()],"sha256":raw_digest(&raw)}))
}
impl UpgradeJournal {
    pub(crate) fn inspect(root: &Path, worker: &Value, endpoint: &Value, floor: &Value) -> Result<Self> {
        need(!floor.is_null(), "existing_pi_floor_required")?;
        let path = root.join("pi-projection.jsonl");
        let before = inspection_binding(&path)?;
        let journal = Journal::open_mode(root, worker, endpoint, floor, true)?;
        need(inspection_binding(&path)? == before, "snapshot_inconclusive")?;
        let m = journal.file.metadata().map_err(err)?;
        need(before["dev"] == m.dev() && before["ino"] == m.ino(), "snapshot_inconclusive")?;
        Ok(Self(journal, Some((path, before))))
    }
    pub(crate) fn check(&self) -> Result<()> {
        if let Some((path, before)) = &self.1 {
            need(inspection_binding(path)? == *before, "snapshot_inconclusive")?;
            let m = self.0.file.metadata().map_err(err)?;
            need(before["dev"] == m.dev() && before["ino"] == m.ino(), "snapshot_inconclusive")?;
        }
        Ok(())
    }
    pub(crate) fn floor(&self) -> Value {
        self.0.floor()
    }
    pub(crate) fn quiescent(&self) -> bool {
        self.0.records.iter().all(|r| r["complete"] == true)
    }
}

impl Journal {
    fn open(root: &Path, worker: &Value, endpoint: &Value, floor: &Value) -> Result<Self> {
        Self::open_mode(root, worker, endpoint, floor, false)
    }
    fn open_mode(root: &Path, worker: &Value, endpoint: &Value, floor: &Value, read_only: bool) -> Result<Self> {
        need(!read_only || !floor.is_null(), "existing_pi_floor_required")?;
        ipc::private_root(root)?;
        let path = root.join("pi-projection.jsonl");
        let header = canonical(
            &json!({"kind":"climax.pi-projection/1","worker":worker,"endpoint":endpoint}),
        )?;
        let mut options = OpenOptions::new();
        options.read(true).append(!read_only).mode(0o600).custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        );
        if floor.is_null() {
            options.create_new(true);
        }
        let mut file = options.open(&path).map_err(err)?;
        if read_only {
            file.try_lock_shared().map_err(|_| "snapshot_inconclusive")?;
        } else { file.try_lock().map_err(err)?; }
        let m = file.metadata().map_err(err)?;
        need(
            m.is_file()
                && m.uid() == rustix::process::geteuid().as_raw()
                && m.mode() & 0o077 == 0
                && m.len() as usize <= MAX_BYTES,
            "unsafe_pi_journal",
        )?;
        if floor.is_null() {
            file.write_all(&header).map_err(err)?;
            file.write_all(b"\n").map_err(err)?;
            file.sync_all().map_err(err)?;
            File::open(root).map_err(err)?.sync_all().map_err(err)?;
        }
        file.seek(SeekFrom::Start(0)).map_err(err)?;
        let mut raw = Vec::new();
        file.read_to_end(&mut raw).map_err(err)?;
        need(
            raw.ends_with(b"\n") && raw.len() <= MAX_BYTES,
            "invalid_pi_journal",
        )?;
        let mut lines = raw[..raw.len() - 1].split(|b| *b == b'\n');
        need(lines.next() == Some(header.as_slice()), "stale_identity")?;
        let mut j = Self {
            file,
            records: Vec::new(),
            sequence: 0,
            digest: raw_digest(&header),
            bytes: raw.len(),
        };
        let mut seen = floor.is_null() || j.floor() == *floor;
        if !floor.is_null() {
            keys(floor, &["sequence", "digest"])?;
            uint(&floor["sequence"])?;
            validate(&floor["digest"], "digest")?;
        }
        for line in lines {
            let event = ipc::decode(line)?;
            keys(&event, &["sequence", "previous", "event"])?;
            need(
                uint(&event["sequence"])? == j.sequence + 1 && event["previous"] == j.digest,
                "invalid_pi_journal",
            )?;
            j.apply(&event["event"])?;
            j.sequence += 1;
            j.digest = raw_digest(line);
            if j.floor() == *floor {
                seen = true;
            }
        }
        need(seen, "stale_pi_journal")?;
        Ok(j)
    }
    fn floor(&self) -> Value {
        json!({"sequence":self.sequence,"digest":self.digest})
    }
    fn find(&self, raw: &str) -> Result<Option<usize>> {
        if let Some(i) = self.records.iter().position(|r| r["request_hex"] == raw) {
            return Ok(Some(i));
        }
        let q = Record::decode(&unhex(raw)?, "pi-request", true)?;
        for (i, r) in self.records.iter().enumerate() {
            let old = Record::decode(&unhex(text(&r["request_hex"])?)?, "pi-request", true)?;
            if ["owner", "attempt_id", "request_id"]
                .iter()
                .all(|k| old.value()[k] == q.value()[k])
            {
                need(r["request_hex"] == raw, "retry_conflict")?;
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
    fn apply(&mut self, event: &Value) -> Result<()> {
        match text(&event["kind"])? {
            "reserve" => {
                keys(event, &["kind", "record"])?;
                let r = &event["record"];
                keys(r, &["request_hex", "ordinal", "updates_hex", "complete"])?;
                need(
                    self.records.len() < MAX_RECORDS
                        && uint(&r["ordinal"])? == self.records.len() as u64 + 1
                        && r["updates_hex"] == json!([])
                        && r["complete"] == false,
                    "invalid_pi_journal",
                )?;
                need(
                    self.find(text(&r["request_hex"])?)?.is_none(),
                    "retry_conflict",
                )?;
                self.records.push(r.clone());
            }
            "update" => {
                keys(event, &["kind", "request_hex", "update_hex", "complete"])?;
                let i = self
                    .find(text(&event["request_hex"])?)?
                    .ok_or("invalid_pi_journal")?;
                let u = Record::decode(&unhex(text(&event["update_hex"])?)?, "pi-update", true)?;
                let q = Record::decode(
                    &unhex(text(&self.records[i]["request_hex"])?)?,
                    "pi-request",
                    true,
                )?;
                for k in [
                    "owner",
                    "attempt_id",
                    "request_id",
                    "action",
                    "plan_digest",
                    "cursor",
                    "worker",
                ] {
                    need(q.value()[k] == u.value()[k], "binding_mismatch")?;
                }
                let r = &mut self.records[i];
                need(
                    r["complete"] == false && event["complete"].is_boolean(),
                    "invalid_pi_journal",
                )?;
                let complete = event["complete"] == true;
                let expected = uint(&r["ordinal"])? * 2 - u64::from(!complete);
                need(
                    uint(&u.value()["sequence"])? == expected,
                    "invalid_pi_journal",
                )?;
                let updates = r["updates_hex"]
                    .as_array_mut()
                    .ok_or("invalid_pi_journal")?;
                need(
                    updates.len() < 2 && (complete || updates.is_empty()),
                    "invalid_pi_journal",
                )?;
                updates.push(event["update_hex"].clone());
                r["complete"] = json!(complete);
            }
            _ => return Err("invalid_pi_journal".into()),
        }
        Ok(())
    }
    fn append(&mut self, event: &Value) -> Result<()> {
        let line =
            canonical(&json!({"sequence":self.sequence+1,"previous":self.digest,"event":event}))?;
        need(self.bytes + line.len() < MAX_BYTES, "bounds_exceeded")?;
        // Apply first only to a clone; a failed validation writes no record.
        let old = self.records.clone();
        self.apply(event)?;
        let result = (|| {
            self.file.write_all(&line).map_err(err)?;
            self.file.write_all(b"\n").map_err(err)?;
            self.file.sync_all().map_err(err)
        })();
        if let Err(e) = result {
            self.records = old;
            return Err(e);
        }
        self.sequence += 1;
        self.digest = raw_digest(&line);
        self.bytes += line.len() + 1;
        Ok(())
    }
}
pub struct PiBridge {
    input: Pipe,
    output: Pipe,
    peer: Peer,
    worker: Value,
    endpoint: Value,
    journal: Journal,
    pending: Option<String>,
    poisoned: bool,
    tool_calls: u64,
    fault: Option<String>,
}
pub enum Begin {
    Forward,
    Complete(Value),
}
impl PiBridge {
    pub async fn new(root: &Path, cfg: &Value, endpoint: &Value) -> Result<Self> {
        keys(
            cfg,
            &["worker", "peer", "floor", "read_fd", "write_fd", "fault"],
        )?;
        need(
            cfg["fault"].is_null()
                || ["pi-after-reserve", "pi-after-update"]
                    .iter()
                    .any(|f| cfg["fault"] == *f),
            "invalid_fault",
        )?;
        validate(&cfg["worker"], "component")?;
        validate(endpoint, "component")?;
        need(
            cfg["read_fd"] == 3 && cfg["write_fd"] == 4,
            "invalid_pipe_roles",
        )?;
        // These exact anonymous FIFOs are installed by the trusted task launcher.
        let input_file = OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open("/proc/self/fd/3")
            .map_err(err)?;
        let output_file = OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open("/proc/self/fd/4")
            .map_err(err)?;
        let journal = Journal::open(root, &cfg["worker"], endpoint, &cfg["floor"])?;
        let bridge = Self {
            input: Pipe::new(input_file)?,
            output: Pipe::new(output_file)?,
            peer: Peer::pin(&cfg["peer"])?,
            worker: cfg["worker"].clone(),
            endpoint: endpoint.clone(),
            journal,
            pending: None,
            poisoned: false,
            tool_calls: 0,
            fault: cfg["fault"].as_str().map(str::to_owned),
        };
        let mut raw = Vec::new();
        for r in &bridge.journal.records {
            raw.extend(canonical(r)?);
        }
        bridge.send(&json!({"kind":"bootstrap","mode":"deterministic","worker":bridge.worker,"endpoint":bridge.endpoint,"records":bridge.journal.records.len(),"history_digest":raw_digest(&raw)})).await?;
        need(
            bridge.read_with_timeout(30).await? == json!({"kind":"history_ready"}),
            "pi_protocol",
        )?;
        for r in &bridge.journal.records {
            bridge.send(&json!({"kind":"history","record":r})).await?;
            need(
                bridge.read().await? == json!({"kind":"history_ack"}),
                "pi_protocol",
            )?;
        }
        let ready = bridge.read_with_timeout(30).await?;
        keys(&ready, &["kind", "worker", "adapter", "counters"])?;
        need(
            ready["kind"] == "ready"
                && ready["worker"] == bridge.worker
                && ready["adapter"] == ADAPTER,
            "stale_identity",
        )?;
        bridge.counts(&ready["counters"])?;
        Ok(bridge)
    }
    pub fn floor(&self) -> Value {
        self.journal.floor()
    }
    async fn send(&self, v: &Value) -> Result<()> {
        self.peer.alive()?;
        self.output.write(v).await
    }
    async fn read(&self) -> Result<Value> {
        self.read_with_timeout(3).await
    }
    async fn read_with_timeout(&self, seconds: u64) -> Result<Value> {
        self.peer.alive()?;
        let raw = tokio::time::timeout(Duration::from_secs(seconds), self.input.read())
            .await
            .map_err(|_| "pi_timeout")??;
        self.peer.alive()?;
        ipc::decode(&raw)
    }
    fn counts(&self, v: &Value) -> Result<()> {
        keys(
            v,
            &["credentials", "modelStore", "forbiddenActions", "toolCalls"],
        )?;
        need(
            v["credentials"] == 0
                && v["modelStore"] == 0
                && v["forbiddenActions"] == 0
                && uint(&v["toolCalls"])? == self.tool_calls,
            "pi_effect_or_call_mismatch",
        )
    }
    fn request(&self, q: &Value) -> Result<String> {
        let r = Record::from_value(q.clone(), "pi-request")?;
        let p = Record::decode(&unhex(text(&q["plan_hex"])?)?, "plan", true)?;
        need(
            q["worker"] == self.worker
                && p.value()["components"]["pi"] == self.worker
                && p.value()["components"]["supervisor"] == self.endpoint,
            "stale_identity",
        )?;
        need(r.original_bytes().len() <= 131072, "bounds_exceeded")?;
        Ok(hex(r.original_bytes()))
    }
    pub async fn begin(&mut self, q: &Value, deadline: i64) -> Result<Begin> {
        need(
            !self.poisoned && self.pending.is_none(),
            "pi_channel_poisoned",
        )?;
        let raw = self.request(q)?;
        need(self.journal.find(&raw)?.is_none(), "retry_conflict")?;
        self.poisoned = true;
        self.send(&json!({"kind":"call","request_hex":raw,"deadline_ms":deadline}))
            .await?;
        let reserve = self.read().await?;
        let expected = json!({"kind":"reserve","record":{"request_hex":raw,"ordinal":self.journal.records.len()+1,"updates_hex":[],"complete":false}});
        need(reserve == expected, "binding_mismatch")?;
        self.journal.append(&reserve)?;
        if self.fault.as_deref() == Some("pi-after-reserve") {
            std::process::abort();
        }
        self.tool_calls += 1;
        self.pending = Some(raw.clone());
        self.send(&json!({"kind":"ack"})).await?;
        for _ in 0..4 {
            let message = self.read().await?;
            match text(&message["kind"])? {
                "forward" => {
                    keys(&message, &["kind", "request_hex"])?;
                    need(message["request_hex"] == raw, "binding_mismatch")?;
                    return Ok(Begin::Forward);
                }
                "update" => {
                    self.update(&message, q, None)?;
                    self.send(&json!({"kind":"ack"})).await?;
                }
                "done" => {
                    let update = self.done(&message)?;
                    return Ok(Begin::Complete(update));
                }
                _ => return Err("pi_protocol".into()),
            }
        }
        Err("pi_protocol".into())
    }
    fn update(&mut self, message: &Value, q: &Value, physical: Option<&Value>) -> Result<()> {
        keys(message, &["kind", "request_hex", "update_hex", "complete"])?;
        need(
            Some(text(&message["request_hex"])?) == self.pending.as_deref(),
            "binding_mismatch",
        )?;
        let u = Record::decode(&unhex(text(&message["update_hex"])?)?, "pi-update", true)?;
        let i = self
            .journal
            .find(text(&message["request_hex"])?)?
            .ok_or("pi_protocol")?;
        let seq = uint(&self.journal.records[i]["ordinal"])? * 2;
        let expected = if let Some(p) = physical {
            project(q, p, seq)?
        } else {
            let complete = message["complete"] == true;
            need(complete || q["action"] == "execute", "pi_protocol")?;
            projection(
                q,
                seq - u64::from(!complete),
                if complete { "rejected" } else { "progress" },
                Value::Null,
                Value::Null,
                Value::Null,
            )
        };
        need(
            *u.value() == expected && (physical.is_none() || message["complete"] == true),
            "pi_projection_mismatch",
        )?;
        self.journal.append(message)
    }
    fn done(&mut self, v: &Value) -> Result<Value> {
        keys(v, &["kind", "update_hex", "error", "counters"])?;
        self.counts(&v["counters"])?;
        need(v["error"].is_null(), "outcome_unknown")?;
        let raw = self.pending.as_ref().ok_or("pi_protocol")?;
        let i = self.journal.find(raw)?.ok_or("pi_protocol")?;
        let r = &self.journal.records[i];
        need(
            r["complete"] == true
                && r["updates_hex"].as_array().and_then(|a| a.last()) == Some(&v["update_hex"]),
            "pi_projection_mismatch",
        )?;
        let update = parse(&unhex(text(&v["update_hex"])?)?)?;
        self.pending = None;
        self.poisoned = false;
        Ok(update)
    }
    pub async fn finish(&mut self, q: &Value, physical: &Value) -> Result<Value> {
        self.send(&json!({"kind":"physical","result":physical,"error":null}))
            .await?;
        let event = self.read().await?;
        need(event["kind"] == "update", "pi_protocol")?;
        self.update(&event, q, Some(physical))?;
        if self.fault.as_deref() == Some("pi-after-update") {
            std::process::abort();
        }
        self.send(&json!({"kind":"ack"})).await?;
        let done = self.read().await?;
        need(done["kind"] == "done", "pi_protocol")?;
        self.done(&done)
    }
    pub async fn replay(&mut self, q: &Value) -> Result<Value> {
        need(
            !self.poisoned && self.pending.is_none(),
            "pi_channel_poisoned",
        )?;
        let raw = self.request(q)?;
        let i = self.journal.find(&raw)?.ok_or("unknown_pi_request")?;
        need(
            self.journal.records[i]["complete"] == true,
            "outcome_unknown",
        )?;
        self.pending = Some(raw.clone());
        self.poisoned = true;
        self.send(&json!({"kind":"call","request_hex":raw,"deadline_ms":0}))
            .await?;
        let done = self.read().await?;
        need(done["kind"] == "done", "pi_protocol")?;
        self.done(&done)
    }
}
fn projection(
    q: &Value,
    sequence: u64,
    kind: &str,
    receipt: Value,
    output_digest: Value,
    output: Value,
) -> Value {
    json!({"schema":"climax.pi-update/1","owner":q["owner"],"attempt_id":q["attempt_id"],"sequence":sequence,"kind":kind,"receipt_digest":receipt,"output_digest":output_digest,"terminal":false,"action":q["action"],"request_id":q["request_id"],"plan_digest":q["plan_digest"],"cursor":q["cursor"],"worker":q["worker"],"output":output})
}
fn project(q: &Value, p: &Value, sequence: u64) -> Result<Value> {
    let r = &p["response"];
    let receipt = &p["receipt"];
    let kind = if r["disposition"] == "rejected" {
        "rejected"
    } else if q["action"] == "collect" {
        "collected"
    } else if q["action"] == "cancel" {
        "cancel_ack"
    } else if receipt.is_null() {
        "progress"
    } else {
        "result"
    };
    let output_digest = if kind == "result" {
        json!(digest(
            "output",
            &json!({"stdout":receipt["stdout"],"stderr":receipt["stderr"]})
        )?)
    } else if kind == "collected" {
        r["output_digest"].clone()
    } else {
        Value::Null
    };
    let out = projection(
        q,
        sequence,
        kind,
        r["receipt_digest"].clone(),
        output_digest,
        if kind == "collected" {
            r["output"].clone()
        } else {
            Value::Null
        },
    );
    validate(&out, "pi-update")?;
    Ok(out)
}

/// Slice the original canonical root member. No authority-bearing bytes are
/// replaced by parsing and reserialization when creating the Pi carrier.
pub fn original_invocation(raw: &[u8]) -> Result<Vec<u8>> {
    Record::decode(raw, "plan", true)?;
    fn string_end(raw: &[u8], start: usize) -> Result<usize> {
        let mut i = start + 1;
        while i < raw.len() {
            if raw[i] == b'\\' {
                i += 2;
                continue;
            }
            if raw[i] == b'"' {
                return Ok(i + 1);
            }
            i += 1;
        }
        Err("json_invalid".into())
    }
    let mut i = 0;
    let mut depth = 0;
    while i < raw.len() {
        match raw[i] {
            b'"' => {
                let end = string_end(raw, i)?;
                if depth == 1 && &raw[i..end] == b"\"invocation\"" && raw.get(end) == Some(&b':') {
                    let start = end + 1;
                    need(raw.get(start) == Some(&b'{'), "schema_invalid")?;
                    let mut j = start;
                    let mut nested = 0;
                    while j < raw.len() {
                        match raw[j] {
                            b'"' => {
                                j = string_end(raw, j)?;
                                continue;
                            }
                            b'{' | b'[' => nested += 1,
                            b'}' | b']' => {
                                nested -= 1;
                                if nested == 0 {
                                    let bytes = raw[start..=j].to_vec();
                                    Record::decode(&bytes, "invocation", true)?;
                                    return Ok(bytes);
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    return Err("json_invalid".into());
                }
                i = end;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    Err("schema_invalid".into())
}

#[cfg(test)]
mod lifecycle_inspection_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn pi_inspection_uses_shared_read_only_lease_and_preserves_projection() {
        let root=std::env::temp_dir().join(format!("pi-inspection-{}",std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let worker=json!({"test":"pi"}); let endpoint=json!({"test":"supervisor"});
        let writer=Journal::open(&root,&worker,&endpoint,&Value::Null).unwrap();
        let floor=writer.floor();
        assert!(UpgradeJournal::inspect(&root,&worker,&endpoint,&floor).is_err()); drop(writer);
        let before=inspection_binding(&root.join("pi-projection.jsonl")).unwrap();
        let inspected=UpgradeJournal::inspect(&root,&worker,&endpoint,&floor).unwrap();
        let second=UpgradeJournal::inspect(&root,&worker,&endpoint,&floor).unwrap();
        assert_eq!(inspected.floor(),floor); assert!(inspected.quiescent());
        assert!(Journal::open(&root,&worker,&endpoint,&floor).is_err());
        inspected.check().unwrap(); second.check().unwrap(); drop(inspected); drop(second);
        assert_eq!(inspection_binding(&root.join("pi-projection.jsonl")).unwrap(),before);
        let writer=Journal::open(&root,&worker,&endpoint,&floor).unwrap();
        assert_eq!(writer.floor(),floor); drop(writer); std::fs::remove_dir_all(root).unwrap();
    }
}
