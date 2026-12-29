//! Protected broker state that can be read without the execution database.
//! Publication is immutable. The lifecycle transaction must bind its digest
//! before it can select a replacement execution generation.
use super::{RecoveryFloor, Result, SqliteStore, StoreInspection, checkpoint, codec, fs, io, require};
use climax_contracts::{
    canonical::{canonical, raw_digest},
    schema::Record,
};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Write,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

const SCHEMA: &str = "climax.broker-control/1";
const MAX_BYTES: usize = 2 * codec::MAX_IMAGE;
const NAME: &str = "broker-control.json";

fn floor_value(floor: &RecoveryFloor) -> Value {
    json!({"revision":floor.revision,"sequence":floor.sequence,
        "claims":floor.claims,"attempts":floor.attempts,"digest":floor.digest})
}

fn read(path: &Path) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or("control_custody")?;
    climax_ipc::private_root(parent).map_err(|_| "control_custody")?;
    let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.uid(), m.mode(), m.nlink(),
        m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    let before = io(fs::symlink_metadata(path))?;
    require(before.is_file() && before.uid() == rustix::process::geteuid().as_raw()
        && before.mode() & 0o7777 == 0o600 && before.nlink() == 1, "control_custody")?;
    let bytes = climax_ipc::read_regular(path, MAX_BYTES).map_err(|_| "control_custody")?;
    require(bytes.len() as u64 == before.len()
        && stamp(&io(fs::symlink_metadata(path))?) == stamp(&before), "control_custody")?;
    Ok(bytes)
}

fn persist(parent: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    climax_ipc::private_root(parent).map_err(|_| "control_custody")?;
    require(bytes.len() <= MAX_BYTES, "bounds_exceeded")?;
    let directory = io(File::open(parent))?;
    let mut file = File::from(rustix::fs::openat(&directory, ".",
        rustix::fs::OFlags::TMPFILE | rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_raw_mode(0o600)).map_err(|_| "control_publication")?);
    io(file.write_all(bytes))?;
    io(file.sync_all())?;
    let descriptor = format!("/proc/self/fd/{}", file.as_raw_fd());
    match rustix::fs::linkat(rustix::fs::CWD, descriptor, &directory, name, rustix::fs::AtFlags::SYMLINK_FOLLOW) {
        Ok(()) => (),
        Err(rustix::io::Errno::EXIST) => {
            // Retry only the exact original package/lifecycle transaction.
            require(read(&parent.join(name))? == bytes, "control_publication_conflict")?;
        },
        Err(_) => return Err("control_publication"),
    }
    io(file.sync_all())?;
    io(directory.sync_all())?;
    require(read(&parent.join(name))? == bytes, "control_publication_conflict")
}

fn projection(state: &crate::store::DomainState, floor: &RecoveryFloor) -> Result<Vec<u8>> {
    let body = codec::encode(&state.control_after_retirement()?)?;
    let body = std::str::from_utf8(&body).map_err(|_| "quarantined")?;
    canonical(&json!({"schema":SCHEMA,"source_floor":floor_value(floor),
        "control_sha256":raw_digest(body.as_bytes()),"control":body}))
}

// The selected protected floor chooses one of two full authority snapshots.
// Before advancing that floor, install and fsync the successor in the other
// slot. Execution failure cannot erase the record chosen by the old floor.
fn slot(floor: &RecoveryFloor) -> String {
    format!("broker-control-{}.json", floor.revision % 2)
}

fn decode(bytes: &[u8], broker: &Record, protected_floor: &RecoveryFloor) -> Result<crate::store::DomainState> {
    let value = climax_contracts::canonical::committed(bytes)?;
    require(value.as_object().is_some_and(|fields| fields.len() == 4)
        && value["schema"] == SCHEMA && value["source_floor"] == floor_value(protected_floor),
        "control_floor_changed")?;
    let body = value["control"].as_str().ok_or("control_custody")?.as_bytes();
    require(value["control_sha256"] == raw_digest(body), "control_publication_conflict")?;
    let state = codec::decode(body)?;
    require(state.broker() == broker && state.sequence == protected_floor.sequence
        && Some(state.revision()) == protected_floor.revision.checked_add(1), "control_floor_changed")?;
    require(state.operations().is_empty() && state.claims().is_empty()
        && state.nonces.is_empty() && state.attempt_ids.is_empty()
        && state.output_collections.is_empty(), "control_contains_execution_history")?;
    Ok(state)
}

fn publish_live(parent: &Path, state: &crate::store::DomainState, floor: &RecoveryFloor) -> Result<()> {
    let bytes = projection(state, floor)?;
    let name = slot(floor);
    let selected = parent.join(&name);
    match fs::symlink_metadata(&selected) {
        Ok(_) if read(&selected)? == bytes => return io(io(File::open(parent))?.sync_all()),
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err("control_custody"),
    }
    // The pending name is fixed per slot. If only this rename was lost, a
    // retry must present the exact same bytes before it can finish it.
    let pending = format!("{name}.pending");
    persist(parent, &pending, &bytes)?;
    io(fs::rename(parent.join(pending), &selected))?;
    io(io(File::open(parent))?.sync_all())?;
    require(read(&selected)? == bytes, "control_publication_conflict")
}

pub(crate) fn copy_selected(parent: &Path, destination: &Path, broker: &Record,
    floor: &RecoveryFloor) -> Result<Option<String>> {
    let path = parent.join(slot(floor));
    let bytes = match fs::symlink_metadata(&path) {
        Ok(_) => read(&path)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("control_custody"),
    };
    decode(&bytes, broker, floor)?;
    persist(destination, NAME, &bytes)?;
    require(read(&path)? == bytes, "control_publication_conflict")?;
    Ok(Some(raw_digest(&bytes)))
}

impl StoreInspection {
    /// The old combined format is read only for the first protected transition.
    pub fn preserve_control(&self, destination: &Path, protected_floor: &RecoveryFloor) -> Result<String> {
        self.check().map_err(|_| "snapshot_inconclusive")?;
        require(self.floor() == protected_floor, "control_floor_changed")?;
        require(!destination.starts_with(self.source.source_path()), "control_custody")?;
        let bytes = projection(self.snapshot(), protected_floor)?;
        persist(destination, NAME, &bytes)?;
        self.check().map_err(|_| "snapshot_inconclusive")?;
        Ok(raw_digest(&bytes))
    }
}

impl SqliteStore {
    pub(crate) fn publish_live_control(&self, parent: &Path) -> Result<()> {
        require(!self.poisoned.get(), "quarantined")?;
        let head = checkpoint::checked_head(self).inspect_err(|_| self.poisoned.set(true))?;
        publish_live(parent, &head.state, &self.floor()?)
    }

    /// Create empty execution state from the independently selected control
    /// checkpoint. No legacy operation, receipt or output reader participates.
    /// Selection of this new store remains the caller's lifecycle transaction.
    pub fn stage_replacement(path: &Path, selected: &Path, saved: &Path, digest: &str,
        broker: &Record, protected_floor: &RecoveryFloor) -> Result<RecoveryFloor> {
        let parent = path.parent().ok_or("control_custody")?;
        climax_ipc::private_root(parent).map_err(|_| "control_custody")?;
        require(path != saved && !path.starts_with(saved), "control_custody")?;
        let bytes = read(&saved.join(NAME))?;
        require(raw_digest(&bytes) == digest, "control_publication_conflict")?;
        let state = decode(&bytes, broker, protected_floor)?;
        let next = checkpoint::stage_replacement(path, selected, state.clone())?;
        publish_live(parent, &state, &next)?;
        Ok(next)
    }
}
