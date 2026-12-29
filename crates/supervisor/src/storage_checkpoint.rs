//! Bounded pre-policy recovery of the existing physical owner. This path only
//! replays SQLite history and checkpoints its committed pages; it has no
//! Supervisor, append, dispatch, initialization or outcome-settlement entrance.
use super::*;
use climax_ipc::production::{self as disk, ReadSnapshot};
use std::io::{Read, Seek, SeekFrom};

const FILES: &[(&str, u64)] = &[
    ("FORMAT", 1024), ("writer.lock", 0), ("physical.sqlite3", MAX_FILE),
    ("physical.sqlite3-wal", MAX_WAL), ("physical.sqlite3-shm", MAX_FILE),
];

fn projected_bytes(size: i64, pages: i64) -> Result<u64> {
    // SQLite stores integers as signed i64; never reinterpret a negative
    // page count or page size as an unsigned allocation requirement.
    let size = u64::try_from(size).map_err(|_| "bounds_exceeded")?;
    let pages = u64::try_from(pages).map_err(|_| "bounds_exceeded")?;
    let bytes = pages.checked_mul(size).ok_or("bounds_exceeded")?;
    need(size == 4096 && bytes > 0 && bytes <= MAX_FILE, "bounds_exceeded")?;
    Ok(bytes)
}

fn projected_database(snapshot: &ReadSnapshot) -> Result<u64> {
    let c = Connection::open_with_flags(snapshot.database(), OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(replay_error)?;
    c.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(replay_error)?;
    let size: i64 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).map_err(replay_error)?;
    let pages: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).map_err(replay_error)?;
    projected_bytes(size, pages)
}

/// Reserve the actual checkpoint destination, without changing logical bytes.
/// A missing runtime policy cannot supply a completion transfer. KEEP_SIZE
/// allocates the destination itself before SQLite can modify it; ENOSPC leaves
/// all journal bytes and both floors untouched. No sparse/truncate substitute.
fn reserve_database(path: &Path, expected: &Pin, bytes: u64) -> Result<()> {
    need(bytes > 0 && bytes <= MAX_FILE && pin(path, false)? == *expected, "checkpoint_source_changed")?;
    let file = OpenOptions::new().read(true).write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path).map_err(source_error)?;
    let before = file.metadata().map_err(source_error)?;
    need((before.dev(), before.ino()) == (expected.dev, expected.ino), "checkpoint_source_changed")?;
    rustix::fs::fallocate(&file, rustix::fs::FallocateFlags::KEEP_SIZE, 0, bytes)
        .map_err(|_| "checkpoint_capacity_unavailable")?;
    file.sync_all().map_err(source_error)?;
    let after = file.metadata().map_err(source_error)?;
    need(after.len() == before.len() && after.blocks().saturating_mul(512) >= bytes
        && pin(path, false)? == *expected, "checkpoint_capacity_unavailable")
}

fn floor_is_bound(value: &Value, before: &Floor, after: &Floor) -> Result<()> {
    let current = Floor::decode(value)?;
    need(current == *before || current == *after, "checkpoint_floor_changed")
}

/// The existing native floor staging file may contain a prefix after a crash.
/// Complete only the authenticated expected prefix; never truncate an unrelated
/// staging file or lower the independent floor. Reusing this slot also retires
/// a committed native floor write that would otherwise block normal startup.
pub(super) fn prepare_floor(path: &Path, before: &Floor, after: &Floor, request: &str,
    check: &mut dyn FnMut() -> Result<()>, publish: bool) -> Result<()> {
    need(request.len() == 64 && request.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "checkpoint_request_digest")?;
    check()?;
    let observed = disk::load(path)?;
    floor_is_bound(&observed, before, after)?;
    let parent = path.parent().ok_or("checkpoint_floor_path")?;
    let staging = path.with_extension("pending");
    // No floor write is needed on replay of a completed request. Retain any
    // unexpected sibling rather than treating it as permission for cleanup.
    if observed == after.value() && !staging.try_exists().map_err(source_error)? {
        return Ok(());
    }
    let bytes = canonical(&after.value())?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let mut file = match options.create_new(true).open(&staging) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            pin(&staging, false)?;
            options.create_new(false).open(&staging).map_err(source_error)?
        }
        Err(error) => return Err(source_error(error)),
    };
    let file_pin = pin(&staging, false)?;
    let meta = file.metadata().map_err(source_error)?;
    need(meta.mode() & 0o7777 == 0o600 && meta.len() <= bytes.len() as u64
        && (meta.dev(), meta.ino()) == (file_pin.dev, file_pin.ino), "checkpoint_floor_staging")?;
    let mut prefix = Vec::new();
    (&mut file).take(bytes.len() as u64 + 1).read_to_end(&mut prefix).map_err(source_error)?;
    need(bytes.starts_with(&prefix), "checkpoint_floor_staging")?;
    // Allocate the small final floor on its actual filesystem and uid too.
    // This staging publication happens before the database checkpoint, while
    // the existing protected floor remains authoritative.
    reserve_database(&staging, &file_pin, bytes.len() as u64)?;
    file.seek(SeekFrom::End(0)).map_err(source_error)?;
    file.write_all(&bytes[prefix.len()..]).map_err(source_error)?;
    file.sync_all().map_err(source_error)?;
    File::open(parent).map_err(source_error)?.sync_all().map_err(source_error)?;
    check()?;
    need(disk::load(path)? == observed && pin(&staging, false)? == file_pin,
        "checkpoint_floor_changed")?;
    if !publish { return Ok(()); }
    fs::rename(&staging, path).map_err(source_error)?;
    File::open(parent).map_err(source_error)?.sync_all().map_err(source_error)?;
    need(disk::load(path)? == after.value(), "checkpoint_floor_changed")
}

pub(crate) struct Checkpointed {
    store: ReceiptStore,
    floor_path: PathBuf,
    report: Value,
}
impl Checkpointed {
    pub(crate) fn report(&self) -> &Value { &self.report }
    pub(crate) fn check(&self) -> Result<()> {
        validate_source(&self.store.root, &self.store.context)?;
        need(identity(&self.store.root, &self.store.context)? == self.store.identity
            && disk::load(&self.floor_path)? == self.store.floor.value(), "checkpoint_source_changed")?;
        let (_, _, floor, _) = replay(&self.store.connection, &self.store.root,
            &self.store.context, &self.store.floor, crate::model::READER_CAPABILITIES)?;
        need(floor == self.store.floor
            && fs::metadata(self.store.root.join("physical.sqlite3-wal")).map_err(source_error)?.len() == 0,
            "checkpoint_source_changed")
    }
}

pub(crate) fn recover(root: &Path, context: SyntheticContext, floor_path: &Path,
    before: &Floor, after: &Floor, request: &str, transaction: &str,
    check: &mut dyn FnMut() -> Result<()>) -> Result<Checkpointed> {
    recover_with(root, context, floor_path, before, after, request, transaction,
        check, &mut reserve_database, &mut |_| Ok(()))
}

#[allow(clippy::too_many_arguments)]
fn recover_with(root: &Path, context: SyntheticContext, floor_path: &Path,
    before: &Floor, after: &Floor, request: &str, transaction: &str,
    check: &mut dyn FnMut() -> Result<()>,
    reserve: &mut dyn FnMut(&Path, &Pin, u64) -> Result<()>,
    edge: &mut dyn FnMut(&str) -> Result<()>) -> Result<Checkpointed> {
    need(after.sequence >= before.sequence, "checkpoint_floor_changed")?;
    check()?;
    floor_is_bound(&disk::load(floor_path)?, before, after)?;
    validate_source(root, &context)?;
    let snapshot = ReadSnapshot::open_bounded(root, "physical.sqlite3", FILES,
        MAX_FILE.checked_mul(2).and_then(|n| n.checked_add(MAX_WAL + 1024)).ok_or("bounds_exceeded")?)?;
    let (id, _, observed, _) = inspect_replay(&snapshot, root, &context, before,
        crate::model::READER_CAPABILITIES)?;
    need(observed == *after, "checkpoint_history_changed")?;
    let database = root.join("physical.sqlite3");
    let database_pin = pin(&database, false)?;
    let bytes = projected_database(&snapshot)?.max(fs::metadata(&database).map_err(source_error)?.len());
    let wal_before = match fs::metadata(root.join("physical.sqlite3-wal")) {
        Ok(m) => m.len(), Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(source_error(e)),
    };
    snapshot.check()?;
    check()?;
    let lease = snapshot.into_writer()?;
    check()?;
    need(identity(root, &context)? == id, "checkpoint_source_changed")?;
    edge("before_reservation")?;
    reserve(&database, &database_pin, bytes)?;
    edge("reserved")?;
    check()?;
    prepare_floor(floor_path, before, after, request, check, false)?;
    edge("floor_staged")?;
    // No CREATE, no initialization, no append and no quarantine on an
    // inconclusive/foreign source. Full replay is repeated on the held owner.
    let connection = connection_limited(&database, false, Some(bytes))?;
    let (replayed_id, state, floor, required) = replay(&connection, root, &context, before,
        crate::model::READER_CAPABILITIES)?;
    need(replayed_id == id && floor == *after, "checkpoint_history_changed")?;
    let store = ReceiptStore { connection, _lease: lease, root: root.into(), identity: id,
        context, state, floor, poisoned: std::cell::Cell::new(false), capacity: None,
        production_floor: None, workload_binding: None };
    check()?;
    edge("before_checkpoint")?;
    store.checkpoint_unchecked()?;
    edge("checkpointed")?;
    check()?;
    prepare_floor(floor_path, before, after, request, check, true)?;
    edge("floor_published")?;
    let originals = store.state.attempts.values().map(|a| capacity::original(&a.plan, &a.t0)).collect::<Vec<_>>();
    let report = json!({"schema":"climax.store-inspection/1","domain":"supervisor",
        "owner":store.context.writer(),"outcome":"compatible","floor":store.floor.value(),
        "readable_capabilities":crate::model::READER_CAPABILITIES,"required_capabilities":required,
        "completion_bounds":capacity::completion_bounds(&store.state)?,
        "completion_observation":{"used":{"events":store.state.journal.len(),
            "attempts":store.state.attempts.len(),"exchanges":store.state.exchanges.len()},"originals":originals},
        "proof":{"floor":store.floor.value(),"quiescent":store.state.attempts.values().all(|a|a.update_quiescent()),
            "attempts":store.state.attempts.len()},
        "checkpoint":{"schema":"climax.supervisor-checkpoint-result/1","transaction_id":transaction,
            "request_sha256":request,"floor_before":before.value(),"floor_after":after.value(),
            "wal_before_bytes":wal_before,"wal_after_bytes":0,"database_reserved_bytes":bytes,
            "native_identity_changed":false,"native_effects_replayed":false}});
    let result = Checkpointed { store, floor_path: floor_path.into(), report };
    result.check()?;
    Ok(result)
}

#[cfg(test)]
#[path = "storage_checkpoint_tests.rs"]
mod tests;
