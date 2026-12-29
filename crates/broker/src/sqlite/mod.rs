//! Inactive M04 single-writer store. Explicit synthetic creation; no default path,
//! live import, service, endpoint executor, or restore activation API.
//!
//! Domain history is the durable truth; SQL views are read-only projections. Each
//! transaction validates the M03 parent and successor, then atomically appends the
//! complete successor and advances its high-water row before returning any output.
mod codec;
pub(crate) use codec::result_bytes as execution_result_bytes;
pub(crate) mod control;
mod checkpoint;
mod checkpoint_capacity;
mod observations;
mod time_observation;
mod offline_lease;
mod history_archive;
mod legacy_maintenance;
mod legacy_inspection;
mod archive_access;
mod archive_prepare;
mod migration_import;
mod migration_capacity;
mod migration_selection;
mod migration_paths;
#[cfg(test)]
mod migration_io_fault;
#[cfg(any(test,feature="migration-fault-observation"))]
mod migration_controller_observation;
#[cfg(feature="migration-fault-observation")]
pub fn controller_observation_entry()->climax_ipc::Result<()> {migration_controller_observation::entry()}
#[cfg(feature="migration-fault-observation")]
mod migration_startup_observation;
#[cfg(feature="migration-fault-observation")]
pub fn startup_observation_entry()->climax_ipc::Result<()> {migration_startup_observation::startup_entry()}
#[cfg(feature="migration-fault-observation")]
pub(crate) fn startup_observation_config(value:&serde_json::Value)->climax_ipc::Result<()> {migration_startup_observation::startup_config(value)}
#[cfg(feature="migration-fault-observation")]
pub(crate) fn startup_observation_stage(stage:&'static str)->climax_ipc::Result<()> {migration_startup_observation::startup_stage(stage)}
#[cfg(feature="migration-fault-observation")]
pub(crate) fn startup_observation_floor_baseline(runtime:&climax_ipc::production::RuntimePin)->climax_ipc::Result<()> {migration_startup_observation::startup_floor_baseline(runtime)}
#[cfg(feature="migration-fault-observation")]
pub(crate) fn startup_observation_terminal()->climax_ipc::Result<bool> {migration_startup_observation::startup_terminal()}
#[cfg(feature="migration-fault-observation")]
pub fn startup_observation_refusal(error:&str)->climax_ipc::Result<bool> {migration_startup_observation::startup_refusal(error)}
mod migration_inspection;
pub(crate) mod migration_binding;
pub use archive_access::AuthenticatedHistory;
#[cfg(target_os = "linux")]
mod genesis;
#[cfg(test)]
fn fault(stage: &str) {
    if std::env::var("CLIMAX_SQLITE_CRASH").as_deref() == Ok(stage) {
        if std::env::var("CLIMAX_SQLITE_FAILURE").as_deref()==Ok("SIGKILL") {
            rustix::process::kill_process(rustix::process::getpid(),rustix::process::Signal::KILL).unwrap();
        }
        std::process::exit(86);
    }
}
use crate::{
    decisions::require,
    store::{DomainState, DomainStore, MemoryStore},
};
use climax_contracts::{Result, schema::Record};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

const M1: &str = include_str!("001.sql");
const M2: &str = include_str!("002.sql");
const MARKER: &[u8] = b"climax.m04.synthetic/1\n";
const PRODUCTION: &[u8] = b"climax.broker-store/1\n";
const SOURCE_ID: &str =
    "2026-07-24 19:02:57 bf7c7f30031888f4e796e429ab3978879485813aaca6f641c7b33e4e09459bcc";
const MAX_REVISIONS: u64 = 9_007_199_254_740_991;
const BUSY_MS: u64 = 100;

// Test-only work accounting, local to the test thread. Point reads (the caller's
// floor and the current head) are not retained-history traversal work.
#[cfg(test)]
std::thread_local! {
    static REPLAY_COUNTERS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}
#[cfg(test)]
fn replay_counters_reset() { REPLAY_COUNTERS.with(|counts| counts.set((0, 0))); }
#[cfg(test)]
fn replay_counters() -> (usize, usize) { REPLAY_COUNTERS.with(Cell::get) }

// Borrow SQLite's row image so the existing codec limit is checked before a
// Rust-owned image allocation or JSON decoding. This is not a bound on SQLite's
// own page/blob memory, nor a limit on the total retained history.
fn row_image<'a>(row: &'a rusqlite::Row<'_>, column: usize) -> Result<&'a [u8]> {
    let bytes = match sql(row.get_ref(column))? {
        rusqlite::types::ValueRef::Blob(bytes) => bytes,
        _ => return Err("quarantined"),
    };
    require(bytes.len() <= codec::MAX_IMAGE, "bounds_exceeded")?;
    Ok(bytes)
}

fn sql<T>(r: rusqlite::Result<T>) -> Result<T> {
    use rusqlite::{Error, ErrorCode};
    r.map_err(|e| match e.sqlite_error_code() {
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => "quarantined",
        Some(_) => "unready",
        None => match e {
            Error::QueryReturnedNoRows | Error::QueryReturnedMoreThanOneRow
            | Error::FromSqlConversionFailure(..) | Error::IntegralValueOutOfRange(..)
            | Error::InvalidColumnType(..) | Error::Utf8Error(..) => "quarantined",
            _ => "unready",
        },
    })
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    // Failure to access evidence is not evidence of corrupt durable state.
    r.map_err(|_| "unready")
}
fn hash(bytes: &[u8]) -> String {
    climax_contracts::canonical::hex(&Sha256::digest(bytes))
}
fn image_hash(previous: &str, image: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"climax.m04.history/1\0");
    h.update(previous.as_bytes());
    h.update(image);
    climax_contracts::canonical::hex(&h.finalize())
}
fn regular(path: &Path) -> Result<()> {
    let m = io(fs::symlink_metadata(path))?;
    require(m.is_file() && !m.file_type().is_symlink(), "quarantined")?;
    #[cfg(unix)]
    require(m.nlink() == 1, "quarantined")?;
    Ok(())
}
fn binding(path: &Path) -> Result<String> {
    let m = io(fs::symlink_metadata(path))?;
    require(m.is_dir() && !m.file_type().is_symlink(), "quarantined")?;
    let canonical = io(fs::canonicalize(path))?;
    require(path == canonical, "quarantined")?;
    #[cfg(unix)]
    {
        Ok(format!("{}:{}:{}", canonical.display(), m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        Err("unready")
    }
}
fn sync_dir(path: &Path) -> Result<()> {
    io(io(File::open(path))?.sync_all())
}
fn marker_bytes(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    regular(&path.join("FORMAT"))?;
    let mut bytes = Vec::new();
    io(io(File::open(path.join("FORMAT")))?.take(65).read_to_end(&mut bytes))?;
    Ok(bytes)
}
fn marker(path: &Path) -> Result<()> {
    let bytes = marker_bytes(path)?;
    require(bytes == MARKER || bytes == PRODUCTION || bytes == checkpoint::FORMAT
        || bytes == checkpoint::SYNTHETIC, "quarantined")
}
fn lease(path: &Path, create: bool) -> Result<File> {
    if !create {
        regular(&path.join("writer.lock"))?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(create);
    #[cfg(unix)]
    options.mode(0o600);
    let f = io(options.open(path.join("writer.lock")))?;
    f.try_lock().map_err(|_| "unready")?;
    // Never unlink the lock: crash releases the kernel lease, not its inode.
    Ok(f)
}
fn new_directory_format(path: &Path, format: &[u8]) -> Result<File> {
    require(path.is_absolute(), "quarantined")?;
    io(fs::create_dir(path))?;
    #[cfg(unix)]
    io(fs::set_permissions(path, fs::Permissions::from_mode(0o700)))?;
    binding(path)?;
    let f = lease(path, true)?;
    let mut marker = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path.join("FORMAT")))?;
    io(marker.write_all(format))?;
    io(marker.sync_all())?;
    sync_dir(path)?;
    sync_dir(path.parent().ok_or("quarantined")?)?;
    Ok(f)
}
fn new_directory(path: &Path) -> Result<File> {
    new_directory_format(path, MARKER)
}
fn connect(path:&Path,create:bool)->Result<Connection> {connect_limited(path,create,None)}
fn connect_limited(path:&Path,create:bool,maximum:Option<u64>)->Result<Connection> {
    if !create {
        regular(&path.join("broker.sqlite3"))?;
    }
    for sidecar in [
        "broker.sqlite3-wal",
        "broker.sqlite3-shm",
        "broker.sqlite3-journal",
    ] {
        if io(path.join(sidecar).try_exists())? {
            regular(&path.join(sidecar))?;
        }
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = sql(Connection::open_with_flags(
        path.join("broker.sqlite3"),
        flags,
    ))?;
    if maximum.is_some() && marker_bytes(path)?==PRODUCTION {
        climax_helper::capacity::limit_broker_legacy_database(&conn,maximum).map_err(|_|"capacity_database_limit")?;
    } else {
        climax_helper::capacity::limit_database(&conn,maximum).map_err(|_|"capacity_database_limit")?;
    }
    sql(conn.busy_timeout(Duration::from_millis(BUSY_MS)))?;
    let id: String = sql(conn.query_row("SELECT sqlite_source_id()", [], |r| r.get(0)))?;
    require(
        id == SOURCE_ID && rusqlite::version() == "3.53.4",
        "unready",
    )?;
    sql(conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON; PRAGMA wal_autocheckpoint=0; PRAGMA locking_mode=EXCLUSIVE;"))?;
    Ok(conn)
}
fn activate_connection(conn: &Connection) -> Result<()> {
    let mode: String = sql(conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0)))?;
    require(mode == "wal", "unready")?;
    // Acquire and retain SQLite's exclusive locking-mode lock in addition to the
    // broker lease. An unrelated SQLite connection cannot become another writer.
    sql(conn.execute_batch("BEGIN EXCLUSIVE; COMMIT;"))?;
    Ok(())
}

/// A trusted caller's previously observed floor, never inferred from a restored
/// copy. Same-path rollback without independent freshness evidence is not proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryFloor {
    pub revision: u64,
    pub sequence: i64,
    pub claims: u64,
    pub attempts: u64,
    pub digest: String,
}
impl RecoveryFloor {
    fn of(s: &DomainState, digest: String) -> Self {
        Self {
            revision: s.revision,
            sequence: s.sequence,
            claims: s.claims.len() as u64,
            attempts: s.attempt_ids.len() as u64,
            digest,
        }
    }
    fn matches_history(&self, conn: &Connection, state: &DomainState) -> Result<()> {
        require(
            state.revision >= self.revision
                && state.sequence >= self.sequence
                && state.claims.len() as u64 >= self.claims
                && state.attempt_ids.len() as u64 >= self.attempts,
            "quarantined",
        )?;
        let mut statement = sql(conn.prepare("SELECT digest,image FROM history WHERE revision=?1"))?;
        let mut rows = sql(statement.query(
            [i64::try_from(self.revision).map_err(|_| "bounds_exceeded")?],
        ))?;
        let row = sql(rows.next())?.ok_or("quarantined")?;
        let digest: String = sql(row.get(0))?;
        let historical = codec::decode(row_image(row, 1)?)?;
        require(Self::of(&historical, digest) == *self, "quarantined")
    }
}
/// The process owns both the permanent lease inode and SQLite's exclusive lock.
/// No connection, arbitrary SQL, mutable cached image or unsafe handle is exposed.
pub struct SqliteStore {
    conn: Connection,
    path: PathBuf,
    _lease: File,
    poisoned: Cell<bool>,
    statistics: Cell<observations::Work>,
    observation_clock: Option<fn(u64) -> Result<()>>,
    bounded: Option<checkpoint::Head>,
}
pub const READER_CAPABILITIES: &[&str] = &[
    "broker.history/1", "broker.policy-selection/1", "broker.native-policy/1", "managed-files/1",
    "broker.issued-cancel/1", climax_helper::admin::RESERVATION_CAPABILITY, crate::output_collection::CAPABILITY, climax_helper::capacity::BROKER_CAPABILITY,
];
/// Inspection retains only a shared read lease. It cannot implement DomainStore,
/// migrate, checkpoint, save floors, or promote the private SQLite copy.
pub struct StoreInspection {
    source: climax_ipc::production::ReadSnapshot,
    state: DomainState,
    floor: RecoveryFloor,
    required: std::collections::BTreeSet<String>,
    migration_required: bool,
    #[cfg(target_os="linux")]
    completion_bounds: serde_json::Value,
}
// Projection only of the already authenticated read-only snapshot. Capability
// requirements describe formats/history and must never stand in for this tuple.
fn inspected_native_selection(policy: Option<&serde_json::Value>) -> serde_json::Value {
    let Some(policy) = policy else { return serde_json::Value::Null; };
    let selected = &policy["selected"];
    let signed = serde_json::from_value::<climax_host_channel::Signed>(selected["signed"].clone()).ok();
    let fence = policy["session_continuity_revision"].as_u64();
    let version = match policy.get("session_continuity_version") {
        None => fence.map(|_| 1),
        Some(value) => value.as_u64().filter(|v| (2..=3).contains(v)),
    };
    serde_json::json!({"selected": !selected.is_null(),
        "control_revision": selected["update"]["control_revision"].as_u64(),
        "update_digest": signed.map(|s| climax_host_channel::hash(&s.payload)),
        "continuity_version": version, "continuity_fence_revision": fence})
}
#[cfg(target_os="linux")]
fn inspected_completion_bounds(state:&DomainState,floor:&RecoveryFloor,published:bool,bounded:bool)->Result<serde_json::Value> {
    use serde_json::{Value,json};
    use climax_contracts::canonical::{canonical,raw_digest};
    // This is the same native proof used for capacity retirement, including
    // every old retry attempt and its durable absence/EOF collection record.
    // Terminal state or a supervisor retrieval alone is insufficient.
    let pending=crate::output_collection::completion_obligations(state)?
        .into_iter().collect::<std::collections::BTreeSet<_>>();
    let mut native_floor=json!({"revision":floor.revision,"sequence":floor.sequence,
        "claims":floor.claims,"attempts":floor.attempts,"digest":floor.digest});
    if bounded {
        native_floor["schema"]=json!("climax.broker-floor/2");
        native_floor["format"]=json!("climax.broker-store/2");
    }
    let mut originals=vec![];
    for (id,op) in state.operations() {
        let plan=op.plan().value();
        let owner=&plan["owner"];
        let mut attempts=vec![];
        for a in op.attempts() {
            let attempt=&a.permit().value()["attempt_id"];
            let collection=state.output_collections.get(&crate::output_collection::key(owner,attempt)?)
                .map(|row|json!({"evidence_kind":row["evidence_kind"],"cursor":row["cursor"],
                    "eof":row["eof"],"stdout_bytes":row["stdout_bytes"],"stderr_bytes":row["stderr_bytes"]}));
            attempts.push(json!({"attempt_id":attempt,"permit_consumed":a.consumption().is_some(),
                "receipt_present":a.receipt().is_some(),
                "terminal":a.settlement().is_some_and(|s|s.value()["terminal"]==true),
                "quiescent":a.update_quiescent(),
                "output_proven":a.receipt().is_some_and(|r|r.value()["facts"]["output"]=="proven"),
                "collection":collection}));
        }
        let prestart_collected=state.output_collections
            .get(&crate::output_collection::key(owner,&Value::Null)?)
            .is_some_and(|row|row["evidence_kind"]=="prestart" && row["eof"]==true);
        let original=crate::production::capacity::original(op);
        // A terminal label is insufficient. This is the existing native
        // retirement proof over every retained receipt, T2 and durable cursor,
        // and is emitted only at the caller's already published exact floor.
        let retirement=if !pending.contains(id) && published {
            let records=crate::output_collection::retirement(state,owner)?
                .ok_or("completion_observation_inconclusive")?;
            Some(json!({"original":original,"terminal":true,"stdout_eof":true,"stderr_eof":true,
                "cleanup_complete":true,"floor_published":true,"uncertain":false,
                "receipts_sha256":raw_digest(&canonical(&json!({"native":records,"broker_floor":native_floor}))?)}))
        }else{None};
        originals.push(json!({"original":original,
            "commands":plan["invocation"]["commands"].as_array().ok_or("completion_observation_inconclusive")?.len(),
            "stdout_limit_bytes":plan["bounds"]["limits"]["stdout_bytes"],
            "stderr_limit_bytes":plan["bounds"]["limits"]["stderr_bytes"],
            "terminal":op.terminal(),"completion":!pending.contains(id),"retirement":retirement,
            "prestart_collected":prestart_collected,"attempts":attempts}));
    }
    Ok(json!({"schema":"climax.broker-completion-bounds/1","originals":originals}))
}
impl StoreInspection {
    pub fn snapshot(&self) -> &DomainState { &self.state }
    pub fn floor(&self) -> &RecoveryFloor { &self.floor }
    pub fn check(&self) -> climax_ipc::Result<()> { self.source.check() }
    pub fn report(&self) -> serde_json::Value {
        let f = &self.floor;
        let mut report = serde_json::json!({"schema":"climax.store-inspection/1","domain":"broker",
            "owner":self.state.broker.value(),"outcome":"compatible",
            "floor":{"revision":f.revision,"sequence":f.sequence,"claims":f.claims,
                "attempts":f.attempts,"digest":f.digest},
            "source":self.source.binding(),"readable_capabilities":if self.required.contains(checkpoint::CAPABILITY) { checkpoint::CAPABILITIES } else { READER_CAPABILITIES },
            "required_capabilities":self.required,"migration_required":self.migration_required,
            "native_policy_selection":inspected_native_selection(self.state.native_policy())});
        // This observation is from the completely replayed native state. It
        // conveys no grant or settlement and is used only by the stopped root
        // installer to fund the remaining obligations of these SAME originals.
        #[cfg(target_os="linux")]
        {
            let originals=self.state.operations().values().map(crate::production::capacity::original)
                .collect::<Vec<_>>();
            let events=if self.required.contains(checkpoint::CAPABILITY) {
                self.state.execution_event_occupancy() as u64
            } else {f.revision};
            report["completion_observation"]=serde_json::json!({
                "used":{"events":events,"attempts":self.state.attempt_ids.len(),"exchanges":self.state.claims.len()},
                "head_bytes":codec::encode(&self.state).ok().map(|v|v.len()),
                "originals":originals});
            report["completion_bounds"]=self.completion_bounds.clone();
        }
        if self.required.contains(checkpoint::CAPABILITY) {
            report["floor"]["schema"] = serde_json::json!("climax.broker-floor/2");
            report["floor"]["format"] = serde_json::json!("climax.broker-store/2");
        }
        report
    }
}
fn capture(path: &Path) -> Result<climax_ipc::production::ReadSnapshot> {
    if checkpoint::selected(path)? { return checkpoint::capture(path); }
    climax_ipc::production::ReadSnapshot::open(path, "broker.sqlite3")
        .map_err(|error| if error == "snapshot_resource_exhausted" {
            "snapshot_resource_exhausted"
        } else { "snapshot_inconclusive" })
}
// Invocation-local evidence from one complete, checked history traversal. It is
// private, nonserializable, and never retained by SqliteStore or accepted by a
// public API. Only open_checked may reuse it, while holding the captured source's
// original lease through both promotion checks and the admission callback.
struct VerifiedReplay {
    state: DomainState,
    digest: String,
    required: std::collections::BTreeSet<String>,
    version: i64,
    bounded: Option<checkpoint::Head>,
}
fn collect_capabilities(header: &serde_json::Value,
    required: &mut std::collections::BTreeSet<String>) -> Result<()> {
    // Preserve the exact reader vocabulary and historical-byte detection, even
    // if the latest state no longer happens to exercise an older capability.
    let native = &header["native_policy"];
    let policy = &native["selected"]["policy"];
    if native["results"].as_object().is_some_and(|rows| rows.values()
            .any(|row| row["result"]["schema"] == "climax.file-receipt/1"))
        || ["access","credentials"].iter().any(|field| policy[*field].as_object()
            .is_some_and(|rows| rows.values().any(climax_contracts::native::has_file_actions)))
        || policy["profiles"].as_object().is_some_and(|rows| rows.values()
            .any(|p| climax_contracts::native::has_file_actions(&p["contract"]))) {
        required.insert("managed-files/1".into());
    }
    if header["native_policy"].get("session_continuity_version").and_then(serde_json::Value::as_u64) == Some(3) {
        required.insert("session-continuity/3".into());
    } else if header["native_policy"].get("session_continuity_version").and_then(serde_json::Value::as_u64) == Some(2) {
        required.insert("session-continuity/2".into());
    } else if header["native_policy"].get("session_continuity_revision").is_some() {
        required.insert("session-continuity/1".into());
    }
    if header.get("output_collections").is_some() {required.insert(crate::output_collection::CAPABILITY.into());}
    match header["codec"].as_u64() {
        Some(1) => (),
        Some(2) => { required.insert("broker.policy-selection/1".into()); },
        Some(3) => {
            required.insert("broker.policy-selection/1".into());
            required.insert("broker.native-policy/1".into());
        },
        _ => return Err("incompatible_reader"),
    }
    if let Some(operations) = header["operations"].as_object() {
        for op in operations.values() {
            if let Some(attempts) = op["attempts"].as_array() {
                for attempt in attempts {
                    if let Some(raw) = attempt["receipt"][1].as_str() {
                        let receipt: serde_json::Value = serde_json::from_str(raw).map_err(|_| "quarantined")?;
                        if !attempt["permit"].is_null() && receipt["facts"]["start"] == "not_started"
                            && receipt["facts"]["cancel"] == "confirmed" {
                            required.insert("broker.issued-cancel/1".into());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
fn inspect_replay(source: &climax_ipc::production::ReadSnapshot, path: &Path,
    broker: &Record, floor: &RecoveryFloor, readers: &[&str]) -> Result<VerifiedReplay> {
    #[cfg(test)] checkpoint::sample_inspection(source);
    let mut conn = sql(Connection::open_with_flags(source.database(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW))?;
    require(rusqlite::version() == "3.53.4" && sql(conn.query_row("SELECT sqlite_source_id()", [],
        |r| r.get::<_, String>(0)))? == SOURCE_ID, "unready")?;
    sql(conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;"))?;
    check_schema_for_format(&conn, Some(checkpoint::selected(path)?))?;
    // Compare against original path/inode identity, never against copied inodes.
    check_identity(&conn, path, "active")?;
    if checkpoint::selected(path)? {
        let container: String=sql(conn.query_row("SELECT container_id FROM identity WHERE singleton=1",[],|r|r.get(0)))?;
        require(broker.value()["store_uuid"] == container,"quarantined")?;
    }
    let replay = recover_replay(&mut conn, Some((broker, floor)), true)?;
    // Reader rejection remains after the complete integrity/history/identity/
    // floor validation, so unsupported semantics cannot hide proven corruption.
    require(replay.required.iter().all(|cap| readers.contains(&cap.as_str())), "incompatible_reader")?;
    #[cfg(test)] checkpoint::sample_inspection(source);
    Ok(replay)
}
fn quarantine(path: &Path) -> Result<()> {
    let mut marker = io(OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(path.join("QUARANTINE")))?;
    io(marker.write_all(b"climax.m04.quarantine/1: recovery validation failed\n"))?;
    io(marker.sync_all())?;
    sync_dir(path)
}
/// Restored/backup state can be inspected but cannot implement DomainStore or admit
/// work. Original owner UUID/generation/attempt bytes remain untouched.
pub struct QuarantinedStore {
    inner: SqliteStore,
    pub container_id: String,
}
impl QuarantinedStore {
    pub fn snapshot(&self) -> Result<DomainState> {
        self.inner.current_state()
    }
    pub fn meets_floor(&self, floor: &RecoveryFloor) -> Result<()> {
        let s = self.snapshot()?;
        if self.inner.is_checkpoint() {
            return checkpoint::replay(&self.inner.conn, &s.broker, floor).map(|_| ());
        }
        floor.matches_history(&self.inner.conn, &s)
    }
}
impl SqliteStore {
    /// Creates only a new directory and synthetic M03 genesis. Existing paths are
    /// rejected; this is not a generic database-open or legacy import interface.
    pub fn create_synthetic(
        path: &Path,
        broker: Record,
        foreign: Vec<Record>,
        fence: bool,
    ) -> Result<Self> {
        Self::create_format(path, broker, foreign, fence, MARKER)
    }
    /// First installation only. The enrollment caller must establish that this is
    /// a new retry domain; migration of an existing domain remains M14 authority.
    pub fn create_production(path: &Path, broker: Record) -> Result<Self> {
        let _ = (path, broker);
        Err("initialization_admission_required")
    }
    #[cfg(test)]
    pub(crate) fn create_historical_fixture(path: &Path, broker: Record) -> Result<Self> {
        Self::create_format(path, broker, vec![], true, PRODUCTION)
    }
    pub fn inspect_production(path: &Path, broker: &Record, floor: &RecoveryFloor) -> Result<StoreInspection> {
        require(!checkpoint::selected(path)?, "incompatible_reader")?;
        regular(&path.join("FORMAT"))?;
        require(io(fs::read(path.join("FORMAT")))? == PRODUCTION, "quarantined")?;
        Self::inspect_for_reader(path, broker, floor, READER_CAPABILITIES)
    }
    pub fn inspect_checkpoint_production(path: &Path, broker: &Record, floor: &RecoveryFloor) -> Result<StoreInspection> {
        require(marker_bytes(path)? == checkpoint::FORMAT, "incompatible_reader")?;
        Self::inspect_inner(path, broker, floor, checkpoint::CAPABILITIES, true)
    }
    pub fn inspect_for_reader(path: &Path, broker: &Record, floor: &RecoveryFloor,
        readers: &[&str]) -> Result<StoreInspection> {
        Self::inspect_inner(path, broker, floor, readers, false)
    }
    fn inspect_inner(path: &Path, broker: &Record, floor: &RecoveryFloor, readers: &[&str], bounded: bool) -> Result<StoreInspection> {
        binding(path)?;
        require(checkpoint::selected(path)? == bounded, "incompatible_reader")?;
        marker(path)?;
        require(!io(path.join("QUARANTINE").try_exists())?, "quarantined")?;
        let source = capture(path)?;
        let result = inspect_replay(&source, path, broker, floor, readers);
        source.check().map_err(|_| "snapshot_inconclusive")?;
        let VerifiedReplay { state, digest, required, version, .. } = result?;
        let observed = RecoveryFloor::of(&state, digest);
        #[cfg(target_os="linux")]
        let completion_bounds=inspected_completion_bounds(&state,&observed,&observed==floor,bounded)?;
        Ok(StoreInspection { source, state, floor:observed, required, migration_required: version == 1,
            #[cfg(target_os="linux")] completion_bounds })
    }
    pub fn open_production(path: &Path, broker: &Record, floor: &RecoveryFloor) -> Result<Self> {
        Self::open_production_checked(path, broker, floor, || Ok(()))
    }
    pub fn open_production_checked(path: &Path, broker: &Record, floor: &RecoveryFloor,
        before_writer: impl FnOnce() -> Result<()>) -> Result<Self> {
        require(!checkpoint::selected(path)?, "incompatible_reader")?;
        regular(&path.join("FORMAT"))?;
        require(io(fs::read(path.join("FORMAT")))? == PRODUCTION, "quarantined")?;
        Self::open_checked(path, broker, floor, before_writer)
    }
    fn create_format(
        path: &Path,
        broker: Record,
        foreign: Vec<Record>,
        fence: bool,
        format: &[u8],
    ) -> Result<Self> {
        let state = MemoryStore::new(broker, foreign, fence)?.snapshot()?;
        let lock = new_directory_format(path, format)?;
        let mut conn = connect(path, true)?;
        activate_connection(&conn)?;
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute_batch(M1))?;
        sql(tx.execute(
            "INSERT INTO identity VALUES(1,?1,?2,'active')",
            params![
                binding(path)?,
                state.broker.value()["store_uuid"]
                    .as_str()
                    .ok_or("quarantined")?
            ],
        ))?;
        sql(tx.execute("INSERT INTO migrations VALUES(1,?1)", [hash(M1.as_bytes())]))?;
        let bytes = codec::encode(&state)?;
        sql(tx.execute(
            "INSERT INTO history VALUES(0,'',?1,?2)",
            params![image_hash("", &bytes), bytes],
        ))?;
        sql(tx.execute_batch(M2))?;
        sql(tx.execute("INSERT INTO migrations VALUES(2,?1)", [hash(M2.as_bytes())]))?;
        set_water(&tx, &state)?;
        sql(tx.commit())?;
        sync_dir(path)?;
        Ok(Self {
            conn,
            path: path.into(),
            _lease: lock,
            poisoned: Cell::new(false), statistics:Cell::default(), observation_clock:None,
            bounded: None,
        })
    }
    /// Reopen exactly the expected original broker and a caller-held freshness
    /// floor. Missing/corrupt/clone/future schemas fail closed, without repairing
    /// or regenerating identities. Recovery never invokes an effect or retries T1.
    pub fn open(path: &Path, broker: &Record, floor: &RecoveryFloor) -> Result<Self> {
        Self::open_checked(path, broker, floor, || Ok(()))
    }
    pub fn open_checkpoint_production_checked(path: &Path, broker: &Record, floor: &RecoveryFloor, before_writer: impl FnOnce() -> Result<()>) -> Result<Self> {
        require(marker_bytes(path)? == checkpoint::FORMAT, "incompatible_reader")?;
        Self::open_inner(path, broker, floor, before_writer, true,None,None)
    }
    pub fn open_checked(path: &Path, broker: &Record, floor: &RecoveryFloor,
        before_writer: impl FnOnce() -> Result<()>) -> Result<Self> {
        Self::open_inner(path, broker, floor, before_writer, false,None,None)
    }
    pub(crate) fn open_reserved_production_checked(path:&Path,broker:&Record,floor:&RecoveryFloor,
        source:climax_ipc::production::ReadSnapshot,before_writer:impl FnOnce()->Result<()>,maximum:Option<u64>)->Result<Self> {
        let bounded=checkpoint::selected(path)?;
        require(marker_bytes(path)?.as_slice()==if bounded {checkpoint::FORMAT}else{PRODUCTION},"incompatible_reader")?;
        require(source.source_path()==path,"capacity_snapshot_source")?;
        source.check().map_err(|_|"snapshot_inconclusive")?;
        Self::open_inner(path,broker,floor,before_writer,bounded,Some(source),maximum)
    }
    fn open_inner(path: &Path, broker: &Record, floor: &RecoveryFloor, before_writer: impl FnOnce() -> Result<()>,
        bounded: bool,source:Option<climax_ipc::production::ReadSnapshot>,maximum:Option<u64>)->Result<Self> {
        binding(path)?;
        require(checkpoint::selected(path)? == bounded, "incompatible_reader")?;
        marker(path)?;
        require(!io(path.join("QUARANTINE").try_exists())?, "quarantined")?;
        let mut source = match source {Some(source)=>source,None=>capture(path)?};
        let replay = match inspect_replay(&source, path, broker, floor, if bounded { checkpoint::CAPABILITIES } else { READER_CAPABILITIES }) {
            Ok(replay) => replay,
            Err(error) => {
                if !climax_ipc::production::proven_store_corruption(error) {
                    source.check().map_err(|_| "snapshot_inconclusive")?;
                    return Err(error);
                }
                source.promote().map_err(|_| "snapshot_inconclusive")?;
                before_writer()?;
                let _lock = source.into_writer().map_err(|_| "snapshot_inconclusive")?;
                quarantine(path)?;
                return Err(error);
            }
        };
        // Promotion rechecks every captured source byte and the original lease
        // inode. Keep the snapshot alive across the fresh runtime/floor callback;
        // into_writer performs the second full check, binding its effects too.
        source.promote().map_err(|_| "snapshot_inconclusive")?;
        before_writer()?;
        let lock = source.into_writer().map_err(|_| "snapshot_inconclusive")?;
        let result = (|| {
            let mut conn = connect_limited(path, false,maximum)?;
            check_identity(&conn, path, "active")?;
            let bounded = if replay.version == 3 {
                let head = checkpoint::head_from_replay(&conn, replay, floor)?;
                checkpoint::activate_limited(&conn,maximum)?; Some(head)
            } else { consume_replay(&mut conn, replay)?; activate_connection(&conn)?; None };
            Ok((conn, bounded))
        })();
        let (conn, bounded) = match result {
            Ok(conn) => conn,
            Err(error) => {
                if climax_ipc::production::proven_store_corruption(error) {
                    quarantine(path)?;
                }
                return Err(error);
            }
        };
        Ok(Self { conn, path: path.into(), _lease: lock, poisoned: Cell::new(false), statistics:Cell::default(), observation_clock:None, bounded })
    }
    #[cfg(feature = "test-observation")]
    pub(crate) fn latest_image_bytes(&self) -> u64 {
        let bytes: i64 = self.conn.query_row(
            if self.is_checkpoint() { "SELECT length(payload) FROM journal ORDER BY revision DESC LIMIT 1" }
            else { "SELECT length(image) FROM history ORDER BY revision DESC LIMIT 1" }, [],
            |row| row.get(0),
        ).expect("observe the actual committed image");
        u64::try_from(bytes).expect("nonnegative committed image size")
    }
    pub(crate) fn history_totals(&self) -> Result<(u64, u64)> {
        let (rows, bytes): (i64, i64) = sql(self.conn.query_row(
            if self.is_checkpoint() { "SELECT count(*),coalesce(sum(length(payload)),0) FROM journal" }
            else { "SELECT count(*),coalesce(sum(length(image)),0) FROM history" }, [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ))?;
        Ok((u64::try_from(rows).map_err(|_| "bounds_exceeded")?,
            u64::try_from(bytes).map_err(|_| "bounds_exceeded")?))
    }
    pub fn is_checkpoint(&self) -> bool { self.bounded.is_some() }
    /// Authenticated full current image length, never the last /2 delta size.
    pub(crate) fn head_image_bytes(&self)->Result<usize> {
        require(!self.poisoned.get(),"quarantined")?;
        if let Some(head)=&self.bounded {return Ok(head.image_bytes);}
        let bytes:i64=sql(self.conn.query_row("SELECT length(image) FROM history ORDER BY revision DESC LIMIT 1",
            [],|row|row.get(0)))?;
        require(bytes>0 && bytes<=codec::MAX_IMAGE as i64,"quarantined")?;
        Ok(bytes as usize)
    }
    pub(crate) fn acknowledge_floor(&mut self, floor: &RecoveryFloor) -> Result<()> {
        if self.bounded.is_some() { checkpoint::acknowledge(self, floor) } else { Ok(()) }
    }
    fn current_state(&self) -> Result<DomainState> {
        if self.is_checkpoint() {
            return Ok(checkpoint::checked_head(self)?.state.clone());
        }
        current(&self.conn).map(|(state, _)| state)
    }
    pub fn floor(&self) -> Result<RecoveryFloor> {
        require(!self.poisoned.get(), "quarantined")?;
        if self.is_checkpoint() {
            let head = checkpoint::checked_head(self)?;
            return Ok(RecoveryFloor::of(&head.state, head.digest.clone()));
        }
        let (state, digest) = current(&self.conn)?;
        Ok(RecoveryFloor::of(&state, digest))
    }
    pub fn checkpoint(&mut self) -> Result<(i64, i64, i64)> {
        require(!self.poisoned.get(), "quarantined")?;
        self.checkpoint_unchecked()
    }
    fn checkpoint_unchecked(&self) -> Result<(i64, i64, i64)> {
        let started=std::time::Instant::now();
        let r = sql(self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            }));
        self.observe(|w|w.checkpoint(started.elapsed(), !r.as_ref().is_ok_and(|(busy,frames,done)|*busy==0 && frames==done)));
        if !r.as_ref().is_ok_and(|(busy, frames, done)| *busy == 0 && frames == done) {
            self.poisoned.set(true);
        }
        let value = r?;
        require(value.0 == 0 && value.1 == value.2, "unready")?;
        Ok(value)
    }
    /// SQLite online backup includes committed WAL frames; destination is a new,
    /// explicitly quarantined container. It is never a file-copy backup of a WAL DB.
    pub fn backup(&self, destination: &Path) -> Result<QuarantinedStore> {
        require(!self.poisoned.get(), "quarantined")?;
        self.copy_quarantined(destination, "backup", "backup")
    }
    fn copy_quarantined(
        &self,
        destination: &Path,
        mode: &str,
        id: &str,
    ) -> Result<QuarantinedStore> {
        // Reject unsupported behavior before copying pages or executing the
        // destination identity UPDATE. The source remains under its sole writer.
        check_schema_for_format(&self.conn, Some(self.is_checkpoint()))?;
        let lock = if self.is_checkpoint() { new_directory_format(destination, checkpoint::SYNTHETIC)? }
            else { new_directory(destination)? };
        let mut conn = connect(destination, true)?;
        {
            let backup = sql(rusqlite::backup::Backup::new(&self.conn, &mut conn))?;
            // No concurrent source writer and bounded image/history. One synchronous
            // attempt; no unbounded busy loop or hidden retry of domain callbacks.
            require(
                matches!(sql(backup.step(-1))?, rusqlite::backup::StepResult::Done),
                "unready",
            )?;
        }
        if self.is_checkpoint() { checkpoint::activate(&conn)?; }
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute(
            "UPDATE identity SET binding=?1,container_id=?2,mode=?3 WHERE singleton=1",
            params![binding(destination)?, id, mode],
        ))?;
        sql(tx.commit())?;
        activate_connection(&conn)?;
        let bounded = if self.is_checkpoint() {
            recover_replay(&mut conn, Some((&self.snapshot()?.broker, &self.floor()?)), true)?.bounded
        } else { recover(&mut conn, None, true)?; None };
        let mut inner = Self {
            conn,
            path: destination.into(),
            _lease: lock,
            poisoned: Cell::new(false), statistics:Cell::default(), observation_clock:None,
            bounded,
        };
        inner.checkpoint()?;
        sync_dir(destination)?;
        Ok(QuarantinedStore {
            inner,
            container_id: id.into(),
        })
    }
    /// Restore only a marked synthetic backup, into a distinct new container.
    /// No API can lift quarantine; M14/live activation is a separate boundary.
    pub fn restore_quarantined(
        backup: &Path,
        destination: &Path,
        container_id: &str,
    ) -> Result<QuarantinedStore> {
        climax_contracts::schema::validate(&serde_json::json!(container_id), "id")?;
        binding(backup)?;
        marker(backup)?;
        let lock = lease(backup, false)?;
        let mut conn = connect(backup, false)?;
        check_identity(&conn, backup, "backup")?;
        let s = recover(&mut conn, None, true)?;
        require(
            s.broker.value()["store_uuid"] != container_id && container_id != "backup",
            "quarantined",
        )?;
        activate_connection(&conn)?;
        let source = Self {
            conn,
            path: backup.into(),
            _lease: lock,
            poisoned: Cell::new(false), statistics:Cell::default(), observation_clock:None,
            bounded: None,
        };
        source.copy_quarantined(destination, "restored", container_id)
    }
    pub fn open_quarantined(path: &Path) -> Result<QuarantinedStore> {
        binding(path)?;
        marker(path)?;
        let lock = lease(path, false)?;
        let mut conn = connect(path, false)?;
        let (stored, mode, id): (String, String, String) = sql(conn.query_row(
            "SELECT binding,mode,container_id FROM identity WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ))?;
        require(
            stored == binding(path)? && ["backup", "restored"].contains(&mode.as_str()),
            "quarantined",
        )?;
        recover(&mut conn, None, true)?;
        activate_connection(&conn)?;
        Ok(QuarantinedStore {
            inner: Self {
                conn,
                path: path.into(),
                _lease: lock,
                poisoned: Cell::new(false), statistics:Cell::default(), observation_clock:None,
            bounded: None,
            },
            container_id: id,
        })
    }
    /// A copied checkpoint cannot manufacture its own freshness. The caller
    /// must provide the independently retained original floor even for reading.
    pub fn open_quarantined_checkpoint(path: &Path, broker: &Record, floor: &RecoveryFloor) -> Result<QuarantinedStore> {
        binding(path)?;
        require(checkpoint::selected(path)?, "incompatible_reader")?;
        let source=checkpoint::capture(path)?;
        let lock=source.into_writer().map_err(|_| "snapshot_inconclusive")?;
        let mut conn=connect(path,false)?;
        let (stored,mode,id): (String,String,String)=sql(conn.query_row("SELECT binding,mode,container_id FROM identity WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
        require(stored == binding(path)? && ["backup","restored"].contains(&mode.as_str()),"quarantined")?;
        check_schema_for_format(&conn, Some(true))?;
        let bounded=recover_replay(&mut conn,Some((broker,floor)),true)?.bounded.ok_or("incompatible_reader")?;
        checkpoint::activate(&conn)?;
        Ok(QuarantinedStore {inner:Self {conn,path:path.into(),_lease:lock,poisoned:Cell::new(false), statistics:Cell::default(), observation_clock:None,bounded:Some(bounded)},container_id:id})
    }
    pub fn restore_quarantined_checkpoint(backup: &Path, destination: &Path, container_id: &str,
        broker: &Record, floor: &RecoveryFloor) -> Result<QuarantinedStore> {
        climax_contracts::schema::validate(&serde_json::json!(container_id),"id")?;
        require(broker.value()["store_uuid"] != container_id && container_id != "backup","quarantined")?;
        let source=Self::open_quarantined_checkpoint(backup,broker,floor)?;
        require(source.container_id == "backup","quarantined")?;
        source.inner.copy_quarantined(destination,"restored",container_id)
    }
    pub fn settings(&self) -> Result<serde_json::Value> {
        let mut stmt = sql(self.conn.prepare("PRAGMA compile_options"))?;
        let options = sql(sql(stmt.query_map([], |r| r.get::<_, String>(0)))?
            .collect::<rusqlite::Result<Vec<_>>>())?;
        let int = |s| sql(self.conn.query_row(s, [], |r| r.get::<_, i64>(0)));
        let string = |s| sql(self.conn.query_row(s, [], |r| r.get::<_, String>(0)));
        Ok(
            serde_json::json!({"sqlite":rusqlite::version(),"source_id":SOURCE_ID,"compile_options":options,
            "journal_mode":string("PRAGMA journal_mode")?,"synchronous":int("PRAGMA synchronous")?,
            "locking_mode":string("PRAGMA locking_mode")?,"foreign_keys":int("PRAGMA foreign_keys")?,
            "trusted_schema":int("PRAGMA trusted_schema")?,"wal_autocheckpoint":int("PRAGMA wal_autocheckpoint")?,
            "busy_timeout":int("PRAGMA busy_timeout")?,"fullfsync":int("PRAGMA fullfsync")?,
            "checkpoint_fullfsync":int("PRAGMA checkpoint_fullfsync")?}),
        )
    }
}
fn check_identity(conn: &Connection, path: &Path, mode: &str) -> Result<()> {
    let (stored, actual): (String, String) = sql(conn.query_row(
        "SELECT binding,mode FROM identity WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    require(stored == binding(path)? && actual == mode, "quarantined")
}
fn set_water(conn: &Connection, s: &DomainState) -> Result<()> {
    sql(conn.execute("INSERT INTO high_water VALUES(1,?1,?2,?3,?4) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,sequence=excluded.sequence,claims=excluded.claims,attempts=excluded.attempts",
        params![s.revision as i64,s.sequence,s.claims.len() as i64,s.attempt_ids.len() as i64]))?;
    Ok(())
}
fn current(conn: &Connection) -> Result<(DomainState, String)> {
    let mut statement = sql(conn.prepare(
        "SELECT w.revision,w.sequence,w.claims,w.attempts,h.image,h.digest,h.predecessor FROM high_water w JOIN history h ON h.revision=w.revision WHERE w.singleton=1",
    ))?;
    let mut rows = sql(statement.query([]))?;
    let row = sql(rows.next())?.ok_or("quarantined")?;
    let revision: i64 = sql(row.get(0))?;
    let sequence: i64 = sql(row.get(1))?;
    let claims: i64 = sql(row.get(2))?;
    let attempts: i64 = sql(row.get(3))?;
    let image = row_image(row, 4)?;
    let digest: String = sql(row.get(5))?;
    let predecessor: String = sql(row.get(6))?;
    let s = codec::decode(image)?;
    require(
        s.revision as i64 == revision
            && s.sequence == sequence
            && s.claims.len() as i64 == claims
            && s.attempt_ids.len() as i64 == attempts
            && image_hash(&predecessor, image) == digest,
        "quarantined",
    )?;
    Ok((s, digest))
}
#[derive(PartialEq, Eq)]
struct SchemaObject {
    kind: String,
    name: String,
    table_name: String,
    statement: Option<String>,
}
fn schema(conn: &Connection) -> Result<Vec<SchemaObject>> {
    // Compare every object, including SQLite-generated indexes (whose SQL is NULL).
    // Prefix filtering is not an allowlist: LIKE's '_' also matched user sqliteX
    // names and hid triggers that could mutate history after domain validation.
    let mut statement =
        sql(conn.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"))?;
    sql(sql(statement.query_map([], |r| {
        Ok(SchemaObject {
            kind: r.get(0)?,
            name: r.get(1)?,
            table_name: r.get(2)?,
            statement: r.get(3)?,
        })
    }))?
    .collect())
}
fn check_schema(conn: &Connection) -> Result<i64> {
    check_schema_for_format(conn, None)
}
fn check_schema_for_format(conn: &Connection, bounded: Option<bool>) -> Result<i64> {
    let version: i64 = sql(conn.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    let app: i64 = sql(conn.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
    require(app == 1129073972, "quarantined")?;
    // A legacy reader must not interpret a future header using the separately
    // selected checkpoint schema, or mistake incompatibility for corruption.
    require(version <= if bounded == Some(false) { 2 } else { 3 }, "incompatible_reader")?;
    require([1, 2, 3].contains(&version), "quarantined")?;
    if let Some(bounded) = bounded {
        require((version == 3) == bounded, "incompatible_reader")?;
    }
    let expected_schema = sql(Connection::open_in_memory())?;
    if version == 3 { sql(expected_schema.execute_batch(checkpoint::SQL))?; }
    else { sql(expected_schema.execute_batch(M1))?; }
    if version == 2 {
        sql(expected_schema.execute_batch(M2))?;
    }
    require(schema(conn)? == schema(&expected_schema)?, "quarantined")?;
    Ok(version)
}
fn check_migrations(conn: &Connection, version: i64) -> Result<()> {
    let migrations: i64 = sql(conn.query_row("SELECT count(*) FROM migrations", [], |r| r.get(0)))?;
    if version == 3 {
        require(migrations == 1, "quarantined")?;
        let digest: String = sql(conn.query_row("SELECT source_sha256 FROM migrations WHERE version=3", [], |r| r.get(0)))?;
        return require(digest == hash(checkpoint::SQL.as_bytes()), "quarantined");
    }
    require(migrations == version, "quarantined")?;
    for (v, source) in [(1, M1), (2, M2)].into_iter().take(version as usize) {
        let digest: String = sql(conn.query_row(
            "SELECT source_sha256 FROM migrations WHERE version=?1",
            [v],
            |r| r.get(0),
        ))?;
        require(digest == hash(source.as_bytes()), "quarantined")?;
    }
    Ok(())
}
fn migrate_v1(conn: &mut Connection, state: &DomainState) -> Result<()> {
    // The only supported prior format is this synthetic M04 v1. History is
    // fully validated BEFORE transactional DDL; no facts are synthesized.
    let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
    sql(tx.execute_batch(M2))?;
    #[cfg(test)]
    fault("migration_ddl");
    set_water(&tx, state)?;
    #[cfg(test)]
    fault("migration_water");
    sql(tx.execute("INSERT INTO migrations VALUES(2,?1)", [hash(M2.as_bytes())]))?;
    sql(tx.commit())
}
fn recover(
    conn: &mut Connection,
    expected: Option<(&Record, &RecoveryFloor)>,
    migrate: bool,
) -> Result<DomainState> {
    // This is the legacy recovery entrance; checkpoint recovery requires its
    // explicit opener and independently retained floor.
    check_schema_for_format(conn, Some(false))?;
    // Callers without invocation-local evidence always perform the full replay.
    let replay = recover_replay(conn, expected, false)?;
    if replay.version == 1 && migrate {
        migrate_v1(conn, &replay.state)?;
        require(current(conn)? == (replay.state.clone(), replay.digest), "quarantined")?;
    }
    Ok(replay.state)
}
fn recover_replay(
    conn: &mut Connection,
    expected: Option<(&Record, &RecoveryFloor)>,
    collect_readers: bool,
) -> Result<VerifiedReplay> {
    let version = check_schema(conn)?;
    let integrity: String = sql(conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)))?;
    require(integrity == "ok", "quarantined")?;
    check_migrations(conn, version)?;
    if version == 3 {
        let (broker, floor) = expected.ok_or("checkpoint_floor_required")?;
        let head = checkpoint::replay(conn, broker, floor)?;
        return Ok(VerifiedReplay { state: head.state.clone(), digest: head.digest.clone(),
            required: checkpoint::CAPABILITIES.iter().map(|s| (*s).to_owned()).collect(), version,
            bounded: Some(head) });
    }
    let mut parent: Option<DomainState> = None;
    let mut previous = String::new();
    let mut count = 0;
    let mut required = std::collections::BTreeSet::from(["broker.history/1".to_owned()]);
    {
        let mut stmt = sql(
            conn.prepare("SELECT revision,predecessor,digest,image FROM history ORDER BY revision")
        )?;
        let mut rows = sql(stmt.query([]))?;
        #[cfg(test)]
        REPLAY_COUNTERS.with(|counts| { let (starts, rows) = counts.get(); counts.set((starts + 1, rows)); });
        while let Some(row) = sql(rows.next())? {
            #[cfg(test)]
            REPLAY_COUNTERS.with(|counts| { let (starts, rows) = counts.get(); counts.set((starts, rows + 1)); });
            let revision: i64 = sql(row.get(0))?;
            let predecessor: String = sql(row.get(1))?;
            let digest: String = sql(row.get(2))?;
            let bytes = row_image(row, 3)?;
            require(
                revision == count
                    && revision <= MAX_REVISIONS as i64
                    && predecessor == previous
                    && digest == image_hash(&previous, bytes),
                "quarantined",
            )?;
            let header: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "quarantined")?;
            let codec_version = header["codec"].as_u64().ok_or("quarantined")?;
            require(codec_version <= 3, "incompatible_reader")?;
            let s = codec::decode(bytes)?;
            require(s.revision as i64 == revision, "quarantined")?;
            if let Some(p) = &parent {
                let mut next = s.clone();
                next.revision = p.revision;
                p.validate_successor(&next)?;
            } else {
                let genesis = MemoryStore::new(
                    s.broker.clone(),
                    s.claims.values().cloned().collect(),
                    s.fence_complete,
                )?
                .snapshot()?;
                require(s == genesis, "quarantined")?;
            }
            if collect_readers {
                collect_capabilities(&header, &mut required)?;
            }
            previous = digest;
            parent = Some(s);
            count += 1;
        }
    }
    let state = parent.ok_or("quarantined")?;
    if let Some((broker, floor)) = expected {
        require(state.broker == *broker, "stale_identity")?;
        let id: String = sql(conn.query_row(
            "SELECT container_id FROM identity WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        require(state.broker.value()["store_uuid"] == id, "quarantined")?;
        floor.matches_history(conn, &state)?;
    }
    if version == 2 {
        require(current(conn)? == (state.clone(), previous.clone()), "quarantined")?;
    }
    Ok(VerifiedReplay { state, digest: previous, required, version, bounded: None })
}
fn consume_replay(conn: &mut Connection, replay: VerifiedReplay) -> Result<()> {
    // These point checks are defense in depth, not a replacement for replay.
    // Reuse is valid only after open_checked has kept the captured source pinned
    // and checked it in full both before and after the admission callback.
    require(check_schema(conn)? == replay.version, "quarantined")?;
    check_migrations(conn, replay.version)?;
    let id: String = sql(conn.query_row(
        "SELECT container_id FROM identity WHERE singleton=1", [], |row| row.get(0),
    ))?;
    require(replay.state.broker.value()["store_uuid"] == id, "quarantined")?;
    {
        let mut statement = sql(conn.prepare(
            "SELECT revision,predecessor,digest,image FROM history ORDER BY revision DESC LIMIT 1",
        ))?;
        let mut rows = sql(statement.query([]))?;
        let row = sql(rows.next())?.ok_or("quarantined")?;
        let revision: i64 = sql(row.get(0))?;
        let predecessor: String = sql(row.get(1))?;
        let digest: String = sql(row.get(2))?;
        let bytes = row_image(row, 3)?;
        require(revision == replay.state.revision as i64
            && digest == replay.digest && image_hash(&predecessor, bytes) == digest
            && codec::decode(bytes)? == replay.state, "quarantined")?;
    }
    if replay.version == 1 {
        migrate_v1(conn, &replay.state)?;
    }
    require(current(conn)? == (replay.state, replay.digest), "quarantined")
}
impl DomainStore for SqliteStore {
    fn retain_offline_lease(&mut self, revision:u64, lease:&climax_contracts::native::Record) -> Result<()> {
        let Some(publication)=self.prepare_offline_lease(revision,lease)? else{return Ok(());};
        self.poisoned.set(true);
        publication.publish()?;
        self.poisoned.set(false);Ok(())
    }
    fn snapshot(&self) -> Result<DomainState> {
        require(!self.poisoned.get(), "quarantined")?;
        let result = self.current_state();
        if result.is_err() {
            self.poisoned.set(true);
        }
        result
    }
    fn transaction<T>(&mut self, expected_revision: u64,
        change: impl FnOnce(&mut DomainState) -> Result<T>) -> Result<T> {
        self.transaction_changed(expected_revision, change).map(|(output, _)| output)
    }
}
/// Exact validated native transition, prepared once before any persistent
/// mutation. Byte sizes describe encoded data, not physical allocation bounds.
pub(crate) struct PendingWrite<'a> {
    pub connection:&'a Connection,
    pub parent:&'a DomainState,
    pub next:&'a DomainState,
    pub previous_digest:&'a str,
    pub digest:&'a str,
    pub previous_image_bytes:usize,
    pub image_bytes:usize,
    #[cfg(test)]
    pub payload_bytes:usize,
    #[cfg(test)]
    pub checkpoint:bool,
    pub format:&'static str,
}
impl SqliteStore {
    /// Explicit commit outcome. The protected-floor wrapper must not infer a
    /// successful commit from telemetry or reread/decode the full state to learn
    /// whether an already validated callback changed anything.
    pub(crate) fn transaction_changed<T>(&mut self, expected_revision: u64,
        change: impl FnOnce(&mut DomainState) -> Result<T>) -> Result<(T, bool)> {
        self.transaction_guarded(expected_revision,change,|_|Ok(()))
    }
    /// Capacity preparation runs once, only for a validated genuine successor.
    /// A refusal precedes any SQL mutation/checkpoint and leaves this owner usable.
    pub(crate) fn transaction_guarded<T>(&mut self,expected_revision:u64,
        change:impl FnOnce(&mut DomainState)->Result<T>,
        before_persist:impl FnOnce(&PendingWrite<'_>)->Result<()>)->Result<(T,bool)> {
        self.transaction_with_retention(expected_revision,change,before_persist,false)
    }
    pub(crate) fn transaction_with_retention<T>(&mut self,expected_revision:u64,
        change:impl FnOnce(&mut DomainState)->Result<T>,
        before_persist:impl FnOnce(&PendingWrite<'_>)->Result<()>,retirement:bool)->Result<(T,bool)> {
        require(!self.poisoned.get(), "quarantined")?;
        check_identity(&self.conn, &self.path, "active")?;
        if self.is_checkpoint() { return checkpoint::transaction(self, expected_revision, change,before_persist,retirement); }
        require(!retirement,"incompatible_reader")?;
        let (parent, previous) = current(&self.conn)?;
        require(parent.revision == expected_revision, "invalid_transition")?;
        let mut next = parent.clone();
        let output = change(&mut next)?;
        #[cfg(test)]
        fault("after_candidate");
        parent.validate_successor(&next)?;
        // The held native writer lease excludes another owner; no SQL write
        // transaction has started. Read validation and authorization still run.
        if self.suppress_time_observation(&parent, &mut next)? || next == parent {
            self.observe(observations::Work::unchanged);
            return Ok((output, false));
        }
        require(parent.revision < MAX_REVISIONS, "bounds_exceeded")?;
        next.revision = parent.revision.checked_add(1).ok_or("bounds_exceeded")?;
        climax_contracts::schema::validate(&serde_json::json!(next.sequence), "uint")?;
        let bytes = codec::encode(&next)?;
        let digest=image_hash(&previous,&bytes);
        before_persist(&PendingWrite{connection:&self.conn,parent:&parent,next:&next,previous_digest:&previous,digest:&digest,
            previous_image_bytes:self.head_image_bytes()?,image_bytes:bytes.len(),
            #[cfg(test)] payload_bytes:bytes.len(),
            #[cfg(test)] checkpoint:false,
            format:"climax.broker-store/1"})?;
        self.poisoned.set(true);
        let persist = (|| {
            let tx=sql(self.conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
            #[cfg(test)] fault("after_begin");
            {
                let (state, digest) = current(&tx)?;
                require(state == parent && digest == previous, "quarantined")?;
            }
            sql(tx.execute(
                "INSERT INTO history VALUES(?1,?2,?3,?4)",
                params![
                    next.revision as i64,
                    previous,
                    digest,
                    bytes
                ],
            ))?;
            #[cfg(test)]
            fault("after_history");
            set_water(&tx, &next)?;
            #[cfg(test)]
            fault("after_water");
            sql(tx.commit())
        })();
        persist?;
        self.poisoned.set(false);
        self.observe(|w|w.committed(&parent,&next,bytes.len(),bytes.len(),true));
        #[cfg(test)]
        fault("after_commit");
        Ok((output, true))
    }
}
#[cfg(test)]
mod tests;
#[cfg(all(test,target_os="linux"))]
mod completion_bounds_tests;
#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod capacity_runtime_tests;

#[cfg(test)]
mod lifecycle_inspection_tests {
    use super::*;
    use serde_json::{Value, json};
    use std::os::unix::fs::DirBuilderExt;
    struct Fixture { root: PathBuf, path: PathBuf, broker: Record }
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!("broker-inspection-{}-{}", std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let corpus: Value = serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
            let broker = Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(), "component").unwrap();
            Self { path:root.join("store"), root, broker }
        }
        fn create(&self) -> SqliteStore { SqliteStore::create_synthetic(&self.path, self.broker.clone(), vec![], true).unwrap() }
        fn bytes(&self) -> std::collections::BTreeMap<String, Value> {
            fs::read_dir(&self.path).unwrap().map(|e| {
                let e=e.unwrap(); let m=e.metadata().unwrap();
                (e.file_name().into_string().unwrap(), json!({"dev":m.dev(),"ino":m.ino(),
                    "mode":m.mode(),"uid":m.uid(),"gid":m.gid(),"links":m.nlink(),
                    "modified":[m.mtime(),m.mtime_nsec()],"changed":[m.ctime(),m.ctime_nsec()],
                    "bytes":climax_contracts::canonical::hex(&fs::read(e.path()).unwrap())}))
            }).collect()
        }
    }
    impl Drop for Fixture { fn drop(&mut self) { fs::remove_dir_all(&self.root).unwrap(); } }
    #[test]
    fn compatibility_inspection_never_writes_or_takes_native_writer_lease() {
        let f=Fixture::new(); let store=f.create(); let floor=store.floor().unwrap();
        let live=f.bytes();
        assert_eq!(SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).err().unwrap(), "snapshot_inconclusive");
        assert_eq!(f.bytes(),live); drop(store);
        let before=f.bytes();
        let inspected=SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).unwrap();
        assert_eq!(inspected.floor(),&floor); inspected.check().unwrap(); drop(inspected);
        assert_eq!(f.bytes(),before);
        assert_eq!(SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,&[]).err().unwrap(),"incompatible_reader");
        assert_eq!(f.bytes(),before); assert!(!f.path.join("QUARANTINE").exists());
    }
    #[test]
    fn future_schema_and_activation_failure_do_not_open_writer_or_poison() {
        let f=Fixture::new(); let store=f.create(); let floor=store.floor().unwrap(); drop(store);
        let before=f.bytes();
        assert_eq!(SqliteStore::open_checked(&f.path,&f.broker,&floor,||Err("runtime_binding_changed")).err().unwrap(),"runtime_binding_changed");
        assert_eq!(f.bytes(),before);
        let conn=Connection::open(f.path.join("broker.sqlite3")).unwrap(); conn.execute_batch("PRAGMA user_version=3;").unwrap(); drop(conn);
        let future=f.bytes();
        assert_eq!(SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).err().unwrap(),"incompatible_reader");
        assert_eq!(SqliteStore::open(&f.path,&f.broker,&floor).err().unwrap(),"incompatible_reader");
        assert_eq!(f.bytes(),future); assert!(!f.path.join("QUARANTINE").exists());
    }
    #[test]
    fn schema_admission_is_selected_before_structural_interpretation() {
        for version in [1, 2] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(M1).unwrap();
            if version == 2 { conn.execute_batch(M2).unwrap(); }
            assert_eq!(check_schema_for_format(&conn, Some(false)), Ok(version));
            assert_eq!(check_schema_for_format(&conn, Some(true)), Err("incompatible_reader"));
        }
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(checkpoint::SQL).unwrap();
        assert_eq!(check_schema_for_format(&conn, Some(true)), Ok(3));
        assert_eq!(check_schema_for_format(&conn, Some(false)), Err("incompatible_reader"));
        assert_eq!(check_schema(&conn), Ok(3));
        conn.execute_batch("PRAGMA user_version=4;").unwrap();
        assert_eq!(check_schema_for_format(&conn, Some(true)), Err("incompatible_reader"));
    }
    #[test]
    fn format_admission_preserves_application_and_known_schema_corruption() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(M1).unwrap();
        conn.execute_batch(M2).unwrap();
        conn.execute_batch("PRAGMA user_version=3;").unwrap();
        assert_eq!(check_schema_for_format(&conn, Some(false)), Err("incompatible_reader"));
        // An explicitly selected /2 must still reject a false schema003 claim.
        assert_eq!(check_schema_for_format(&conn, Some(true)), Err("quarantined"));
        conn.execute_batch("PRAGMA application_id=1;").unwrap();
        assert_eq!(check_schema_for_format(&conn, Some(false)), Err("quarantined"));
        assert_eq!(check_schema_for_format(&conn, Some(true)), Err("quarantined"));
    }
    #[test]
    fn legacy_backup_recovery_refuses_future_schema_without_creating_destination() {
        let f = Fixture::new();
        let store = f.create();
        let backup = f.root.join("backup");
        let saved = store.backup(&backup).unwrap();
        drop(saved); drop(store);
        let database = backup.join("broker.sqlite3");
        let conn = Connection::open(&database).unwrap();
        conn.execute_batch("PRAGMA user_version=3;").unwrap(); drop(conn);
        let before = fs::read(&database).unwrap();
        assert_eq!(SqliteStore::open_quarantined(&backup).err().unwrap(), "incompatible_reader");
        let destination = f.root.join("restored");
        assert_eq!(SqliteStore::restore_quarantined(&backup, &destination, "restored-test").err().unwrap(),
            "incompatible_reader");
        assert!(!destination.exists());
        assert_eq!(fs::read(&database).unwrap(), before);
        assert!(!backup.join("QUARANTINE").exists());
    }
    #[test]
    fn inspect_v1_history_does_not_apply_writer_migration() {
        let f=Fixture::new(); let store=f.create(); let floor=store.floor().unwrap(); drop(store);
        let conn=Connection::open(f.path.join("broker.sqlite3")).unwrap();
        conn.execute_batch("DROP VIEW operations; DROP VIEW retry_claims; DROP VIEW authority; DROP VIEW workspaces; DROP VIEW current_image; DROP TABLE high_water; DELETE FROM migrations WHERE version=2; PRAGMA user_version=1;").unwrap(); drop(conn);
        let before=f.bytes();
        let inspected=SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).unwrap();
        assert!(inspected.migration_required); assert_eq!(inspected.floor(),&floor); drop(inspected);
        assert_eq!(f.bytes(),before);
        let reopened=SqliteStore::open(&f.path,&f.broker,&floor).unwrap();
        assert_eq!(reopened.floor().unwrap(),floor);
        assert_eq!(check_schema(&reopened.conn).unwrap(),2);
    }
    #[test]
    fn corrupt_inspection_preserves_evidence_and_original_owner_quarantines() {
        let f=Fixture::new(); let store=f.create(); let floor=store.floor().unwrap(); drop(store);
        let conn=Connection::open(f.path.join("broker.sqlite3")).unwrap();
        conn.execute("UPDATE history SET digest=?1 WHERE revision=0",["0".repeat(64)]).unwrap(); drop(conn);
        let before=f.bytes();
        assert_eq!(SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).err().unwrap(),"quarantined");
        assert_eq!(f.bytes(),before); assert!(!f.path.join("QUARANTINE").exists());
        assert_eq!(SqliteStore::open(&f.path,&f.broker,&floor).err().unwrap(),"quarantined");
        let quarantined=f.bytes();
        assert_eq!(SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).err().unwrap(),"quarantined");
        assert_eq!(f.bytes(),quarantined);
    }
    #[test]
    fn previously_supported_broker_store_over_128_mib_still_inspects_and_reopens() {
        use std::io::Read;
        fn fingerprint(path: &Path) -> (u64,u64,u64,String) {
            let m=fs::metadata(path).unwrap();let mut f=File::open(path).unwrap();
            let mut buffer=[0u8;65_536];let mut hash=Sha256::new();
            loop {let n=f.read(&mut buffer).unwrap();if n==0{break;}hash.update(&buffer[..n]);}
            (m.dev(),m.ino(),m.len(),climax_contracts::canonical::hex(&hash.finalize()))
        }
        let f=Fixture::new();let store=f.create();let floor=store.floor().unwrap();drop(store);
        let path=f.path.join("broker.sqlite3");let c=Connection::open(&path).unwrap();
        // Genuine valid SQLite pages on the freelist, preserving the exact
        // accepted broker schema/history. No corrupt sparse-file substitute.
        c.execute_batch("PRAGMA auto_vacuum=NONE; CREATE TABLE temporary_padding(v BLOB); INSERT INTO temporary_padding VALUES(zeroblob(140*1024*1024)); DROP TABLE temporary_padding;").unwrap();drop(c);
        assert!(fs::metadata(&path).unwrap().len()>134_217_728);
        let before=fingerprint(&path);
        let inspected=SqliteStore::inspect_for_reader(&f.path,&f.broker,&floor,READER_CAPABILITIES).unwrap();
        assert_eq!(inspected.floor(),&floor);drop(inspected);assert_eq!(fingerprint(&path),before);
        let reopened=SqliteStore::open(&f.path,&f.broker,&floor).unwrap();assert_eq!(reopened.floor().unwrap(),floor);
        assert!(!f.path.join("QUARANTINE").exists());
    }

}
