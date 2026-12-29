//! One physical SQLite writer. Only explicit, new synthetic containers are created.
use crate::{
    Result, err,
    model::{State, SyntheticContext},
    need,
};
use climax_contracts::canonical::{canonical, parse, raw_digest};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
#[cfg(target_os = "linux")]
#[path = "genesis.rs"]
mod genesis;

#[cfg(target_os = "linux")]
#[path = "storage_capacity.rs"]
pub(crate) mod capacity;
#[cfg(all(test,target_os="linux"))]
#[path = "storage_capacity_runtime_tests.rs"]
mod capacity_runtime_tests;
#[cfg(target_os = "linux")]
#[path = "storage_checkpoint.rs"]
pub(crate) mod checkpoint;
#[path = "storage_retention.rs"]
mod retention;

const SQL: &str = include_str!("001.sql");
const MARKER: &[u8] = b"Climax M05 task-owned synthetic physical receipts v1\n";
const PRODUCTION: &[u8] = b"Climax production physical receipts v1\n";
const APP: i64 = 0x43533531;
const MAX_ROWS: u64 = 100000;
const MAX_SEQUENCE: u64 = 2251799813685247;
const MAX_FILE: u64 = 134217728;
const MAX_WAL: u64 = 32+(MAX_FILE/4096)*(4096+24);
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor {
    pub sequence: u64,
    pub digest: String,
}
impl Floor {
    pub fn value(&self) -> Value {
        json!({"sequence":self.sequence,"digest":self.digest})
    }
    pub fn decode(v: &Value) -> Result<Self> {
        crate::model::keys(v, &["sequence", "digest"])?;
        climax_contracts::schema::validate(&v["sequence"], "uint")?;
        climax_contracts::schema::validate(&v["digest"], "digest")?;
        Ok(Self {
            sequence: crate::number(&v["sequence"]),
            digest: crate::text(&v["digest"]).into(),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pin {
    dev: u64,
    ino: u64,
}
fn pin(path: &Path, dir: bool) -> Result<Pin> {
    let m = fs::symlink_metadata(path).map_err(source_error)?;
    need(
        m.file_type().is_dir() == dir
            && !m.file_type().is_symlink()
            && (dir || m.is_file())
            && m.uid() == rustix::process::geteuid().as_raw()
            && (dir || m.nlink() == 1),
        "unsafe_synthetic_path",
    )?;
    need(m.mode() & 0o077 == 0, "unsafe_synthetic_permissions")?;
    if !dir {
        let limit=if path.file_name().is_some_and(|n|n=="physical.sqlite3-wal") {MAX_WAL}else{MAX_FILE};
        need(m.len() <= limit, "bounds_exceeded")?;
    }
    Ok(Pin {
        dev: m.dev(),
        ino: m.ino(),
    })
}
pub(crate) fn check_root(path: &Path) -> Result<()> {
    need(
        !rustix::process::geteuid().is_root()
            && rustix::process::getuid() == rustix::process::geteuid(),
        "nonprivileged_only",
    )?;
    need(
        path.is_absolute() && fs::canonicalize(path).map_err(source_error)? == path,
        "unsafe_synthetic_path",
    )?;
    pin(path, true)?;
    Ok(())
}
fn identity(root: &Path, ctx: &SyntheticContext) -> Result<Value> {
    let r = pin(root, true)?;
    let d = pin(&root.join("physical.sqlite3"), false)?;
    let l = pin(&root.join("writer.lock"), false)?;
    Ok(
        json!({"schema":"climax.m05-store/1","context":ctx.durable_value(),"root":{"dev":r.dev,"ino":r.ino},
        "database":{"dev":d.dev,"ino":d.ino},"lease":{"dev":l.dev,"ino":l.ino},"migration":raw_digest(SQL.as_bytes())}),
    )
}
type Schema = Vec<(String, String, String, Option<String>)>;
fn schema(c: &Connection) -> Result<Schema> {
    c.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name")
        .map_err(replay_error)?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(replay_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(replay_error)
}
fn replay_error(error: rusqlite::Error) -> String {
    use rusqlite::{Error, ErrorCode};
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => "quarantined_integrity".into(),
        Some(ErrorCode::DiskFull | ErrorCode::OutOfMemory) => "snapshot_resource_exhausted".into(),
        Some(_) => "snapshot_inconclusive".into(),
        None => match error {
            Error::QueryReturnedNoRows | Error::QueryReturnedMoreThanOneRow
            | Error::FromSqlConversionFailure(..) | Error::IntegralValueOutOfRange(..)
            | Error::InvalidColumnType(..) | Error::Utf8Error(..) => "quarantined_schema".into(),
            _ => "snapshot_inconclusive".into(),
        },
    }
}
fn source_error(error: std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOSPC | libc::EDQUOT) =>
            "snapshot_resource_exhausted".into(),
        _ => "snapshot_inconclusive".into(),
    }
}
fn proven_corruption(error: &str) -> bool {
    matches!(error, "quarantined" | "quarantined_schema" | "quarantined_integrity"
        | "quarantined_identity" | "quarantined_history" | "quarantined_stale_history"
        | "quarantined_files")
}
fn check_schema(c: &Connection) -> Result<i64> {
    let app: i64 = c.query_row("PRAGMA application_id", [], |r| r.get(0)).map_err(replay_error)?;
    let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(replay_error)?;
    need(app == APP, "quarantined_schema")?;
    need(version <= 2, "incompatible_reader")?;
    need(version >= 1, "quarantined_schema")?;
    let reference = Connection::open_in_memory().map_err(replay_error)?;
    reference.execute_batch(SQL).map_err(replay_error)?;
    need(schema(c)? == schema(&reference)?, "quarantined_schema")?;
    need(c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).map_err(replay_error)? == "ok",
        "quarantined_integrity")?;
    Ok(version)
}

fn connection_limited(path:&Path, fresh:bool, #[cfg(target_os = "linux")] maximum:Option<u64>)->Result<Connection> {
    let root = path.parent().ok_or("unsafe_synthetic_path")?;
    for entry in fs::read_dir(root).map_err(source_error)? {
        let entry = entry.map_err(source_error)?;
        let name = entry.file_name();
        need(
            [
                "FORMAT",
                "writer.lock",
                "physical.sqlite3",
                "physical.sqlite3-wal",
                "physical.sqlite3-shm",
            ]
            .iter()
            .any(|allowed| name == *allowed),
            "quarantined_files",
        )?;
        pin(&entry.path(), false)?;
    }
    need(rusqlite::version() == "3.53.4", "unqualified_sqlite")?;
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(replay_error)?;
    let qualified = parse(include_bytes!("../../../tools/climax/sqlite.json"))?;
    need(
        c.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0))
            .map_err(replay_error)?
            == qualified["source_id"],
        "unqualified_sqlite",
    )?;
    if fresh {
        c.pragma_update(None, "auto_vacuum", "INCREMENTAL").map_err(replay_error)?;
    }
    c.pragma_update(None,"max_page_count",32768).map_err(replay_error)?;
    #[cfg(target_os = "linux")]
    climax_helper::capacity::limit_database(&c,maximum).map_err(err)?;
    c.busy_timeout(Duration::from_millis(100)).map_err(replay_error)?;
    c.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA wal_autocheckpoint=0; PRAGMA journal_size_limit=1048576; PRAGMA cache_spill=OFF; PRAGMA mmap_size=0; PRAGMA secure_delete=ON;").map_err(replay_error)?;
    for (q, wanted) in [
        ("PRAGMA synchronous", 2),
        ("PRAGMA page_size", 4096),
        ("PRAGMA cache_spill", 0),
        ("PRAGMA wal_autocheckpoint", 0),
        ("PRAGMA foreign_keys", 1),
        ("PRAGMA trusted_schema", 0),
    ] {
        need(
            c.query_row(q, [], |r| r.get::<_, i64>(0)).map_err(replay_error)? == wanted,
            "unqualified_sqlite",
        )?;
    }
    need(
        c.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .map_err(replay_error)?
            == "wal",
        "unqualified_sqlite",
    )?;
    c.execute_batch("BEGIN EXCLUSIVE; COMMIT;").map_err(replay_error)?;
    Ok(c)
}
fn lease(root: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join("writer.lock"))
        .map_err(err)?;
    pin(&root.join("writer.lock"), false)?;
    f.try_lock().map_err(|_| "writer_busy".to_owned())?;
    Ok(f)
}
fn commit_hash(prev: &str, seq: u64, payload: &[u8]) -> String {
    let mut bytes = b"Climax/M05/physical-journal/1\0".to_vec();
    bytes.extend(prev.as_bytes());
    bytes.extend(seq.to_be_bytes());
    bytes.extend(payload);
    raw_digest(&bytes)
}
/// A held, original-domain read lease and validated private replay. This type
/// has no append, checkpoint, restore, floor-save or admission interface.
#[cfg(target_os = "linux")]
pub struct ReceiptInspection {
    source: climax_ipc::production::ReadSnapshot,
    state: State,
    floor: Floor,
    identity: Value,
    required: std::collections::BTreeSet<String>,
    completion_bounds: Value,
}
#[cfg(target_os = "linux")]
impl ReceiptInspection {
    pub fn state(&self) -> &State { &self.state }
    pub fn floor(&self) -> Floor { self.floor.clone() }
    pub fn check(&self) -> Result<()> { self.source.check() }
    pub fn report(&self) -> Value {
        let originals=self.state.attempts.values().map(|a|capacity::original(&a.plan,&a.t0))
            .collect::<Vec<_>>();
        json!({"schema":"climax.store-inspection/1","domain":"supervisor",
            "owner":self.identity["context"]["writer"],"outcome":"compatible",
            "floor":self.floor.value(),"source":self.source.binding(),
            "readable_capabilities":crate::model::READER_CAPABILITIES,
            "required_capabilities":self.required,
            "completion_bounds":self.completion_bounds,
            "completion_observation":{"used":{"events":self.state.journal.len(),
                "attempts":self.state.attempts.len(),"exchanges":self.state.exchanges.len()},"originals":originals}})
    }
}
pub(crate) struct PendingAppend<'a> {
    pub connection:&'a Connection,
    pub before:&'a State, pub after:&'a State, pub event:&'a Value,
    pub before_floor:&'a Floor, pub after_floor:&'a Floor, pub payload_bytes:usize,
}
pub struct ReceiptStore {
    connection: Connection,
    _lease: File,
    root: PathBuf,
    identity: Value,
    context: SyntheticContext,
    state: State,
    floor: Floor,
    poisoned: std::cell::Cell<bool>,
    #[cfg(target_os = "linux")]
    capacity: Option<std::sync::Arc<climax_helper::capacity::Runtime>>,
    production_floor: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    workload_binding: Option<std::sync::Arc<crate::workload_client::DeploymentBinding>>,
}
#[cfg(test)]
thread_local! {
    static TEST_WRITE_PAUSE: std::cell::RefCell<Option<(&'static str,std::sync::mpsc::Sender<()>,std::sync::mpsc::Receiver<()>)>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn pause_next_write(stage: &'static str, entered: std::sync::mpsc::Sender<()>, release: std::sync::mpsc::Receiver<()>) {
    TEST_WRITE_PAUSE.with(|p| assert!(p.replace(Some((stage,entered,release))).is_none()));
}
#[cfg(test)]
pub(crate) fn test_write_boundary(stage: &str) {
    TEST_WRITE_PAUSE.with(|p| {
        if p.borrow().as_ref().is_some_and(|pending|pending.0==stage) {
            let (_,entered,release)=p.take().unwrap();
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(4)).unwrap();
        }
    });
}
impl ReceiptStore {
    pub fn create(root: &Path, context: SyntheticContext) -> Result<Self> {
        need(!context.production(), "initialization_admission_required")?;
        Self::create_format(root, context)
    }
    #[cfg(test)]
    pub(crate) fn create_historical_fixture(root: &Path, context: SyntheticContext) -> Result<Self> {
        need(context.production(), "historical_fixture_required")?;
        Self::create_format(root, context)
    }
    fn create_format(root: &Path, context: SyntheticContext) -> Result<Self> {
        check_root(Path::new(context.root()))?;
        need(
            root.parent() == Some(Path::new(context.root())),
            "unsafe_synthetic_path",
        )?;
        fs::create_dir(root).map_err(err)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).map_err(err)?;
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("FORMAT"))
            .map_err(err)?;
        marker
            .write_all(if context.production() {
                PRODUCTION
            } else {
                MARKER
            })
            .map_err(err)?;
        marker.sync_all().map_err(err)?;
        for name in ["physical.sqlite3", "writer.lock"] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(name))
                .map_err(err)?
                .sync_all()
                .map_err(err)?;
        }
        let lock = lease(root)?;
        let c = connection_limited(&root.join("physical.sqlite3"), true, #[cfg(target_os = "linux")] None)?;
        let id = identity(root, &context)?;
        let bytes = canonical(&id)?;
        let hash = raw_digest(&bytes);
        c.execute_batch("BEGIN IMMEDIATE").map_err(err)?;
        c.execute_batch(SQL).map_err(err)?;
        c.execute("INSERT INTO identity VALUES(1,?1)", [&bytes])
            .map_err(err)?;
        c.execute("INSERT INTO high_water VALUES(1,0,?1)", [&hash])
            .map_err(err)?;
        c.execute_batch("COMMIT").map_err(err)?;
        File::open(root).map_err(err)?.sync_all().map_err(err)?;
        File::open(context.root())
            .map_err(err)?
            .sync_all()
            .map_err(err)?;
        Ok(Self {
            connection: c,
            _lease: lock,
            root: root.into(),
            identity: id,
            context,
            state: State::default(),
            floor: Floor {
                sequence: 0,
                digest: hash,
            },
            poisoned: std::cell::Cell::new(false),
            #[cfg(target_os = "linux")]
            capacity: None,
            production_floor: None,
            #[cfg(target_os = "linux")]
            workload_binding: None,
        })
    }
    /// Prepare a new physical journal in the original workspace. The package
    /// transaction supplies the protected context digest and selects the new
    /// floor only after the old launchers and writers have been excluded.
    #[cfg(target_os = "linux")]
    pub fn stage_replacement(transaction: &str, context: SyntheticContext,
        context_sha256: &str) -> Result<(PathBuf, Floor)> {
        need(context.production() && context.value()["schema"] == "climax.supervisor-online-context/1"
            && raw_digest(&canonical(context.value())?) == context_sha256,
            "replacement_context")?;
        need(!transaction.is_empty() && transaction.len() <= 96
            && transaction.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "replacement_transaction")?;
        let workspace = Path::new(context.root());
        check_root(workspace)?;
        let root = workspace.join(format!(".receipts-{transaction}.staged"));
        match fs::symlink_metadata(&root) {
            Ok(_) => {
                let floor = Floor {sequence: 0, digest: raw_digest(&canonical(&identity(&root, &context)?)?)};
                let held = Self::inspect(&root, &context, &floor)?;
                need(held.floor() == floor && held.state().attempts.is_empty()
                    && held.state().exchanges.is_empty(), "replacement_conflict")?;
                held.check()?;
                File::open(workspace).map_err(err)?.sync_all().map_err(err)?;
                Ok((root, floor))
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let building = root.with_extension("building");
                if building.exists() {
                    check_root(&building)?;
                    fs::remove_dir_all(&building).map_err(err)?;
                    File::open(workspace).map_err(err)?.sync_all().map_err(err)?;
                }
                let store = Self::create_format(&building, context)?;
                let floor = store.floor();
                store.checkpoint()?;
                drop(store);
                fs::rename(&building, &root).map_err(err)?;
                File::open(&root).map_err(err)?.sync_all().map_err(err)?;
                let parent = root.parent().ok_or("unsafe_synthetic_path")?;
                File::open(parent).map_err(err)?.sync_all().map_err(err)?;
                Ok((root, floor))
            },
            Err(error) => Err(source_error(error)),
        }
    }
    #[cfg(target_os = "linux")]
    pub fn inspect(root: &Path, context: &SyntheticContext, minimum: &Floor) -> Result<ReceiptInspection> {
        Self::inspect_for_reader(root, context, minimum, crate::model::READER_CAPABILITIES)
    }
    #[cfg(target_os = "linux")]
    pub fn inspect_for_reader(root: &Path, context: &SyntheticContext, minimum: &Floor,
        readers: &[&str]) -> Result<ReceiptInspection> {
        validate_source(root, context)?;
        let source = climax_ipc::production::ReadSnapshot::open(root, "physical.sqlite3")?;
        let result = inspect_replay(&source, root, context, minimum, readers);
        source.check()?;
        let (identity, state, floor, required) = result?;
        let completion_bounds=capacity::completion_bounds(&state)?;
        Ok(ReceiptInspection { source, identity, state, floor, required, completion_bounds })
    }
    pub fn open(root: &Path, context: SyntheticContext, minimum: &Floor) -> Result<Self> {
        Self::open_checked(root, context, minimum, || Ok(()))
    }
    /// Check semantic compatibility before opening native SQLite. The caller's
    /// activation/floor checks run after the potentially non-atomic lock upgrade.
    pub fn open_checked(root: &Path, context: SyntheticContext, minimum: &Floor,
        before_writer: impl FnOnce() -> Result<()>) -> Result<Self> {
        Self::open_inner(root,context,minimum,before_writer,#[cfg(target_os = "linux")] None,#[cfg(target_os = "linux")] None)
    }
    fn open_inner(root:&Path,context:SyntheticContext,minimum:&Floor,before_writer:impl FnOnce()->Result<()>,
        #[cfg(target_os = "linux")] reserved:Option<climax_ipc::production::ReadSnapshot>,#[cfg(target_os = "linux")] maximum:Option<u64>)->Result<Self> {
        validate_source(root, &context)?;
        #[cfg(target_os = "linux")]
        let lock = {
            let source = match reserved {Some(source)=>source,
                None=>climax_ipc::production::ReadSnapshot::open(root, "physical.sqlite3")?};
            let inspected = inspect_replay(&source, root, &context, minimum, crate::model::READER_CAPABILITIES);
            source.check()?;
            if let Err(error) = inspected {
                if !proven_corruption(&error) {
                    return Err(error);
                }
                // Only a stable, exclusively retained corruption observation can
                // stop admission durably. A probe never enters this writer path.
                let _lock = source.into_writer()?;
                before_writer()?;
                quarantine(root);
                return Err(error);
            }
            source.into_writer()?
        };
        #[cfg(not(target_os = "linux"))]
        let lock = lease(root)?;
        before_writer()?;
        let result: Result<Self> = (|| {
            let c = connection_limited(&root.join("physical.sqlite3"), false, #[cfg(target_os = "linux")] maximum)?;
            let (id, state, floor, _) = replay(&c, root, &context, minimum, crate::model::READER_CAPABILITIES)?;
            Ok(Self { connection: c, _lease: lock, root: root.into(), identity: id,
                context, state, floor, poisoned: std::cell::Cell::new(false), production_floor: None,
                #[cfg(target_os = "linux")] capacity: None,
                #[cfg(target_os = "linux")] workload_binding: None })
        })();
        if let Err(error) = &result {
            if proven_corruption(error) { quarantine(root); }
        }
        result
    }
    #[cfg(target_os = "linux")]
    pub fn attach_production_floor(&mut self, path: PathBuf, first: bool) -> Result<()> {
        need(self.context.production(), "not_production")?;
        if first {
            climax_ipc::production::save(&path, &self.floor.value(), true)?;
        } else {
            let before=Floor::decode(&climax_ipc::production::load(&path)?)?;
            need(before.sequence <= self.floor.sequence,"checkpoint_floor_changed")?;
            checkpoint::prepare_floor(&path,&before,&self.floor,&self.floor.digest,&mut || Ok(()),true)?;
        }
        self.production_floor = Some(path);
        if self.state.checkpoint_sequence != 0 {
            self.reclaim_checkpoint()?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn attach_workload_binding(&mut self,
        binding: std::sync::Arc<crate::workload_client::DeploymentBinding>) -> Result<()> {
        need(self.workload_binding.is_none() && self.context.value().get("workload") == Some(binding.context()),
            "workload_context_binding")?;
        binding.check()?;
        self.workload_binding = Some(binding);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn workload_binding(&self) -> Option<&std::sync::Arc<crate::workload_client::DeploymentBinding>> {
        self.workload_binding.as_ref()
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn check_workload_binding(&self) -> Result<()> {
        if self.context.value().get("workload").is_some() {
            self.workload_binding.as_ref().ok_or("workload_deployment_required")?.check()?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn admit_workload_event(&self, event: &Value) -> Result<()> {
        self.check_workload_binding()?;
        let Some(binding) = &self.workload_binding else { return Ok(()); };
        let new_admission = if event["kind"] == "control" && event["rejected"] == false {
            let request = event["request"].as_str().ok_or("schema_invalid")?;
            let request = climax_contracts::wire::decode(request.as_bytes(), "supervisor-request", false)?;
            request.value()["action"] == "prepare" || request.value()["action"] == "start"
        } else { event["kind"] == "prepare" || event["kind"] == "consume" };
        if new_admission { binding.require_admission()?; }

        if event["kind"] == "native" {
            climax_helper::workload::validate_current_evidence(&event["identity"]["workload"], binding.value()).map_err(err)?;
        } else if event["kind"] == "command_exit" {
            // A terminal append can settle only the currently held deployment's
            // authenticated start. Recorded older completion replays structurally.
            let attempt = self.state.attempt(event["key"].as_str().ok_or("schema_invalid")?)?;
            let index = usize::try_from(event["command_index"].as_u64().ok_or("schema_invalid")?).map_err(err)?;
            let start = &attempt.native.as_ref().ok_or("workload_evidence_required")?[index]["workload"];
            climax_helper::workload::validate_current_evidence(start, binding.value()).map_err(err)?;
        }
        Ok(())
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn context(&self) -> &SyntheticContext {
        &self.context
    }
    pub fn floor(&self) -> Floor {
        self.floor.clone()
    }
    pub(crate) fn append(&mut self, event: Value) -> Result<()> {
        self.append_after_floor(event, |_| Ok(()))
    }
    pub(crate) fn append_after_floor(&mut self, event: Value, notify: impl FnOnce(&State)->Result<()>) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(runtime)=self.capacity.clone() {
            let writer=self.context.writer().clone();
            return self.append_guarded_after_floor(event,|p|capacity::Write::prepare(&runtime,p,&writer),capacity::Write::complete,notify);
        }
        self.append_guarded_after_floor(event,|_|Ok(()),|()|Ok(()),notify)
    }
    /// Validated original event preparation precedes the first checkpoint or
    /// journal write. The guard remains held through the external floor and
    /// final WAL drain; any failure preserves uncertainty and closes this owner.
    #[cfg(test)]
    pub(crate) fn append_guarded<G>(&mut self,event:Value,
        prepare:impl FnOnce(&PendingAppend<'_>)->Result<G>,
        complete:impl FnOnce(G)->Result<()>)->Result<()> {
        self.append_guarded_after_floor(event,prepare,complete,|_|Ok(()))
    }
    pub(crate) fn append_guarded_after_floor<G>(&mut self,event:Value,
        prepare:impl FnOnce(&PendingAppend<'_>)->Result<G>, complete:impl FnOnce(G)->Result<()>,
        notify:impl FnOnce(&State)->Result<()>)->Result<()> {
        let seq = self.floor.sequence.checked_add(1).ok_or("bounds_exceeded")?;
        let mut next = self.state.clone();
        next.apply(seq, &event, &self.context)?;
        let payload = canonical(&event)?;
        next.journal.push((seq, std::sync::Arc::new(event.clone())));
        need(next.journal.len() <= MAX_ROWS as usize, "bounds_exceeded")?;
        self.persist_guarded(event, payload, next, prepare, complete, notify)
    }

    pub(crate) fn compact_history(&mut self, owners: &[Value], now: i64, fenced: bool) -> Result<()> {
        let seq = self.floor.sequence.checked_add(1).ok_or("bounds_exceeded")?;
        let remove = owners.iter().map(crate::recovery::owner_key)
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        // A refusal before preparation has no Attempt. Preserve the
        // no-permit fence itself, including through the first retirement.
        let mut requires_fenced = self.state.fenced_checkpoint || remove.iter().any(|key|
            self.state.prestarts.get(key).is_some_and(|proof| proof["request"]["permit_hex"].is_null()));
        for attempt in self.state.attempts.values() {
            if attempt.state == "destroyed" && attempt.receipt.is_none()
                && remove.contains(&crate::recovery::owner_key(&attempt.plan.value()["owner"])?) {
                requires_fenced = true;
                break;
            }
        }
        need(!requires_fenced || fenced, "retention_active")?;
        let payload = retention::prepare(&self.state, &remove, now, requires_fenced)?;
        let next = retention::restore(&payload, seq, &self.context, Some(&self.state),
            &mut std::collections::BTreeSet::new())?;
        let event = json!({"kind":"retention_checkpoint"});
        #[cfg(target_os = "linux")]
        if let Some(runtime) = self.capacity.clone() {
            let writer = self.context.writer().clone();
            return self.persist_guarded(event, payload, next,
                |pending| capacity::Write::prepare(&runtime,pending,&writer), capacity::Write::complete, |_|Ok(()));
        }
        self.persist_guarded(event, payload, next, |_| Ok(()), |()| Ok(()), |_|Ok(()))
    }

    pub(crate) fn result_bytes(&self, owner: &Value) -> Result<usize> {
        retention::result_bytes(&self.state, owner)
    }

    pub(crate) fn retention_due(&self, now: i64) -> bool {
        self.state.retired_nonces.values().any(|expires| *expires <= now)
    }

    fn persist_guarded<G>(&mut self,event:Value, payload:Vec<u8>, next:State,
        prepare:impl FnOnce(&PendingAppend<'_>)->Result<G>, complete:impl FnOnce(G)->Result<()>,
        notify:impl FnOnce(&State)->Result<()>)->Result<()> {
        need(!self.poisoned.get(), "quarantined")?;
        need(
            identity(&self.root, &self.context)? == self.identity,
            "quarantined_identity",
        )?;
        let seq = self
            .floor
            .sequence
            .checked_add(1)
            .ok_or("bounds_exceeded")?;
        need(seq <= MAX_SEQUENCE && next.sequence == seq, "bounds_exceeded")?;
        #[cfg(target_os = "linux")]
        self.admit_workload_event(&event)?;
        let hash = commit_hash(&self.floor.digest, seq, &payload);
        #[cfg(target_os = "linux")]
        self.check_workload_binding()?;
        let next_floor=Floor{sequence:seq,digest:hash.clone()};
        #[cfg(test)] test_write_boundary("book_prepare");
        let guard=match prepare(&PendingAppend{connection:&self.connection,before:&self.state,after:&next,event:&event,
            before_floor:&self.floor,after_floor:&next_floor,payload_bytes:payload.len()}) {
            Ok(guard)=>guard,Err(error)=>{
                if error=="capacity_prepare_uncertain" {self.poisoned.set(true);}
                return Err(error);
            }
        };
        self.poisoned.set(true);
        let result = (|| {
            self.checkpoint_unchecked()?;
            let tx = self
                .connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(err)?;
            if next.fenced_checkpoint && !self.state.fenced_checkpoint {
                // The predecessor checks user_version before it interprets the
                // journal or opens a writable handle. Publish both or neither.
                tx.pragma_update(None, "user_version", 2).map_err(err)?;
            }
            tx.execute(
                "INSERT INTO journal VALUES(?1,?2,?3,?4)",
                params![seq as i64, self.floor.digest, payload, hash],
            )
            .map_err(err)?;
            need(tx.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1 AND sequence=?3 AND digest=?4",params![seq as i64,hash,self.floor.sequence as i64,self.floor.digest]).map_err(err)?==1,"quarantined_history")?;
            #[cfg(test)] test_write_boundary("sqlite_commit");
            tx.commit().map_err(err)
        })();
        if let Err(e) = result {
            self.poisoned.set(true);
            if proven_corruption(&e) {quarantine(&self.root);}
            return Err(e);
        }
        #[cfg(target_os = "linux")]
        let before_floor = self.floor.clone();
        self.state = next;
        self.floor = next_floor;
        #[cfg(target_os = "linux")]
        if let Some(path) = &self.production_floor
            && let Err(error) = checkpoint::prepare_floor(path,&before_floor,&self.floor,&self.floor.digest,
                &mut ||self.check_workload_binding(),true)
        {
            self.poisoned.set(true);
            if proven_corruption(&error) {quarantine(&self.root);}
            return Err(error);
        }
        // The original transition is durable. Containment may proceed while
        // WAL drain and the exact Book acknowledgement are still outstanding.
        let notification = notify(&self.state);
        if event["kind"] == "retention_checkpoint" {
            self.reclaim_checkpoint()?;
        }
        #[cfg(all(test,target_os="linux"))]
        if matches!(event["kind"].as_str(), Some("m06_fence" | "principal_exclusion"))
            && let Some(output)=std::env::var_os("CLIMAX_INSPECTION_CRASH_OUTPUT") {
            // The owned inspection fixture needs a real committed WAL. Cut
            // after the event/floor, before its final drain; no clean Drop.
            fs::write(output,canonical(&json!({"context":self.context.value(),"floor":self.floor.value()}))?).map_err(err)?;
            std::process::exit(86);
        }
        if let Err(error)=self.checkpoint_unchecked() {
            if proven_corruption(&error) {quarantine(&self.root);}
            return Err(error);
        }
        // A lost capacity acknowledgement is storage uncertainty, not evidence
        // that the authenticated native journal is corrupt. Retain it for replay.
        complete(guard)?;
        self.poisoned.set(false);
        notification
    }
    /// Deterministic synthetic fault: real SQLITE_FULL without filling a host disk.
    pub(crate) fn synthetic_full(&self) -> Result<()> {
        let pages: i64 = self
            .connection
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(err)?;
        self.connection
            .pragma_update(None, "max_page_count", pages)
            .map_err(err)
    }
    pub fn checkpoint(&self) -> Result<()> {
        need(!self.poisoned.get(), "quarantined")?;
        #[cfg(target_os = "linux")]
        {self.capacity_checkpoint()}
        #[cfg(not(target_os = "linux"))]
        {self.checkpoint_unchecked()}
    }
    fn reclaim_checkpoint(&self) -> Result<()> {
        // Retain both the old chain and successor until the independent floor
        // has been published. Synthetic fixtures supply that floor on reopen.
        #[cfg(target_os = "linux")]
        if let Some(path) = &self.production_floor {
            need(Floor::decode(&climax_ipc::production::load(path)?)? == self.floor,
                "checkpoint_floor_changed")?;
        } else { return Ok(()); }
        #[cfg(not(target_os = "linux"))]
        if self.production_floor.is_none() { return Ok(()); }
        let start = i64::try_from(self.state.checkpoint_sequence).map_err(err)?;
        need(start > 0, "checkpoint_floor_changed")?;
        self.checkpoint_unchecked()?;
        self.connection.execute("DELETE FROM journal WHERE sequence<?1", [start]).map_err(err)?;
        self.vacuum_slice()
    }
    fn vacuum_slice(&self) -> Result<()> {
        // SQLite returns a row per reclaimed page. Step through the complete
        // bounded slice before draining the WAL.
        let mut statement = self.connection.prepare("PRAGMA incremental_vacuum(256)").map_err(err)?;
        let mut pages = statement.query([]).map_err(err)?;
        while pages.next().map_err(err)?.is_some() {}
        drop(pages);
        drop(statement);
        self.checkpoint_unchecked()
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn reclaim_due(&self) -> Result<bool> {
        need(!self.poisoned.get(), "quarantined")?;
        if self.production_floor.is_none() || self.state.checkpoint_sequence == 0 { return Ok(false); }
        let free = self.connection.query_row("PRAGMA freelist_count", [], |row| row.get::<_,i64>(0)).map_err(err)?;
        if free == 0 { return Ok(false); }
        let vacuum = self.connection.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_,i64>(0)).map_err(err)?;
        Ok(vacuum == 2)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn reclaim_free_pages(&self) -> Result<()> {
        if !self.reclaim_due()? { return Ok(()); }
        let path = self.production_floor.as_ref().ok_or("checkpoint_floor_changed")?;
        self.capacity_maintenance("reclaim checkpoint pages", || {
            need(Floor::decode(&climax_ipc::production::load(path)?)? == self.floor,
                "checkpoint_floor_changed")?;
            self.vacuum_slice()
        })
    }
    #[cfg(all(test,target_os="linux"))]
    pub(crate) fn acknowledge_retention_fixture(&mut self, path: PathBuf, floor: &Floor) -> Result<()> {
        need(!self.context.production() && floor==&self.floor,"checkpoint_floor_changed")?;
        climax_ipc::production::save(&path,&floor.value(),true)?;
        self.production_floor=Some(path);
        if self.state.checkpoint_sequence != 0 { self.reclaim_checkpoint()?; }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn retained_sql_rows(&self) -> Result<i64> {
        self.connection.query_row("SELECT count(*) FROM journal",[],|row|row.get(0)).map_err(err)
    }
    fn checkpoint_unchecked(&self)->Result<()> {
        let s: (i64, i64, i64) = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(err)?;
        need(s.0 == 0 && s.1 == s.2, "checkpoint_busy")?;
        pin(&self.root.join("physical.sqlite3"),false)?;
        let wal=self.root.join("physical.sqlite3-wal");
        pin(&wal,false)?;
        need(fs::metadata(wal).map_err(err)?.len()==0,"checkpoint_incomplete")
    }
}
fn validate_source(root: &Path, context: &SyntheticContext) -> Result<()> {
        check_root(Path::new(context.root()))?;
        check_root(root)?;
        need(
            root.parent() == Some(Path::new(context.root())),
            "unsafe_synthetic_path",
        )?;
        pin(&root.join("FORMAT"), false)?;
        need(
            fs::read(root.join("FORMAT")).map_err(source_error)?
                == if context.production() {
                    PRODUCTION
                } else {
                    MARKER
                },
            "not_m05_synthetic",
        )?;
        need(!root.join("QUARANTINE").exists(), "quarantined")?;
        for entry in fs::read_dir(root).map_err(source_error)? {
            let entry = entry.map_err(source_error)?;
            need(["FORMAT", "writer.lock", "physical.sqlite3", "physical.sqlite3-wal", "physical.sqlite3-shm"]
                .iter().any(|name| entry.file_name() == *name), "quarantined_files")?;
            pin(&entry.path(), false)?;
        }
        Ok(())
}

fn replay(c: &Connection, root: &Path, context: &SyntheticContext, minimum: &Floor,
    readers: &[&str]) -> Result<(Value, State, Floor, std::collections::BTreeSet<String>)> {
    let id = identity(root, &context)?;
    let version = check_schema(c)?;
    need(version == 1 || readers.contains(&retention::FENCED_CAPABILITY), "incompatible_reader")?;
    need(
        c.query_row(
            "SELECT length(image) FROM identity WHERE singleton=1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(replay_error)?
            <= 1048576,
        "bounds_exceeded",
    )?;
    need(
        c.query_row(
            "SELECT count(*) FROM journal WHERE length(payload)>?1",
            [retention::MAX_IMAGE as i64],
            |r| r.get::<_, i64>(0),
        )
        .map_err(replay_error)?
            == 0,
        "bounds_exceeded",
    )?;
    let bytes: Vec<u8> = c
        .query_row("SELECT image FROM identity WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .map_err(replay_error)?;
    need(bytes == canonical(&id)?, "quarantined_identity")?;
    let mut floor = Floor {
        sequence: 0,
        digest: raw_digest(&bytes),
    };
    let start: Option<i64> = c.query_row(
        "SELECT max(sequence) FROM journal WHERE sequence<=?1 AND substr(payload,1,?2) IN (?3,?4)",
        params![i64::try_from(minimum.sequence).map_err(err)?,retention::PREFIX.len() as i64,retention::PREFIX,retention::FENCED_PREFIX],
        |r| r.get(0),
    ).map_err(replay_error)?;
    let mut seen = start.is_none() && minimum == &floor;
    let mut state = State::default();
    let mut required = std::collections::BTreeSet::from([
        "supervisor.physical-journal/1".to_owned()]);
    if context.durable_value().get("workload").is_some() {
        required.insert("supervisor.separated-workload/2".to_owned());
    }
    let mut events = Vec::new();
    let mut query = c
        .prepare("SELECT sequence,previous,payload,digest FROM journal WHERE sequence>=?1 ORDER BY sequence")
        .map_err(replay_error)?;
    let mut rows = query.query([start.unwrap_or(0)]).map_err(replay_error)?;
    while let Some(r) = rows.next().map_err(replay_error)? {
        let seq = u64::try_from(r.get::<_, i64>(0).map_err(replay_error)?).map_err(|_| "quarantined_history")?;
        let prev: String = r.get(1).map_err(replay_error)?;
        let payload: Vec<u8> = r.get(2).map_err(replay_error)?;
        let h: String = r.get(3).map_err(replay_error)?;
        let anchor = events.is_empty() && start == Some(seq as i64);
        need(
            seq <= MAX_SEQUENCE && (anchor || (seq == floor.sequence + 1 && prev == floor.digest))
                && h == commit_hash(&prev, seq, &payload),
            "quarantined_history",
        )?;
        if payload.starts_with(retention::PREFIX) || payload.starts_with(retention::FENCED_PREFIX) {
            if payload.starts_with(retention::FENCED_PREFIX) { required.insert(retention::FENCED_CAPABILITY.into()); }
            required.insert(retention::CAPABILITY.into());
        } else {
            let value = parse(&payload).map_err(|_| "quarantined_history")?;
            need(canonical(&value)? == payload, "quarantined_history")?;
            required.extend(crate::model::event_capabilities(&value).map_err(|_| "quarantined_history")?);
        }
        events.push((seq, payload, anchor));
        need(events.len() <= MAX_ROWS as usize + 2, "bounds_exceeded")?;
        floor = Floor {
            sequence: seq,
            digest: h,
        };
        seen |= minimum == &floor;
    }
    let high: (i64, String) = c
        .query_row(
            "SELECT sequence,digest FROM high_water WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(replay_error)?;
    need(
        seen && high == (floor.sequence as i64, floor.digest.clone()),
        "quarantined_stale_history",
    )?;
    drop(rows);
    drop(query);
    // Structural integrity and the complete hash/floor chain are
    // checked before classifying unsupported semantics. Unknown events
    // cannot be semantically blessed by a reader that does not know them.
    need(required.iter().all(|v| crate::model::READER_CAPABILITIES.contains(&v.as_str())),
        "incompatible_reader")?;
    for (seq, raw, anchor) in events {
        if raw.starts_with(retention::PREFIX) || raw.starts_with(retention::FENCED_PREFIX) {
            state = retention::restore(&raw, seq, context, (!anchor).then_some(&state), &mut required)?;
        } else {
            let value = parse(&raw).map_err(|_| "quarantined_history")?;
            state.apply(seq, &value, context).map_err(|error|
                if error == "unsupported_version" { error } else { "quarantined_history".into() })?;
            state.journal.push((seq, std::sync::Arc::new(value)));
        }
    }
    need(required.iter().all(|v| readers.contains(&v.as_str())), "incompatible_reader")?;
    need((version == 2) == state.fenced_checkpoint, "incompatible_reader")?;
    Ok((id, state, floor, required))
}

#[cfg(target_os = "linux")]
fn inspect_replay(source: &climax_ipc::production::ReadSnapshot, root: &Path,
    context: &SyntheticContext, minimum: &Floor, readers: &[&str])
    -> Result<(Value, State, Floor, std::collections::BTreeSet<String>)> {
    let c = Connection::open_with_flags(source.database(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(replay_error)?;
    need(rusqlite::version() == "3.53.4", "unqualified_sqlite")?;
    let qualified = parse(include_bytes!("../../../tools/climax/sqlite.json"))?;
    need(c.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0)).map_err(replay_error)?
        == qualified["source_id"], "unqualified_sqlite")?;
    c.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(replay_error)?;
    replay(&c, root, context, minimum, readers)
}

fn quarantine(root: &Path) {
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("QUARANTINE"))
    {
        let _ = f.write_all(b"M05 physical evidence requires reconciliation; no admission\n");
        let _ = f.sync_all();
        if let Ok(dir) = File::open(root) {
            let _ = dir.sync_all();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod deployment_replay_tests {
    use super::*;
    use crate::model::deployment_tests::Fixture;
    impl ReceiptStore {
        pub(crate) fn record_fenced_checkpoint_fixture(mut self, owner: &Value) -> Floor {
            let removed = [crate::recovery::owner_key(owner).unwrap()].into_iter().collect();
            let payload = retention::prepare(&self.state, &removed, 1600, true).unwrap();
            let seq = self.floor.sequence + 1;
            let hash = commit_hash(&self.floor.digest, seq, &payload);
            let tx = self.connection.transaction().unwrap();
            tx.pragma_update(None, "user_version", 2).unwrap();
            tx.execute("INSERT INTO journal VALUES(?1,?2,?3,?4)",
                params![seq as i64, self.floor.digest, payload, hash]).unwrap();
            tx.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1",
                params![seq as i64, hash]).unwrap();
            tx.commit().unwrap();
            self.checkpoint().unwrap();
            Floor { sequence: seq, digest: hash }
        }

        pub(crate) fn record_history_fixture(mut store: Self, events: &[Value]) -> Floor {
            // Test-only recorded-history construction uses the production event
            // validator and journal commitment. It is not a privileged launch or a
            // public append bypass, and contains no fabricated live helper binding.
            let mut previous=store.floor.digest.clone();
            let tx=store.connection.transaction().unwrap();
            for (i,event) in events.iter().enumerate() {
                let sequence=(i+1) as u64;let payload=canonical(event).unwrap();
                let hash=commit_hash(&previous,sequence,&payload);
                tx.execute("INSERT INTO journal VALUES(?1,?2,?3,?4)",params![sequence as i64,previous,payload,hash]).unwrap();
                previous=hash;
            }
            tx.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1",params![events.len() as i64,previous]).unwrap();
            tx.commit().unwrap();store.checkpoint().unwrap();drop(store);
            Floor{sequence:events.len() as u64,digest:previous}
        }
    }
    #[test]
    fn vacuum_slice_reclaims_multiple_pages_and_truncates_wal() {
        let base = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private test root"));
        let root = base.join(format!("reclaim-pages-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let fixture = Fixture::new("reclaim-pages").at_root(&root);
        let mut store = ReceiptStore::create_historical_fixture(&root.join("receipts"), fixture.ctx).unwrap();
        store.connection.execute_batch(
            "CREATE TABLE vacuum_padding(bytes BLOB); INSERT INTO vacuum_padding VALUES(zeroblob(3145728)); DROP TABLE vacuum_padding;"
        ).unwrap();
        store.checkpoint_unchecked().unwrap();
        assert!(!store.reclaim_due().unwrap());
        store.production_floor = Some(root.join("missing-floor"));
        assert!(!store.reclaim_due().unwrap());
        store.state.checkpoint_sequence = 1; // synthetic checkpoint for the read-only work probe
        assert!(store.reclaim_due().unwrap());
        assert!(store.reclaim_free_pages().is_err(), "a missing floor still fences vacuum");
        let free = || store.connection.query_row("PRAGMA freelist_count", [], |row| row.get::<_,i64>(0)).unwrap();
        let before = free();
        let database = root.join("receipts/physical.sqlite3");
        let original = fs::metadata(&database).unwrap().len();
        assert!(before > 512);
        assert_eq!(store.connection.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_,i64>(0)).unwrap(), 2);
        store.vacuum_slice().unwrap();
        assert_eq!(free(), before - 256);
        assert!(fs::metadata(&database).unwrap().len() < original);
        for _ in 0..3 {
            store.vacuum_slice().unwrap();
        }
        assert_eq!(free(), 0);
        assert!(!store.reclaim_due().unwrap());
        assert_eq!(fs::metadata(root.join("receipts/physical.sqlite3-wal")).unwrap().len(), 0);
        assert_eq!(store.floor().sequence, 0);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn actual_sqlite_replay_needs_recorded_measurements_but_not_historical_helper_files() {
        let base=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private test root"));
        let root=base.join(format!("deployment-history-{}",std::process::id()));
        fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
        let old=Fixture::new("recorded-operation").at_root(&root);
        let stable=old.ctx.durable_value();let mut events=vec![];let mut state=State::default();
        old.complete(&mut state,&mut events);
        let source_receipt=state.attempt(&old.key()).unwrap().receipt.clone();
        let store=ReceiptStore::create_historical_fixture(&root.join("receipts"),old.ctx.clone()).unwrap();
        let minimum=ReceiptStore::record_history_fixture(store, &events);
        let mut current=Fixture::new("next-operation").at_root(&root);
        current.policy["release_sha256"]=json!("5".repeat(64));current.policy["launcher_sha256"]=json!("6".repeat(64));
        current.policy["supervisors"][0]["image_sha256"]=json!("7".repeat(64));
        assert_eq!(current.ctx.durable_value(),stable);
        let mut reopened=ReceiptStore::open(&root.join("receipts"),current.ctx.clone(),&minimum).unwrap();
        assert_eq!(reopened.floor(),minimum);assert_eq!(reopened.state().attempt(&old.key()).unwrap().receipt,source_receipt);
        assert_eq!(reopened.append(current.prepare()).unwrap_err(),"workload_deployment_required");
        assert_eq!(reopened.floor(),minimum);assert!(!root.join("receipts/QUARANTINE").exists());
        drop(reopened);fs::remove_dir_all(root).unwrap();
    }
}
