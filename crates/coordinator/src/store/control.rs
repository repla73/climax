//! Selected production ControlAuthority format of the coordinator-owned database.
//! Reuses the M12 local path/lease/SQLite/history primitives. A root has exactly
//! one FORMAT and coordinator.sqlite3; legacy and native writers cannot coexist.
use super::{connect as native_connect, lease};
use crate::control::{
    model::{SCHEMA, State},
    *,
};
use climax_contracts::canonical::{canonical, committed};
use climax_host_channel::{Result, Signed, SigningKey, encode, hash, require};
use rusqlite::{Connection, Transaction, params};
use climax_ipc::production::WriterAdmission;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

#[path = "control_genesis.rs"]
mod genesis;

const FORMAT: &[u8] = b"climax.coordinator.control-authority/2\n";
const BACKUP: &[u8] = b"climax.coordinator.control-backup/2\n";
const DOMAIN: &str = "climax.control-history/2";
const FLOOR_DOMAIN: &str = "climax.control-floor/2";
const RESTORE_DOMAIN: &str = "climax.control-restore-intent/1";
const RESTORE_CAPABILITY: &str = "authority-restore-intent/1";
pub(crate) const REDUCTION_CAPABILITY: &str = "authority.funded-revocation/1";
pub(crate) const ARCHIVE_CAPABILITY: &str = "authority.management-archive/1";
const ARCHIVE_SCHEMA: &str = "climax.control-management-checkpoint/1";
const APPLICATION: i64 = 0x434d3132;
const SQL:&str="CREATE TABLE identity(binding TEXT NOT NULL, authority TEXT NOT NULL) STRICT;
CREATE TABLE history(sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL, image BLOB NOT NULL, signature BLOB NOT NULL) STRICT;
CREATE TABLE principals(id TEXT PRIMARY KEY, lifecycle TEXT NOT NULL) STRICT;
CREATE TABLE accounts(issuer TEXT NOT NULL, subject TEXT NOT NULL, link TEXT NOT NULL UNIQUE, principal TEXT NOT NULL REFERENCES principals(id), PRIMARY KEY(issuer,subject)) STRICT;
CREATE TABLE management(actor TEXT NOT NULL, request TEXT NOT NULL, digest TEXT NOT NULL, result BLOB NOT NULL, PRIMARY KEY(actor,request)) STRICT;
CREATE TABLE outbox(revision INTEGER NOT NULL, host TEXT NOT NULL, digest TEXT NOT NULL, publication BLOB NOT NULL, PRIMARY KEY(revision,host)) STRICT;";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControlFloor {
    pub sequence: u64,
    pub digest: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Marker {
    schema: String,
    authority: String,
    public_key: Vec<u8>,
    database_binding: String,
    protection_binding: String,
    local_uid: u32,
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ProtectedFloor {
    marker: Marker,
    floor: ControlFloor,
    initialized: bool,
    authority_generation: u64,
    recovery_verifier: String,
    recovery_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reduction: Option<PendingReduction>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct PendingReduction {
    successor: ControlFloor,
    length: u64,
    sha256: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct RestoreIntent {
    schema: String,
    source: Marker,
    floor: ControlFloor,
    destination_binding: String,
    backup_binding: String,
    backup_sha256: String,
    recovery_generation: u64,
    authority_generation: u64,
}
// Per-owner work observations are deliberately absent from production builds
// and serialized images. A test takes immutable snapshots; there is no reset.
#[cfg(test)]
#[derive(Default)]
struct StoreObservations {
    db_commits: std::cell::Cell<u64>,
    floor_publications: std::cell::Cell<u64>,
    image_bytes: std::cell::Cell<u64>,
    full_fences: std::cell::Cell<u64>,
    readonly_fences: std::cell::Cell<u64>,
    readonly_floor_verifications: std::cell::Cell<u64>,
    wal_peak_bytes: std::cell::Cell<u64>,
    wal_checkpoints: std::cell::Cell<u64>,
    wal_checkpoint_ns: std::cell::Cell<u128>,
}
#[cfg(test)]
impl StoreObservations {
    fn committed(&self, image_bytes: usize) {
        self.db_commits.set(self.db_commits.get().checked_add(1).expect("test commit counter overflow"));
        let image_bytes = u64::try_from(image_bytes).expect("test image length overflow");
        self.image_bytes.set(self.image_bytes.get().checked_add(image_bytes).expect("test image counter overflow"));
    }
    fn published_floor(&self) {
        self.floor_publications.set(self.floor_publications.get().checked_add(1).expect("test floor counter overflow"));
    }
}
pub(crate) struct ControlStore {
    conn: Connection,
    lease: File,
    protection_lease: File,
    path: PathBuf,
    protection: PathBuf,
    marker: Marker,
    pub state: State,
    floor: ControlFloor,
    poisoned: bool,
    reduction: Option<PendingReduction>,
    database_inode: u64,
    admission: Option<WriterAdmission>,
    restore_intent: Option<RestoreIntent>,
    retained_capabilities: BTreeSet<&'static str>,
    pub(crate) lineage: Option<crate::control::continuity_index::LineageIndex>,
    pub(crate) configuration_observations: crate::control::configuration_observation::ObservationIndex,
    // Reuse only the signature verification of exactly equal freshly read
    // protected bytes. Custody and floor/owner predicates are checked each call.
    observed_floor: std::cell::RefCell<Option<(Vec<u8>, ProtectedFloor)>>,
    observation_coverage: std::cell::Cell<Option<std::time::Instant>>,
    observation_process: u32,
    #[cfg(test)]
    observations: StoreObservations,
}
/// Read-only native authority evidence; the shared source snapshot and protected
/// floor lease are retained until the caller finishes its check handshake.
pub struct ControlInspection {
    source: climax_ipc::production::ReadSnapshot,
    protection: PathBuf,
    protection_lease: File,
    marker: Marker,
    installation_bytes: Vec<u8>,
    floor_bytes: Vec<u8>,
    protection_pin: Value,
    report: Value,
}
impl ControlInspection {
    pub fn report(&self) -> &Value { &self.report }
    pub fn check(&self) -> Result<()> {
        self.source.check().map_err(inspection_error)?;
        require(protection_pin(&self.protection)?==self.protection_pin
            && binding(&self.protection)? == self.marker.protection_binding
            && io(fs::read(self.protection.join("INSTALLATION")))? == self.installation_bytes
            && io(fs::read(self.protection.join("FLOOR")))? == self.floor_bytes, "snapshot_inconclusive")?;
        let held = io(self.protection_lease.metadata())?;
        let disk = io(fs::symlink_metadata(self.protection.join("writer.lock")))?;
        require(held.ino() == disk.ino() && held.dev() == disk.dev() && held.nlink() == 1,
            "snapshot_inconclusive")
    }
}
/// Nonsecret configuration selection facts from the already verified held
/// image. Runtime acknowledgements and the wider control revision do not alter
/// the canonical desired-document commitment.
fn inspection_configuration(state: &State) -> Result<Value> {
    match &state.configuration {
        None => Ok(Value::Null),
        Some(configuration) => Ok(json!({
            "desired_revision": configuration.desired_revision,
            "desired_sha256": hash(&canonical(&serde_json::to_value(&configuration.desired)
                .map_err(|_| "recovery_required")?)?),
        })),
    }
}
fn inspection_error(error: String) -> &'static str {
    match error.as_str() {
        "snapshot_resource_exhausted" => "snapshot_resource_exhausted",
        "incompatible_reader" => "incompatible_reader",
        _ => "snapshot_inconclusive",
    }
}
// Native control-store access has no quarantine side effect. Keep resource and
// access uncertainty distinct from authenticated history/structure failures.
fn io<T>(value:std::io::Result<T>) -> Result<T> {
    value.map_err(|error| {
        let code=error.raw_os_error();
        if [rustix::io::Errno::MFILE,rustix::io::Errno::NFILE,rustix::io::Errno::NOMEM,
            rustix::io::Errno::NOSPC,rustix::io::Errno::DQUOT].iter().any(|value|Some(value.raw_os_error())==code) {
            "snapshot_resource_exhausted"
        } else {"snapshot_inconclusive"}
    })
}
fn regular(path:&Path)->Result<()> {
    let m=io(fs::symlink_metadata(path))?;
    require(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1,"recovery_required")
}
fn binding(path:&Path)->Result<String> {
    let m=io(fs::symlink_metadata(path))?;
    require(m.is_dir() && !m.file_type().is_symlink() && path.is_absolute()
        && io(fs::canonicalize(path))?==path && m.mode()&0o077==0,"recovery_required")?;
    Ok(format!("{}:{}:{}",path.display(),m.dev(),m.ino()))
}
fn connect(path:&Path,create:bool)->Result<Connection> {
    let c=native_connect(path,create).map_err(|error|if error=="quarantined" {"snapshot_inconclusive"} else {error})?;
    // Keep a transaction's dirty pages in its page cache until commit. Together
    // with an exclusive drain before/after each commit, a prior WAL cannot grow
    // across successive signed images. This is physical maintenance only: the
    // authenticated history pruning rule below remains unchanged.
    sql(c.execute_batch("PRAGMA cache_spill=OFF; PRAGMA mmap_size=0"))?;
    for (pragma,expected) in [("PRAGMA cache_spill",0),("PRAGMA wal_autocheckpoint",0)] {
        require(sql(c.query_row(pragma,[],|r|r.get::<_,i64>(0)))?==expected,"unsupported_sqlite")?;
    }
    Ok(c)
}
fn sql<T>(value:rusqlite::Result<T>)->Result<T> {inspection_sql(value)}
fn inspection_sql<T>(value:rusqlite::Result<T>) -> Result<T> {
    value.map_err(|error| match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)=>"recovery_required",
        Some(rusqlite::ErrorCode::OutOfMemory | rusqlite::ErrorCode::DiskFull)=>"snapshot_resource_exhausted",
        _=>"snapshot_inconclusive",
    })
}
fn protection_pin(path:&Path)->Result<Value> {
    let mut pins=serde_json::Map::new();
    for name in ["","writer.lock","INSTALLATION","FLOOR"] {
        let file=if name.is_empty(){path.to_path_buf()}else{path.join(name)};
        let m=io(fs::symlink_metadata(&file))?;
        require(!m.file_type().is_symlink() && m.uid()==rustix::process::geteuid().as_raw()
            && m.mode()&0o077==0 && (if name.is_empty(){m.is_dir()}else{m.is_file() && m.nlink()==1}),"recovery_required")?;
        pins.insert(name.into(),json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode(),
            "links":m.nlink(),"length":m.len(),"mtime":[m.mtime(),m.mtime_nsec()],"ctime":[m.ctime(),m.ctime_nsec()]}));
    }
    Ok(Value::Object(pins))
}
fn shared_protection_lease(path: &Path) -> Result<File> {
    private_file(&path.join("writer.lock"))?;
    let lock = io(OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path.join("writer.lock")))?;
    lock.try_lock_shared().map_err(|_| "snapshot_inconclusive")?;
    Ok(lock)
}
fn restore_intent(path: &Path, marker: &Marker, floor: &ControlFloor) -> Result<Option<RestoreIntent>> {
    match fs::symlink_metadata(path.join("RESTORE-INTENT")) {
        Err(error) if error.kind()==std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return io::<()>(Err(error)).map(|_|None),
        Ok(_) => {},
    }
    let intent:RestoreIntent=read::<Signed>(&path.join("RESTORE-INTENT"))?.verify(RESTORE_DOMAIN,&marker.public_key)?;
    require(intent.schema=="climax.authority-restore-intent/1" && same_installation(&intent.source,marker)
        && intent.destination_binding==binding(path)? && floor.sequence>=intent.floor.sequence
        && (floor.sequence!=intent.floor.sequence || floor.digest==intent.floor.digest),"restore_intent_invalid")?;
    Ok(Some(intent))
}
/// Recreate only a destination reserved by this exact signed restoration intent.
/// Unknown files, hardlinks, symlinks or another inode never authorize cleanup.
fn restore_stage(path:&Path,intent:&RestoreIntent,key:&SigningKey)->Result<File> {
    require(binding(path)?==intent.destination_binding,"restore_staging_changed")?;
    let held:RestoreIntent=read::<Signed>(&path.join("RESTORE-INTENT"))?.verify(RESTORE_DOMAIN,&key.public_key())?;
    require(held==*intent,"restore_staging_changed")?;
    let allowed=["RESTORE-INTENT","FORMAT","writer.lock","coordinator.sqlite3","coordinator.sqlite3-wal","coordinator.sqlite3-shm","coordinator.sqlite3-journal"];
    let mut remove=Vec::new();
    for entry in io(fs::read_dir(path))? {
        let entry=io(entry)?;let name=entry.file_name().into_string().map_err(|_|"restore_staging_changed")?;
        require(allowed.contains(&name.as_str()),"restore_staging_changed")?;
        regular(&entry.path()).map_err(|_|"restore_staging_changed")?;
        let meta=io(entry.metadata())?;
        require(meta.uid()==rustix::process::geteuid().as_raw() && meta.mode()&0o022==0,"restore_staging_changed")?;
        if !["RESTORE-INTENT","writer.lock"].contains(&name.as_str()) {remove.push(entry.path());}
    }
    let lock=lease(path,!path.join("writer.lock").exists())?;
    // Acquire the existing staging lease before touching any previously written
    // bytes, retaining its inode across retries and all subsequent copy work.
    require(binding(path)?==intent.destination_binding,"restore_staging_changed")?;
    for file in remove {io(fs::remove_file(file))?;}
    io(File::open(path))?.sync_all().map_err(|_|"recovery_required")?;
    Ok(lock)
}
fn activation_owner(marker: &Marker) -> Value {
    json!({"schema":"climax.authority-activation-owner/1", "authority":marker.authority,
        "public_key":marker.public_key, "database_binding":marker.database_binding,
        "protection_binding":marker.protection_binding, "local_uid":marker.local_uid})
}
fn protected_identity(path: &Path, protection: &Path, key: &SigningKey) -> Result<ProtectedFloor> {
    let floor = read_control_floor(path, protection, key)?;
    require(floor.reduction.is_none(), "revocation_recovery_required")?;
    Ok(floor)
}
fn read_control_floor(path: &Path, protection: &Path, key: &SigningKey) -> Result<ProtectedFloor> {
    local_filesystem(path)?; local_filesystem(protection)?;
    let database_binding = binding(path)?;
    let protection_binding = binding(protection)?;
    let anchor: Marker = read(&protection.join("INSTALLATION"))?;
    require(anchor.schema==SCHEMA,"incompatible_reader")?;
    require(anchor.public_key == key.public_key()
        && anchor.protection_binding == protection_binding, "recovery_required")?;
    let protected: ProtectedFloor = read::<Signed>(&protection.join("FLOOR"))?
        .verify(FLOOR_DOMAIN, &anchor.public_key)?;
    require(same_installation(&protected.marker, &anchor)
        && protected.marker.database_binding == database_binding, "recovery_required")?;
    Ok(protected)
}
fn activation_error(error: String) -> &'static str {
    match error.as_str() {
        "recovery_only" => "recovery_only",
        "activation_capability" => "activation_capability",
        "activation_read_capability" => "activation_read_capability",
        "activation_recovery" => "activation_recovery",
        "activation_owner" => "activation_owner",
        "activation_floor" => "activation_floor",
        "activation_changed" => "activation_changed",
        "incompatible_reader" => "incompatible_reader",
        _ => "activation_invalid",
    }
}
fn activation_floor(admission: &WriterAdmission, floor: &ControlFloor) -> Result<()> {
    let anchor: ControlFloor = serde_json::from_value(admission.floor().clone()).map_err(|_| "activation_floor")?;
    require(floor.sequence >= anchor.sequence && (floor.sequence != anchor.sequence || floor.digest == anchor.digest), "activation_floor")
}
/// The only production implementation delegates to custody/manifest-bound IPC
/// admission. This narrow interface also permits pure, in-memory unit tests.
trait CapabilityAdmission {
    fn read(&self, capability: &str) -> Result<()>;
    fn write(&self, capability: &str) -> Result<()>;
    fn recovery(&self, verb: &str) -> Result<()>;
}
impl CapabilityAdmission for WriterAdmission {
    fn read(&self, capability: &str) -> Result<()> { self.require_read(capability).map_err(activation_error) }
    fn write(&self, capability: &str) -> Result<()> { self.require_write(capability).map_err(activation_error) }
    fn recovery(&self, verb: &str) -> Result<()> { self.require_recovery(verb).map_err(activation_error) }
}
fn required_capabilities(state: &State) -> std::collections::BTreeSet<&'static str> {
    let mut caps = std::collections::BTreeSet::new();
    if state.session_continuity_version == Some(3) { caps.insert("session-continuity/3"); }
    else if state.session_continuity_version == Some(2) { caps.insert("session-continuity/2"); }
    else if state.session_continuity_revision.is_some() { caps.insert("session-continuity/1"); }
    let uses_files = climax_contracts::native::has_file_actions;
    if state.access.values().any(uses_files)
        || state.groups.values().any(|g| g.definition.access.values().any(uses_files))
        || state.profiles.values().any(|p| uses_files(&p.contract))
        || state.sessions.values().any(|s| crate::control::FILE_ACTIONS.iter().any(|a| s.ceiling.contains(*a))) {
        caps.insert("managed-files/1");
    }
    if !state.groups.is_empty() { caps.insert("permission-group/1"); }
    if state.active_access_count() > crate::control::model::MAX_RECORDS { caps.insert("authority.access-projection/2"); }
    if state.configuration.as_ref().is_some_and(|c| c.desired.schema == "climax.configuration/3") { caps.insert("configuration/3"); }
    let provider = |id: &str| state.local_admissions.get(id).is_some_and(|a|
        a.request.owner_connection.as_ref().is_some_and(|c| c.schema == "climax.owner-connection/4"));
    if state.local_admissions.keys().any(|id| provider(id)) { caps.insert("owner-connection/4"); }
    if state.sessions.values().any(|s| (s.schema == "climax.application-session/2" && s.provider_expires_ms.is_some()) || s.local_admission.as_deref().is_some_and(provider)) {
        caps.insert("provider-verified-local-session/1");
    }
    caps
}
// These are format facts about authenticated persisted images, not a fresh
// interpretation of their policy or workflow under newer management rules.
fn image_capabilities(state: &State) -> Result<BTreeSet<&'static str>> {
    let mut caps = required_capabilities(state);
    caps.insert("control-authority/2");
    if let Some(configuration)=&state.configuration {
        match configuration.desired.schema.as_str() {
            "climax.configuration/3"=>{},
            _=>return Err("incompatible_reader"),
        }
    }
    for session in state.sessions.values() {
        require(["climax.application-session/1","climax.application-session/2"].contains(&session.schema.as_str()),"incompatible_reader")?;
    }
    for admission in state.local_admissions.values() {
        if let Some(c) = &admission.request.owner_connection {
            caps.insert(match c.schema.as_str() {
                "climax.owner-connection/1" => "owner-connection/1",
                "climax.owner-connection/2" => "owner-connection/2",
                "climax.owner-connection/3" => "owner-connection/3",
                "climax.owner-connection/4" => "owner-connection/4",
                _ => return Err("incompatible_reader"),
            });
        }
    }
    Ok(caps)
}
fn needs_activation(caps: &BTreeSet<&str>) -> bool {
    ["managed-files/1", "configuration/3", "owner-connection/4", "provider-verified-local-session/1", "permission-group/1", "authority.access-projection/2", "session-continuity/1", "session-continuity/2", "session-continuity/3", RESTORE_CAPABILITY, ARCHIVE_CAPABILITY]
        .iter().any(|cap| caps.contains(cap))
}
fn authorize_retained(caps: &BTreeSet<&str>, admission: Option<&dyn CapabilityAdmission>) -> Result<()> {
    if let Some(admission) = admission {
        for cap in caps { admission.read(cap)?; }
        Ok(())
    } else { require(!needs_activation(caps), "activation_required") }
}
fn recovery_preserves_formats(old: &State, candidate: &State) -> Result<()> {
    require(candidate.session_continuity_revision == old.session_continuity_revision
        && candidate.session_continuity_version == old.session_continuity_version,
        "recovery_capability_expansion")?;
    require(candidate.recovery_open && candidate.installation.maintenance && candidate.installation.issuer_fenced
        && candidate.recovery_generation == old.recovery_generation.checked_add(1).ok_or("counter_exhausted")?
        && candidate.configuration == old.configuration && candidate.local_admissions == old.local_admissions
        && candidate.groups == old.groups
        && candidate.sessions.len() == old.sessions.len(), "recovery_capability_expansion")?;
    for (id, session) in &candidate.sessions {
        let prior = old.sessions.get(id).ok_or("recovery_capability_expansion")?;
        let mut revoked = prior.clone();
        revoked.revocation_revision.get_or_insert(candidate.installation.control_revision);
        require(*session == revoked, "recovery_capability_expansion")?;
    }
    Ok(())
}
fn authorize_capabilities(old: &State, candidate: &State, recovery: bool, admission: Option<&dyn CapabilityAdmission>) -> Result<()> {
    let mut caps = required_capabilities(old);
    caps.extend(required_capabilities(candidate));
    if recovery { recovery_preserves_formats(old, candidate)?; }
    if let Some(admission) = admission {
        if recovery { return admission.recovery("authority-recovery/1"); }
        admission.write("control-authority/2")?;
        for capability in caps { admission.write(capability)?; }
        Ok(())
    } else {
        require(caps.is_empty(), "activation_required")
    }
}
fn recovery_metadata_delta(old:&State,candidate:&State) -> Result<()> {
    require(candidate.last_now_ms>=old.last_now_ms,"untrusted_time")?;
    let mut expected=old.clone();expected.last_now_ms=candidate.last_now_ms;
    require(candidate.hosts.keys().eq(old.hosts.keys()),"recovery_metadata_expansion")?;
    for (id,host) in &candidate.hosts {
        let previous=old.hosts.get(id).ok_or("recovery_metadata_expansion")?;
        require(host.last_evidence_expiry_ms>=previous.last_evidence_expiry_ms,"recovery_metadata_expansion")?;
        expected.hosts.get_mut(id).unwrap().last_evidence_expiry_ms=host.last_evidence_expiry_ms;
    }
    require(checkpoint_bytes(&expected)?==checkpoint_bytes(candidate)?,"recovery_metadata_expansion")
}
fn bytes<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    canonical(&serde_json::to_value(v).map_err(|_| "schema_invalid")?)
}
// Private retained checkpoint encoding is deliberately not a transport frame.
// Each native record and the complete live policy still pass their bounded S1
// validators. JSON reserialization equality rejects duplicate keys/non-normal
// encodings without imposing a lifetime-size ceiling on retained security truth.
fn publication_bytes(p: &crate::control::model::Publication) -> Result<Vec<u8>> {
    if p.policy.is_none() {
        return bytes(p);
    }
    climax_contracts::authorization::snapshot_bytes(
        &serde_json::to_value(p).map_err(|_| "schema_invalid")?,
    )
}
fn checkpoint_bytes(state: &State) -> Result<Vec<u8>> {
    serde_json::to_vec(state).map_err(|_| "schema_invalid")
}
fn checkpoint_read(image: &[u8]) -> Result<State> {
    #[derive(Deserialize)]
    struct Version<'a> { #[serde(borrow)] schema: &'a str }
    let version:Version<'_>=serde_json::from_slice(image).map_err(|_|"recovery_required")?;
    require(version.schema==SCHEMA,"incompatible_reader")?;
    let state: State = serde_json::from_slice(image).map_err(|error| {
        // Authenticated future fields/enum variants require a capable reader;
        // they are not proof that the original durable state is corrupt.
        let message=error.to_string();
        if error.is_data() && (message.starts_with("unknown field") || message.starts_with("unknown variant")) {
            "incompatible_reader"
        } else { "recovery_required" }
    })?;
    require(state.installation.semantics==crate::control::model::SEMANTICS,"incompatible_reader")?;
    require(checkpoint_bytes(&state)? == image, "recovery_required")?;
    Ok(state)
}
// The SQLite management index already retains the immutable bytes of each
// original response. The signed history image commits their canonical ordered
// prefix. Results at the image's current revision stay inline so same-revision
// metadata commits cannot change a retained predecessor.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchivedCheckpoint<T> {
    schema: String,
    count: u64,
    digest: String,
    state: T,
}

type Results = std::collections::BTreeMap<String, crate::control::model::ManagementResult>;

fn result_commitment(results: &Results) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"climax.control-management-results/1\0");
    for (key, result) in results {
        let raw = bytes(result)?;
        digest.update(key.as_bytes()); // fixed-length native result-key digest
        digest.update((raw.len() as u64).to_be_bytes());
        digest.update(raw);
    }
    Ok(climax_contracts::canonical::hex(&digest.finalize()))
}

fn compact_management_image(state: &mut State) -> Result<Vec<u8>> {
    let mut retained = std::mem::take(&mut state.results);
    let cutoff = state.installation.control_revision;
    retained.retain(|key, result| {
        if result.committed_revision < cutoff { return true; }
        state.results.insert(key.clone(), result.clone());
        false
    });
    let image = result_commitment(&retained).and_then(|digest| {
        serde_json::to_vec(&ArchivedCheckpoint {
            schema: ARCHIVE_SCHEMA.into(), count: retained.len() as u64, digest, state: &*state,
        }).map_err(|_| "schema_invalid")
    });
    state.results.append(&mut retained);
    image
}

fn stored_checkpoint(c: &Connection, image: &[u8], caps: &mut BTreeSet<&'static str>) -> Result<State> {
    #[derive(Deserialize)]
    struct Version<'a> { #[serde(borrow)] schema: &'a str }
    let version: Version<'_> = serde_json::from_slice(image).map_err(|_| "recovery_required")?;
    if version.schema != ARCHIVE_SCHEMA { return checkpoint_read(image); }
    let checkpoint: ArchivedCheckpoint<State> = serde_json::from_slice(image).map_err(|_| "recovery_required")?;
    require(serde_json::to_vec(&checkpoint).map_err(|_| "recovery_required")? == image, "recovery_required")?;
    let mut state = checkpoint.state;
    require(state.schema == SCHEMA && state.installation.semantics == crate::control::model::SEMANTICS, "incompatible_reader")?;
    let cutoff = state.installation.control_revision;
    require(state.results.values().all(|r| r.committed_revision == cutoff), "recovery_required")?;
    let mut retained = Results::new();
    let mut query = inspection_sql(c.prepare("SELECT actor,request,digest,result FROM management"))?;
    let mut rows = inspection_sql(query.query([]))?;
    while let Some(row) = inspection_sql(rows.next())? {
        let raw: Vec<u8> = inspection_sql(row.get(3))?;
        let result: crate::control::model::ManagementResult =
            serde_json::from_slice(&raw).map_err(|_| "recovery_required")?;
        if result.committed_revision >= cutoff { continue; }
        require(bytes(&result)? == raw
            && inspection_sql(row.get::<_,String>(0))? == result.actor
            && inspection_sql(row.get::<_,String>(1))? == result.request_id
            && inspection_sql(row.get::<_,String>(2))? == result.change_digest, "recovery_required")?;
        let key = State::result_key(&result.actor, &result.request_id);
        require(!state.results.contains_key(&key) && retained.insert(key, result).is_none(), "recovery_required")?;
    }
    require(retained.len() as u64 == checkpoint.count && result_commitment(&retained)? == checkpoint.digest,
        "recovery_required")?;
    state.results.append(&mut retained);
    caps.insert(ARCHIVE_CAPABILITY);
    Ok(state)
}

fn chain(previous: &str, image: &[u8]) -> String {
    let mut b = format!("{DOMAIN}\0{previous}\0").into_bytes();
    b.extend(image);
    hash(&b)
}
fn commitment(authority: &str, sequence: u64, previous: &str, digest: &str) -> Value {
    json!({"authority":authority,"sequence":sequence,"previous":previous,"digest":digest,"schema":SCHEMA})
}
fn local_filesystem(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let f = io(File::open(path))?;
        let kind = rustix::fs::fstatfs(&f)
            .map_err(|_| "unsupported_filesystem")?
            .f_type;
        // Qualified local durable filesystems; NFS/SMB/FUSE/unknown are closed.
        require(
            [0xef53, 0x58465342, 0x9123683e].contains(&(kind as u64)),
            "unsupported_filesystem",
        )?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        return Err("unsupported_filesystem");
    }
    Ok(())
}
fn same_installation(a: &Marker, b: &Marker) -> bool {
    a.schema == b.schema
        && a.authority == b.authority
        && a.public_key == b.public_key
        && a.local_uid == b.local_uid
        && a.protection_binding == b.protection_binding
}
fn private_dir(path: &Path) -> Result<()> {
    require(
        path.is_absolute()
            && io(fs::canonicalize(path.parent().ok_or("recovery_required")?))?
                == path.parent().unwrap(),
        "recovery_required",
    )?;
    local_filesystem(path.parent().ok_or("recovery_required")?)?;
    io(fs::create_dir(path))?;
    io(fs::set_permissions(path, fs::Permissions::from_mode(0o700)))?;
    io(File::open(path.parent().unwrap()))?
        .sync_all()
        .map_err(|_| "recovery_required")
}
fn private_file(path: &Path) -> Result<()> {
    regular(path)?;
    let m = io(fs::metadata(path))?;
    require(
        m.mode() & 0o077 == 0 && m.uid() == rustix::process::geteuid().as_raw(),
        "recovery_required",
    )
}
fn create_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut f = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path))?;
    io(f.write_all(contents))?;
    io(f.sync_all())?;
    io(File::open(path.parent().unwrap()))?
        .sync_all()
        .map_err(|_| "recovery_required")
}
fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    private_file(p)?;
    serde_json::from_value(committed(&io(fs::read(p))?)?).map_err(|_| "recovery_required")
}
fn schema(c: &Connection) -> Result<()> {
    require(
        inspection_sql(c.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0)))? == APPLICATION
            && inspection_sql(c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)))? == 4,
        "unsupported_schema",
    )?;
    type SchemaObject = (String, String, String, Option<String>);
    fn objects(c: &Connection) -> Result<Vec<SchemaObject>> {
        let mut s =
            inspection_sql(c.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"))?;
        inspection_sql(inspection_sql(s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))))?.collect())
    }
    let expected = inspection_sql(Connection::open_in_memory())?;
    inspection_sql(expected.execute_batch(SQL))?;
    require(objects(c)? == objects(&expected)?, "recovery_required")?;
    require(
        inspection_sql(c.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0)))? == "ok",
        "recovery_required",
    )
}
fn projected_accounts(s: &State) -> Result<std::collections::BTreeMap<Vec<u8>, (&String, &Value)>> {
    let mut accounts = std::collections::BTreeMap::new();
    for (id, l) in &s.links {
        let k = bytes(&l["account"])?;
        if accounts.get(&k).is_none_or(|(_, old): &(&String, &Value)| {
            crate::control::model::number(&l["generation"]).unwrap_or(0)
                > crate::control::model::number(&old["generation"]).unwrap_or(0)
        }) {
            accounts.insert(k, (id, l));
        }
    }
    Ok(accounts)
}

fn projection(t: &Transaction<'_>, s: &State) -> Result<()> {
    sql(t.execute_batch(
        "DELETE FROM accounts; DELETE FROM principals; DELETE FROM management; DELETE FROM outbox;",
    ))?;
    update_projection(t, None, s)
}

fn update_projection(t: &Transaction<'_>, previous: Option<&State>, s: &State) -> Result<()> {
    let accounts = projected_accounts(s)?;
    let old_accounts = previous.map(projected_accounts).transpose()?.unwrap_or_default();
    for (key, (_, old)) in &old_accounts {
        if !accounts.contains_key(key) {
            sql(t.execute("DELETE FROM accounts WHERE issuer=?1 AND subject=?2",
                params![old["account"]["issuer"].as_str(), old["account"]["subject"].as_str()]))?;
        }
    }
    if let Some(old) = previous {
        for id in old.members.keys().filter(|id| !s.members.contains_key(*id)) {
            sql(t.execute("DELETE FROM principals WHERE id=?1", [id]))?;
        }
        for (_, r) in old.results.iter().filter(|(key, _)| !s.results.contains_key(*key)) {
            sql(t.execute("DELETE FROM management WHERE actor=?1 AND request=?2", params![r.actor, r.request_id]))?;
        }
        for (_, row) in old.outbox.iter().filter(|(key, _)| !s.outbox.contains_key(*key)) {
            sql(t.execute("DELETE FROM outbox WHERE revision=?1 AND host=?2",
                params![row.update.control_revision as i64, row.update.host["host_ref"].as_str()]))?;
        }
    }
    for (id, m) in &s.members {
        if previous.and_then(|old| old.members.get(id)).is_some_and(|old| old.principal["status"] == m.principal["status"]) {
            continue;
        }
        sql(t.execute("INSERT INTO principals VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET lifecycle=excluded.lifecycle",
            params![id, m.principal["status"].as_str()]))?;
    }
    for (key, (id, l)) in &accounts {
        if old_accounts.get(key).is_some_and(|(old_id, old)| old_id == id && old["subject"] == l["subject"]) {
            continue;
        }
        sql(t.execute(
            "INSERT INTO accounts VALUES(?1,?2,?3,?4) ON CONFLICT(issuer,subject) DO UPDATE SET link=excluded.link, principal=excluded.principal",
            params![
                l["account"]["issuer"].as_str(),
                l["account"]["subject"].as_str(),
                id,
                l["subject"]["principal_id"].as_str()
            ],
        ))?;
    }
    for (key, r) in &s.results {
        if previous.and_then(|old| old.results.get(key)) == Some(r) { continue; }
        sql(t.execute(
            "INSERT INTO management VALUES(?1,?2,?3,?4) ON CONFLICT(actor,request) DO UPDATE SET digest=excluded.digest, result=excluded.result",
            params![r.actor, r.request_id, r.change_digest, bytes(r)?],
        ))?;
    }
    for (key, p) in &s.outbox {
        if previous.and_then(|old| old.outbox.get(key)) == Some(p) { continue; }
        sql(t.execute(
            "INSERT INTO outbox VALUES(?1,?2,?3,?4) ON CONFLICT(revision,host) DO UPDATE SET digest=excluded.digest, publication=excluded.publication",
            params![
                p.update.control_revision as i64,
                p.update.host["host_ref"].as_str(),
                p.digest,
                publication_bytes(p)?
            ],
        ))?;
    }
    Ok(())
}
fn projection_matches(c: &Connection, s: &State) -> Result<()> {
    let mut expected = inspection_sql(Connection::open_in_memory())?;
    inspection_sql(expected.execute_batch(SQL))?;
    let t = inspection_sql(expected.transaction())?;
    projection(&t, s)?;
    inspection_sql(t.commit())?;
    for query in [
        "SELECT id,lifecycle FROM principals ORDER BY id",
        "SELECT issuer,subject,link,principal FROM accounts ORDER BY issuer,subject",
        "SELECT actor,request,digest,result FROM management ORDER BY actor,request",
        "SELECT revision,host,digest,publication FROM outbox ORDER BY revision,host",
    ] {
        fn rows(c: &Connection, q: &str) -> Result<Vec<Vec<rusqlite::types::Value>>> {
            let mut st = inspection_sql(c.prepare(q))?;
            let count = st.column_count();
            inspection_sql(inspection_sql(st.query_map([], |r| {
                (0..count)
                    .map(|i| r.get(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            }))?
            .collect())
        }
        require(
            rows(c, query)? == rows(&expected, query)?,
            "recovery_required",
        )?;
    }
    Ok(())
}
fn history(
    c: &Connection,
    authority: &str,
    key: &[u8],
    floor: &ControlFloor,
) -> Result<(State, ControlFloor, BTreeSet<&'static str>)> {
    let count: i64 = inspection_sql(c.query_row("SELECT count(*) FROM history", [], |r| r.get(0)))?;
    require(count > 0, "recovery_required")?;
    let mut query = inspection_sql(c.prepare(
        "SELECT sequence,previous,digest,image,signature FROM history ORDER BY sequence",
    ))?;
    let mut rows = inspection_sql(query.query([]))?;
    let mut latest: Option<State> = None;
    let mut capabilities = BTreeSet::new();
    let mut previous = String::new();
    let mut sequence = 0;
    let mut found = false;
    while let Some(row) = inspection_sql(rows.next())? {
        let seq = u64::try_from(inspection_sql(row.get::<_, i64>(0))?).map_err(|_| "recovery_required")?;
        let prior: String = inspection_sql(row.get(1))?;
        let digest: String = inspection_sql(row.get(2))?;
        let image: Vec<u8> = inspection_sql(row.get(3))?;
        let signature: Vec<u8> = inspection_sql(row.get(4))?;
        // A protected checkpoint can start after genesis. Its signature and
        // the independently retained floor authenticate the complete retained
        // state; all following rows must still form one contiguous signed chain.
        if latest.is_none() {
            require(seq <= floor.sequence, "stale_restore")?;
            sequence = seq;
            previous = prior.clone();
        }
        require(
            seq == sequence && prior == previous && digest == chain(&prior, &image),
            "recovery_required",
        )?;
        let signed = Signed {
            payload: encode(&commitment(authority, seq, &prior, &digest))?,
            signature,
        };
        signed.verify::<Value>(DOMAIN, key)?;
        let state = stored_checkpoint(c, &image, &mut capabilities)?;
        capabilities.extend(image_capabilities(&state)?);
        state.validate()?;
        require(
            state.installation.authority_id == authority && state.installation.signing_key == key,
            "recovery_required",
        )?;
        if let Some(old) = &latest {
            state.successor(old)?;
        }
        if seq == floor.sequence {
            require(digest == floor.digest, "stale_restore")?;
            found = true;
        }
        previous = digest;
        latest = Some(state);
        sequence += 1;
    }
    require(found, "stale_restore")?;
    let state = latest.ok_or("recovery_required")?;
    projection_matches(c, &state)?;
    Ok((
        state,
        ControlFloor {
            sequence: sequence - 1,
            digest: previous,
        },
        capabilities,
    ))
}
impl ControlStore {
    pub fn create_prepared(path: &Path, protection: &Path, state: State, key: &SigningKey, expected_intent: &Value) -> Result<Self> {
        genesis::create_prepared(path, protection, state, key, expected_intent)
    }
    pub fn create(path: &Path, protection: &Path, state: State, key: &SigningKey) -> Result<Self> {
        state.validate()?;
        // The public constructor creates legacy genesis only. Replay accepts
        // authenticated v2 history without requiring writer authorization.
        require(required_capabilities(&state).is_empty(), "activation_required")?;
        let retained_capabilities = image_capabilities(&state)?;
        require(
            state.installation.signing_key == key.public_key(),
            "authentication",
        )?;
        require(
            !path.starts_with(protection) && !protection.starts_with(path),
            "recovery_required",
        )?;
        // A pre-existing marker/root is never overwritten, including after a failed creation.
        require(!path.exists() && !protection.exists(), "recovery_required")?;
        private_dir(protection)?;
        private_dir(path)?;
        let lease = lease(path, true)?;
        let protection_lease = super::lease(protection, true)?;
        let marker = Marker {
            schema: SCHEMA.into(),
            authority: state.installation.authority_id.clone(),
            public_key: key.public_key(),
            database_binding: binding(path)?,
            protection_binding: binding(protection)?,
            local_uid: state.local_uid,
        };
        create_file(&protection.join("INSTALLATION"), &bytes(&marker)?)?;
        create_file(&path.join("FORMAT"), FORMAT)?;
        let mut conn = connect(path, true)?;
        io(fs::set_permissions(
            path.join("coordinator.sqlite3"),
            fs::Permissions::from_mode(0o600),
        ))?;
        let image = checkpoint_bytes(&state)?;
        let digest = chain("", &image);
        let lineage=crate::control::continuity_index::LineageIndex::build(&state,&ControlFloor{sequence:0,digest:digest.clone()})?;
        let signed = key.sign(DOMAIN, &commitment(&marker.authority, 0, "", &digest))?;
        #[cfg(test)]
        let observations = StoreObservations::default();
        let t = sql(conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate))?;
        sql(t.execute_batch(SQL))?;
        sql(t.pragma_update(None, "application_id", APPLICATION))?;
        sql(t.pragma_update(None, "user_version", 4))?;
        sql(t.execute(
            "INSERT INTO identity VALUES(?1,?2)",
            params![marker.database_binding, marker.authority],
        ))?;
        sql(t.execute(
            "INSERT INTO history VALUES(0,'',?1,?2,?3)",
            params![digest, image, signed.signature],
        ))?;
        projection(&t, &state)?;
        sql(t.commit())?;
        #[cfg(test)]
        observations.committed(image.len());
        io(File::open(path))?
            .sync_all()
            .map_err(|_| "recovery_required")?;
        let inode = io(fs::metadata(path.join("coordinator.sqlite3")))?.ino();
        let configuration_observations=crate::control::configuration_observation::ObservationIndex::new(
            &state,&ControlFloor{sequence:0,digest:digest.clone()})?;
        let mut store = Self {
            conn,
            lease,
            protection_lease,
            path: path.into(),
            protection: protection.into(),
            marker,
            state,
            floor: ControlFloor {
                sequence: 0,
                digest,
            },
            poisoned: true,
            reduction: None,
            database_inode: inode,
            admission: None,
            restore_intent: None,
            retained_capabilities,
            lineage,
            configuration_observations,
            observed_floor:std::cell::RefCell::new(None),
            observation_coverage:std::cell::Cell::new(None),
            observation_process:std::process::id(),
            #[cfg(test)]
            observations,
        };
        store.write_floor(key)?;
        store.poisoned = false;
        Ok(store)
    }
    /// Protected marker and signed floor only. No SQLite connection or writer lease.
    pub fn inspect(path: &Path, protection: &Path, key: &SigningKey) -> Result<ControlInspection> {
        Self::inspect_state(path,protection,key,|_|Ok(())).map(|(inspection,())|inspection)
    }
    pub(crate) fn inspect_state<T>(path:&Path,protection:&Path,key:&SigningKey,
        observe:impl FnOnce(&State)->Result<T>)->Result<(ControlInspection,T)> {
        Self::inspect_for_open(path, protection, key, false, observe)
    }
    fn inspect_for_open<T>(path: &Path, protection: &Path, key: &SigningKey, recover_reduction: bool,
        observe: impl FnOnce(&State) -> Result<T>) -> Result<(ControlInspection,T)> {
        let protection_lease = shared_protection_lease(protection)?;
        let protection_pin = protection_pin(protection)?;
        let protected = read_control_floor(path, protection, key)?;
        require(recover_reduction || protected.reduction.is_none(), "revocation_recovery_required")?;
        let installation_bytes = io(fs::read(protection.join("INSTALLATION")))?;
        let floor_bytes = io(fs::read(protection.join("FLOOR")))?;
        let original: Marker = serde_json::from_slice(&installation_bytes).map_err(|_| "recovery_required")?;
        let source = climax_ipc::production::ReadSnapshot::open(path, "coordinator.sqlite3").map_err(inspection_error)?;
        private_file(&path.join("FORMAT"))?;
        require(io(fs::read(path.join("FORMAT")))?==FORMAT,"unsupported_schema")?;
        let conn = inspection_sql(Connection::open_with_flags(source.database(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;
        inspection_sql(conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON"))?;
        let sqlite_source:String=inspection_sql(conn.query_row("SELECT sqlite_source_id()",[],|r|r.get(0)))?;
        require(sqlite_source==super::SOURCE,"unsupported_sqlite")?;
        schema(&conn)?;
        let (state, floor, mut capabilities) = history(&conn, &protected.marker.authority, &protected.marker.public_key, &protected.floor)?;
        let identities: Vec<(String, String)> = {
            let mut st = inspection_sql(conn.prepare("SELECT binding,authority FROM identity"))?;
            inspection_sql(inspection_sql(st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?.collect())?
        };
        require(identities == vec![(protected.marker.database_binding.clone(), protected.marker.authority.clone())]
            && state.local_uid == protected.marker.local_uid
            && (!protected.initialized || state.installation.initialized)
            && state.installation.authority_generation >= protected.authority_generation
            && state.recovery_generation >= protected.recovery_generation, "recovery_required")?;
        let intent=restore_intent(path,&protected.marker,&protected.floor)?;
        if intent.is_some(){capabilities.insert(RESTORE_CAPABILITY);}
        let report = json!({"schema":"climax.authority-inspection/1", "domain":"authority", "outcome":"verified",
            "owner":activation_owner(&protected.marker), "floor":floor, "protected_floor":protected.floor,
            "control_revision":state.installation.control_revision, "configuration":inspection_configuration(&state)?,
            "history":capabilities, "store_format":"climax.authority-image-control/2", "snapshot":source.binding(),
            "restoration":{"original_owner":activation_owner(intent.as_ref().map(|i|&i.source).unwrap_or(&original)),
                "installation_owner":activation_owner(&original), "intent":intent, "recovery_generation":state.recovery_generation,
                "authority_generation":state.installation.authority_generation, "recovery_open":state.recovery_open,
                "maintenance":state.installation.maintenance, "issuer_fenced":state.installation.issuer_fenced,
                "installation_sha256":hash(&installation_bytes), "protected_floor_sha256":hash(&floor_bytes)}});
        let out = ControlInspection {source, protection:protection.into(), protection_lease,
            marker:protected.marker, installation_bytes, floor_bytes, protection_pin, report};
        let observation=observe(&state)?;
        out.check()?; Ok((out,observation))
    }
    pub fn activation_identity(path: &Path, protection: &Path, key: &SigningKey) -> Result<(Value, ControlFloor)> {
        let protected = protected_identity(path, protection, key)?;
        Ok((activation_owner(&protected.marker), protected.floor))
    }
    pub fn open(path: &Path, protection: &Path, key: &SigningKey, allow_recovery: bool) -> Result<Self> {
        let mut store = Self::open_preflight(path,protection,key,allow_recovery,true,|report| {
            let caps=report["history"].as_array().ok_or("recovery_required")?.iter()
                .map(|cap|cap.as_str().ok_or("recovery_required")).collect::<Result<BTreeSet<_>>>()?;
            authorize_retained(&caps,None)
        })?;
        store.finish_reduction(key)?;
        Ok(store)
    }
    pub fn open_admitted(path: &Path, protection: &Path, key: &SigningKey, allow_recovery: bool, activation: &Path) -> Result<Self> {
        let selected = read_control_floor(path, protection, key)?;
        let (owner, floor) = (activation_owner(&selected.marker), selected.floor);
        let admission = WriterAdmission::open(activation, "authority", &owner).map_err(activation_error)?;
        activation_floor(&admission, &floor)?;
        let mut store = Self::open_preflight(path, protection, key, allow_recovery, true, |report| {
            admission.check().map_err(activation_error)?;
            for capability in report["history"].as_array().ok_or("recovery_required")? {
                admission.require_read(capability.as_str().ok_or("recovery_required")?).map_err(activation_error)?;
            }
            let floor = read_control_floor(path, protection, key)?;
            if floor.reduction.is_some() {
                admission.require_write(REDUCTION_CAPABILITY).map_err(activation_error)?;
            }
            require(activation_owner(&floor.marker) == owner, "activation_owner")?;
            activation_floor(&admission, &floor.floor)
        })?;
        require(activation_owner(&store.marker) == owner, "activation_owner")?;
        store.admission = Some(admission);
        store.finish_reduction(key)?;
        Ok(store)
    }
    /// Revalidate the caller's activation after both writer leases, before the
    /// SQLite writer connection. A failed callback leaves DB/WAL/floors untouched.
    /// The caller owns activation verification here, including admitted restore;
    /// `open` separately enforces the default unadmitted retained-history gate.
    pub fn open_checked(path: &Path, protection: &Path, key: &SigningKey, allow_recovery: bool, check: impl FnOnce() -> Result<()>) -> Result<Self> {
        let mut store = Self::open_preflight(path,protection,key,allow_recovery,false,|_|check())?;
        store.finish_reduction(key)?;
        Ok(store)
    }
    fn open_preflight(path:&Path,protection:&Path,key:&SigningKey,allow_recovery:bool,recover_reduction:bool,
        check:impl FnOnce(&Value)->Result<()>) -> Result<Self> {
        let (inspected, ())=Self::inspect_for_open(path,protection,key,recover_reduction,|_|Ok(()))?;
        let observed:ControlFloor=serde_json::from_value(inspected.report["floor"].clone()).map_err(|_|"recovery_required")?;
        let protected=read_control_floor(path,protection,key)?;
        let pending_committed = protected.reduction.as_ref().is_some_and(|p| p.successor == observed);
        require(allow_recovery || pending_committed || observed==protected.floor,"recovery_required")?;
        inspected.check()?;
        let ControlInspection {mut source,protection:_,protection_lease,marker,installation_bytes,floor_bytes,protection_pin:protected_pin,report}=inspected;
        let db_binding=marker.database_binding.clone();
        let intent=restore_intent(path,&marker,&protected.floor)?;
        #[cfg(test)]
        preflight_tests::after_inspection();
        // Neither flock conversion is atomic. Promote the original descriptors
        // only, then recheck both domains before source SQLite can be writable.
        source.promote().map_err(inspection_error)?;
        protection_lease.try_lock().map_err(|_|"snapshot_inconclusive")?;
        let validate=||->Result<()> {
            require(protection_pin(protection)?==protected_pin && read_control_floor(path,protection,key)?==protected
                && io(fs::read(protection.join("INSTALLATION")))?==installation_bytes
                && io(fs::read(protection.join("FLOOR")))?==floor_bytes
                && restore_intent(path,&marker,&protected.floor)?==intent,"snapshot_inconclusive")?;
            source.check().map_err(inspection_error)?;
            let held = io(protection_lease.metadata())?;
            let current = io(fs::symlink_metadata(protection.join("writer.lock")))?;
            require(
                held.dev() == current.dev() && held.ino() == current.ino() && held.nlink() == 1
                    && current.nlink() == 1 && current.is_file() && !current.file_type().is_symlink(),
                "snapshot_inconclusive",
            )
        };
        validate()?;check(&report)?;validate()?;
        let lease=source.into_writer().map_err(inspection_error)?;
        let conn = connect(path, false)?;
        schema(&conn)?;
        let identities: Vec<(String, String)> = {
            let mut st = sql(conn.prepare("SELECT binding,authority FROM identity"))?;
            sql(sql(st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?.collect())?
        };
        require(
            identities == vec![(db_binding, marker.authority.clone())],
            "recovery_required",
        )?;
        let (state, floor, retained_capabilities) = history(
            &conn,
            &marker.authority,
            &marker.public_key,
            &protected.floor,
        )?;
        require(
            state.local_uid == marker.local_uid
                && (!protected.initialized || state.installation.initialized)
                && state.installation.authority_generation >= protected.authority_generation
                && state.recovery_generation >= protected.recovery_generation,
            "recovery_required",
        )?;
        require(
            allow_recovery || (pending_committed && floor == observed) || floor == protected.floor,
            "recovery_required",
        )?;
        let inode = io(fs::metadata(path.join("coordinator.sqlite3")))?.ino();
        let lineage=crate::control::continuity_index::LineageIndex::build(&state,&floor)?;
        let configuration_observations=crate::control::configuration_observation::ObservationIndex::new(&state,&floor)?;
        Ok(Self {
            conn,
            lease,
            protection_lease,
            path: path.into(),
            protection: protection.into(),
            marker,
            state,
            floor,
            poisoned: false,
            reduction: protected.reduction,
            database_inode: inode,
            admission: None,
            restore_intent: intent,
            retained_capabilities,
            lineage,
            configuration_observations,
            observed_floor:std::cell::RefCell::new(None),
            observation_coverage:std::cell::Cell::new(None),
            observation_process:std::process::id(),
            #[cfg(test)]
            observations: StoreObservations::default(),
        })
    }
    #[cfg(test)]
    pub(crate) fn observations(&self) -> (u64, u64, u64) {
        (self.observations.db_commits.get(), self.observations.floor_publications.get(),
            self.observations.image_bytes.get())
    }
    #[cfg(test)]
    pub(crate) fn observation_work(&self) -> (u64,u64,u64,u64) {
        (self.observations.full_fences.get(),self.observations.readonly_fences.get(),
            self.observations.readonly_floor_verifications.get(),self.configuration_observations.builds)
    }
    #[cfg(test)]
    pub(crate) fn history_totals(&self) -> Result<(u64, u64)> {
        // SQLite aggregates are signed. Check their conversion rather than
        // requesting an unsupported unsigned FromSql implementation.
        let (rows, bytes): (i64, i64) = sql(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(image)), 0) FROM history", [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ))?;
        Ok((u64::try_from(rows).map_err(|_| "counter_exhausted")?,
            u64::try_from(bytes).map_err(|_| "counter_exhausted")?))
    }
    pub fn floor(&self) -> ControlFloor {
        self.floor.clone()
    }
    pub fn protected_floor(&self) -> Result<ControlFloor> {
        let disk: ProtectedFloor = read::<Signed>(&self.protection.join("FLOOR"))?
            .verify(FLOOR_DOMAIN, &self.marker.public_key)?;
        require(disk.marker == self.marker, "writer_fenced")?;
        Ok(disk.floor)
    }
    pub(crate) fn lineage_index(&self) -> Result<&crate::control::continuity_index::LineageIndex> {
        self.healthy()?;
        require(self.protected_floor()? == self.floor, "recovery_required")?;
        let index=self.lineage.as_ref().ok_or("unready")?;
        index.check(&self.state,&self.floor)?;
        Ok(index)
    }
    #[cfg(test)]
    pub(crate) fn limit_database_growth_for_test(&self) {
        let pages: u32 = self.conn.query_row("PRAGMA page_count", [], |row| row.get(0)).unwrap();
        let limit: u32 = self.conn.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| row.get(0)).unwrap();
        assert_eq!(limit, pages);
    }

    pub fn healthy(&self) -> Result<()> {
        require(!self.poisoned, "recovery_required")?;
        self.fence()
    }
    fn fence(&self) -> Result<()> {
        #[cfg(test)]
        self.observations.full_fences.set(self.observations.full_fences.get()+1);
        require(!self.poisoned, "recovery_required")?;
        if let Some(admission) = &self.admission { admission.check().map_err(activation_error)?; }
        self.protected_fence(false)
    }
    pub fn healthy_observation(&self) -> Result<()> {
        #[cfg(test)]
        self.observations.readonly_fences.set(self.observations.readonly_fences.get()+1);
        require(!self.poisoned,"recovery_required")?;
        require(self.observation_process==std::process::id(),"writer_fenced")?;
        // Library users without the production owner's coverage lifecycle keep
        // the old full contract. An elapsed coverage bound cannot yield a cheap
        // positive observation, even if a caller omits the owner's due gate.
        if self.observation_coverage.get().is_none_or(|at|at.elapsed()>=Duration::from_secs(5)) {
            return self.fence();
        }
        if let Some(admission)=&self.admission { admission.check_observation().map_err(activation_error)?; }
        self.protected_fence(true)
    }
    pub fn check_observation_custody(&self) -> Result<()> {
        require(self.observation_process==std::process::id(),"writer_fenced")?;
        self.observation_coverage.set(None);
        self.fence()?;
        self.observation_coverage.set(Some(std::time::Instant::now()));
        Ok(())
    }
    pub fn observation_custody_paths(&self) -> Vec<PathBuf> {
        self.admission.as_ref().map_or_else(Vec::new,WriterAdmission::observation_watch_paths)
    }
    fn observed_protected_floor(&self) -> Result<ProtectedFloor> {
        let path=self.protection.join("FLOOR");
        private_file(&path)?;
        let before=io(fs::symlink_metadata(&path))?;
        let raw=climax_ipc::read_regular(&path,16*1_048_576).map_err(|_|"writer_fenced")?;
        private_file(&path)?;
        let after=io(fs::symlink_metadata(&path))?;
        let stamp=|m:&fs::Metadata|(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
        require(stamp(&before)==stamp(&after)&&raw.len() as u64==after.len(),"writer_fenced")?;
        if let Some((bytes,verified))=&*self.observed_floor.borrow() && *bytes==raw { return Ok(verified.clone()); }
        let signed:Signed=serde_json::from_value(committed(&raw)?).map_err(|_|"recovery_required")?;
        let verified:ProtectedFloor=signed.verify(FLOOR_DOMAIN,&self.marker.public_key)?;
        #[cfg(test)]
        self.observations.readonly_floor_verifications.set(self.observations.readonly_floor_verifications.get()+1);
        *self.observed_floor.borrow_mut()=Some((raw,verified.clone()));
        Ok(verified)
    }
    fn protected_fence(&self, observation: bool) -> Result<()> {
        require(
            binding(&self.path)? == self.marker.database_binding
                && binding(&self.protection)? == self.marker.protection_binding,
            "writer_fenced",
        )?;
        for (root, file) in [
            (&self.path, &self.lease),
            (&self.protection, &self.protection_lease),
        ] {
            let actual = io(fs::metadata(root.join("writer.lock")))?;
            let held = io(file.metadata())?;
            require(
                actual.ino() == held.ino() && actual.dev() == held.dev() && held.nlink() == 1,
                "writer_fenced",
            )?;
        }
        private_file(&self.path.join("coordinator.sqlite3"))?;
        require(
            io(fs::metadata(self.path.join("coordinator.sqlite3")))?.ino() == self.database_inode,
            "writer_fenced",
        )?;
        require(
            same_installation(
                &read::<Marker>(&self.protection.join("INSTALLATION"))?,
                &self.marker,
            ),
            "writer_fenced",
        )?;
        let disk: ProtectedFloor = if observation { self.observed_protected_floor()? } else {
            read::<Signed>(&self.protection.join("FLOOR"))?.verify(FLOOR_DOMAIN,&self.marker.public_key)?
        };
        require(disk.reduction == self.reduction && disk.marker == self.marker && disk.floor.sequence <= self.floor.sequence
            && restore_intent(&self.path,&self.marker,&disk.floor)? == self.restore_intent,
            "writer_fenced")
    }
    /// Publish an already committed successor under both original writer leases.
    /// No journal insert, projected row update or synthetic revision is permitted.
    pub(crate) fn finish_committed_floor(
        &mut self, peer: &LocalPeer, recovery: &Secret, key: &SigningKey,
        previous: &ControlFloor, selected: &ControlFloor, time: Time,
    ) -> Result<()> {
        self.healthy()?;
        let gate = self.admission.as_ref().ok_or("activation_required")?;
        gate.require_recovery("authority-recovery/1").map_err(activation_error)?;
        let protected = protected_identity(&self.path, &self.protection, key)?;
        require(self.restore_intent.is_none() && protected.marker == self.marker
            && peer.uid == self.marker.local_uid && key.public_key() == self.marker.public_key
            && recovery.verifier("recovery", &self.marker.authority) == protected.recovery_verifier
            && protected.recovery_verifier == self.state.recovery_verifier, "authentication")?;
        require(self.floor == *selected && previous.sequence.checked_add(1) == Some(selected.sequence)
            && (protected.floor == *previous || protected.floor == *selected), "recovery_required")?;
        let prior: String = sql(self.conn.query_row("SELECT previous FROM history WHERE sequence=?1 AND digest=?2",
            params![i64::try_from(selected.sequence).map_err(|_| "recovery_required")?, selected.digest],
            |row| row.get(0)))?;
        require(prior == previous.digest, "recovery_required")?;
        require(time.uncertainty_ms <= 60_000 && time.now_ms >= time.uncertainty_ms
            && time.now_ms >= self.renewal_clock_floor(key)?
            && time.now_ms.checked_add(time.uncertainty_ms).is_some_and(|ms| ms <= 9_007_199_254_740_991),
            "untrusted_time")?;
        // open_preflight authenticated the signed history, its exact protected
        // anchor, current projection and activation before promoting the lease.
        gate.require_recovery("authority-recovery/1").map_err(activation_error)?;
        self.fence()?;
        if protected.floor != *selected {
            self.poisoned = true;
            self.write_floor(key)?;
            self.poisoned = false;
        }
        require(self.protected_floor()? == *selected, "recovery_required")?;
        // Also complete the directory durability barrier on a lost previous reply.
        io(File::open(&self.protection))?.sync_all().map_err(|_| "recovery_required")?;
        self.fence()
    }
    fn write_floor(&self, key: &SigningKey) -> Result<()> {
        let floor = self.floor_record(None);
        if self.reduction.is_some() || self.protection.join("reduction.floor").try_exists().map_err(|_| "recovery_required")? {
            return self.publish_reserved_floor(key, &floor);
        }
        let signed = key.sign(FLOOR_DOMAIN, &floor)?;
        let temporary = self.protection.join(format!(
            ".floor-{}",
            super::super::control::auth::random_id()?
        ));
        create_file(&temporary, &bytes(&signed)?)?;
        io(fs::rename(&temporary, self.protection.join("FLOOR")))?;
        io(File::open(&self.protection))?
            .sync_all()
            .map_err(|_| "recovery_required")?;
        #[cfg(test)]
        self.observations.published_floor();
        Ok(())
    }
    fn floor_record(&self, reduction: Option<PendingReduction>) -> ProtectedFloor {
        ProtectedFloor {
            reduction,
            marker: self.marker.clone(),
            floor: self.floor.clone(),
            initialized: self.state.installation.initialized,
            authority_generation: self.state.installation.authority_generation,
            recovery_verifier: self.state.recovery_verifier.clone(),
            recovery_generation: self.state.recovery_generation,
        }
    }
    fn policy_lease_path(&self,target:&Value)->Result<PathBuf>{
        // The existing independent protection root survives database rollback.
        Ok(self.protection.join(format!("policy-lease-{}.json",hash(&bytes(target)?))))
    }
    fn policy_lease_cache(&self,target:&Value,key:&SigningKey)->Result<Option<(Value,Value)>>{
        require(!self.poisoned,"recovery_required")?;
        let path=self.policy_lease_path(target)?;
        if !io(path.try_exists())? {
            require(self.state.hosts.get(target["host_ref"].as_str().ok_or("schema_invalid")?).is_some_and(|h|h.policy_lease_retained.is_none()),"recovery_required")?;
            return Ok(None);
        }
        let value:Value=read(&path)?;
        require(value.as_object().is_some_and(|o|o.len()==3) && value["schema"]=="climax.policy-renewal-cache/1","recovery_required")?;
        let mut bodies=Vec::new();
        for field in ["latest","peak"] {
            let envelope=climax_contracts::native::Record::from_value(value[field].clone(),"signed-evidence")?;
            let lease=climax_host_channel::verify_native(&envelope,"policy-lease",&hash(&key.public_key()),&key.public_key())?;
            require(lease.value()["target"]==*target && lease.value()["policy"]["authority_id"]==self.state.installation.authority_id,"binding_mismatch")?;
            bodies.push(lease.value().clone());
        }
        require(bodies[0]["validity"]["issued_ms"].as_u64()>=bodies[1]["validity"]["issued_ms"].as_u64()
            && bodies[1]["validity"]["expires_ms"].as_u64()>=bodies[0]["validity"]["expires_ms"].as_u64(),"recovery_required")?;
        Ok(Some((value,json!({"issued":bodies[0]["validity"]["issued_ms"],"expiry":bodies[1]["validity"]["expires_ms"]}))))
    }
    pub(crate) fn policy_lease_expiry(&self,target:&Value,key:&SigningKey)->Result<Option<u64>>{
        Ok(self.policy_lease_cache(target,key)?.map(|(_,v)|v["expiry"].as_u64().unwrap()))
    }
    pub(crate) fn renewal_clock_floor(&self,key:&SigningKey)->Result<u64>{
        let mut floor=self.state.last_now_ms;
        for host in self.state.hosts.values(){
            if let Some((_,v))=self.policy_lease_cache(&host.registration.enrollment["target"],key)? {
                floor=floor.max(v["issued"].as_u64().ok_or("recovery_required")?);
            }
        }
        Ok(floor)
    }
    /// Two bounded signed records retain the latest issued time and the maximum
    /// issued expiry, including window reductions. Protected history registers
    /// this slot once, then only genuine state changes append history images.
    pub(crate) fn retain_policy_lease(&mut self,target:&Value,envelope:&climax_contracts::native::Record,key:&SigningKey)->Result<()> {
        self.fence()?;
        self.authorize_commit(&self.state, false, false)?;
        let prior=self.policy_lease_cache(target,key)?;
        let lease=climax_host_channel::verify_native(envelope,"policy-lease",&hash(&key.public_key()),&key.public_key())?;
        require(lease.value()["target"]==*target,"binding_mismatch")?;
        let expiry=lease.value()["validity"]["expires_ms"].as_u64().ok_or("schema_invalid")?;
        let issued=lease.value()["validity"]["issued_ms"].as_u64().ok_or("schema_invalid")?;
        require(prior.as_ref().is_none_or(|(_,p)|issued>=p["issued"].as_u64().unwrap()),"untrusted_time")?;
        let peak=match &prior {Some((old,meta)) if meta["expiry"].as_u64().unwrap()>expiry=>old["peak"].clone(),_=>envelope.value().clone()};
        let cache=json!({"schema":"climax.policy-renewal-cache/1","latest":envelope.value(),"peak":peak});
        let path=self.policy_lease_path(target)?;
        let persist=(|| {
            let pending=path.with_extension("pending");
            // The held protection lease excludes another writer. A leftover
            // pre-rename candidate was never released; it is not a security floor.
            if io(pending.try_exists())? {private_file(&pending)?;io(fs::remove_file(&pending))?;}
            create_file(&pending,&bytes(&cache)?)?;
            io(fs::rename(&pending,&path))?;
            io(File::open(&self.protection))?.sync_all().map_err(|_|"recovery_required")
        })();
        if persist.is_err(){self.poisoned=true;return Err("recovery_required");}
        let id=target["host_ref"].as_str().ok_or("schema_invalid")?;
        if self.state.hosts.get(id).ok_or("unknown_host")?.policy_lease_retained.is_none(){
            let mut next=self.state.clone();next.hosts.get_mut(id).unwrap().policy_lease_retained=Some(true);
            next.last_now_ms=issued;self.commit(next,key)?;
        }
        Ok(())
    }
    fn authorize_commit(&self, candidate: &State, recovery: bool, metadata: bool) -> Result<()> {
        authorize_retained(&self.retained_capabilities,
            self.admission.as_ref().map(|a| a as &dyn CapabilityAdmission))?;
        if self.restore_intent.is_some() {
            let gate=self.admission.as_ref().ok_or("activation_required")?;
            if metadata {gate.require_read(RESTORE_CAPABILITY).map_err(activation_error)?;}
            else if recovery {gate.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)?;}
            else {gate.require_write(RESTORE_CAPABILITY).map_err(activation_error)?;}
        }
        if metadata {
            recovery_metadata_delta(&self.state,candidate)?;
            if let Some(gate)=&self.admission && gate.recovery_only() {
                return gate.require_recovery("authority-recovery/1").map_err(activation_error);
            }
        }
        authorize_capabilities(&self.state, candidate, recovery,
            self.admission.as_ref().map(|a| a as &dyn CapabilityAdmission))
    }
    // Independent protected extents. Neither SQLite's page limit nor a Book owner
    // can consume these blocks. Only the signed FLOOR selects a redo image.
    fn reduction_file(&self, name: &str, create: bool) -> Result<File> {
        let path = self.protection.join(name);
        let file = io(OpenOptions::new().read(true).write(true).create(create).truncate(false)
            .mode(0o600).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32).open(&path))?;
        private_file(&path)?;
        let m = io(file.metadata())?;
        let named = io(fs::symlink_metadata(&path))?;
        require(m.dev() == named.dev() && m.ino() == named.ino() && m.nlink() == 1, "writer_fenced")?;
        Ok(file)
    }
    fn fund_file(&self, name: &str, capacity: u64, keep_size: bool) -> Result<()> {
        let file = self.reduction_file(name, true)?;
        let m = io(file.metadata())?;
        if m.blocks().saturating_mul(512) < capacity || (!keep_size && m.len() < capacity) {
            #[cfg(target_os = "linux")]
            rustix::fs::fallocate(&file, if keep_size { rustix::fs::FallocateFlags::KEEP_SIZE }
                else { rustix::fs::FallocateFlags::empty() }, 0, capacity).map_err(|_| "revocation_capacity")?;
            #[cfg(not(target_os = "linux"))]
            return Err("unsupported_filesystem");
            io(file.sync_all())?;
            io(io(File::open(&self.protection))?.sync_all())?;
        }
        Ok(())
    }
    fn funded_file(&self, name: &str, capacity: u64, keep_size: bool) -> Result<File> {
        let file = self.reduction_file(name, false)?;
        let m = io(file.metadata())?;
        require(m.blocks().saturating_mul(512) >= capacity && (keep_size || m.len() >= capacity), "revocation_capacity")?;
        Ok(file)
    }
    fn fund_reduction(&self, bytes: usize) -> Result<()> {
        // A contraction can retain IDs from the predecessor as tombstones and
        // as original management results. The protected copy excludes the
        // derived delivery queue. Fund before ordinary work earns more rights.
        let capacity = u64::try_from(bytes).ok().and_then(|n| n.checked_mul(2))
            .and_then(|n| n.checked_add(2 * climax_host_channel::MAX_MESSAGE as u64))
            .ok_or("revocation_capacity")?;
        self.fund_file("reduction.image", capacity.checked_next_multiple_of(4096).ok_or("revocation_capacity")?, false)?;
        self.fund_file("reduction.floor", 16384, true)?;
        self.fund_file("FLOOR", 16384, true)?;
        Ok(())
    }
    fn publish_reserved_floor(&self, key: &SigningKey, floor: &ProtectedFloor) -> Result<()> {
        let raw = bytes(&key.sign(FLOOR_DOMAIN, floor)?)?;
        require(raw.len() <= 16384, "revocation_capacity")?;
        let mut file = self.funded_file("reduction.floor", raw.len() as u64, true)?;
        io(file.write_all(&raw))?;
        io(file.set_len(raw.len() as u64))?;
        io(file.sync_all())?;
        let directory = io(File::open(&self.protection))?;
        #[cfg(target_os = "linux")]
        rustix::fs::renameat_with(&directory,"reduction.floor",&directory,"FLOOR",
            rustix::fs::RenameFlags::EXCHANGE).map_err(|_|"recovery_required")?;
        #[cfg(not(target_os = "linux"))]
        return Err("unsupported_filesystem");
        io(directory.sync_all())?;
        #[cfg(test)] self.observations.published_floor();
        Ok(())
    }
    fn require_reduction_writer(&self) -> Result<()> {
        if let Some(gate) = &self.admission {
            gate.require_write(REDUCTION_CAPABILITY).map_err(activation_error)?;
        }
        Ok(())
    }
    fn finish_reduction(&mut self, key: &SigningKey) -> Result<()> {
        if let Some(pending) = self.reduction.clone() {
            self.require_reduction_writer()?;
            self.fence()?;
            let protected = self.protected_floor()?;
            require(protected.sequence.checked_add(1) == Some(pending.successor.sequence)
                && (self.floor == protected || self.floor == pending.successor), "recovery_required")?;
            let path = self.protection.join("reduction.image");
            private_file(&path)?;
            let file = io(File::open(path))?;
            require(pending.length <= io(file.metadata())?.len(), "recovery_required")?;
            let mut raw = Vec::new();
            io(file.take(pending.length).read_to_end(&mut raw))?;
            require(raw.len() as u64 == pending.length && hash(&raw) == pending.sha256, "recovery_required")?;
            let mut candidate = stored_checkpoint(&self.conn, &raw, &mut BTreeSet::new())?;
            require(candidate.outbox.is_empty(), "recovery_required")?;
            let mut results = candidate.results.values().filter(|r|
                r.committed_revision == candidate.installation.control_revision);
            let affected = results.next().ok_or("recovery_required")?.object_ids.iter().cloned().collect();
            require(results.next().is_none(), "recovery_required")?;
            // Management publishes a complete replacement from this state. The
            // original selected SQLite image digest also commits those exact
            // signed bytes, even if the preceding host delivery queue was empty.
            candidate.publish(key, affected)?;
            if self.floor == protected {
                self.commit_inner(candidate, key, false, false, true)?;
            } else {
                require(self.state == candidate, "recovery_required")?;
                self.authorize_commit(&candidate, false, false)?;
                self.write_floor(key)?;
                self.reduction = None;
                self.checkpoint_wal()?;
            }
        }
        let size: i64 = sql(self.conn.query_row("SELECT length(image) FROM history WHERE sequence=?1",
            [i64::try_from(self.floor.sequence).map_err(|_| "recovery_required")?], |r| r.get(0)))?;
        self.fund_reduction(usize::try_from(size).map_err(|_| "recovery_required")?)
    }
    pub fn commit_reduction(&mut self, candidate: State, key: &SigningKey) -> Result<()> {
        self.require_reduction_writer()?;
        self.commit_inner(candidate, key, false, false, true)
    }
    pub fn commit(&mut self, candidate: State, key: &SigningKey) -> Result<()> {
        self.commit_inner(candidate, key, false, false, false)
    }
    pub fn commit_recovery(&mut self, candidate: State, key: &SigningKey) -> Result<()> {
        self.commit_inner(candidate, key, true, false, false)
    }
    /// Original-owner recovery evidence records only existing-host expiry and
    /// monotonic clock metadata; no policy, credential or relationship change.
    pub fn commit_recovery_metadata(&mut self,candidate:State,key:&SigningKey) -> Result<()> {
        self.commit_inner(candidate,key,false,true,false)
    }
    fn commit_inner(&mut self, mut candidate: State, key: &SigningKey, recovery: bool, metadata: bool, reduction: bool) -> Result<()> {
        self.fence()?;
        require(key.public_key() == self.marker.public_key, "authentication")?;
        require(candidate.last_now_ms>=self.renewal_clock_floor(key)?,"untrusted_time")?;
        // Fold exact issuance metadata into the next real state transition, never
        // a synthetic renewal transaction or another policy identity.
        for (id,host) in &self.state.hosts {
            if let Some(expiry)=self.policy_lease_expiry(&host.registration.enrollment["target"],key)? {
                if let Some(next)=candidate.hosts.get_mut(id){next.last_evidence_expiry_ms=Some(next.last_evidence_expiry_ms.unwrap_or(0).max(expiry));}
            }
        }
        candidate.validate()?;
        candidate.successor(&self.state)?;
        self.authorize_commit(&candidate, recovery, metadata)?;
        let protected = self.protected_floor()?;
        let archived = self.retained_capabilities.contains(ARCHIVE_CAPABILITY);
        let compact = if let Some(gate) = &self.admission {
            if gate.recovery_only() {
                if archived { gate.require_recovery_capability("authority-recovery/1", ARCHIVE_CAPABILITY).map_err(activation_error)?; }
                archived
            } else {
                match gate.require_write(ARCHIVE_CAPABILITY).map_err(activation_error) {
                    Ok(()) => true,
                    Err("activation_capability") if !archived => false,
                    Err(error) => return Err(error),
                }
            }
        } else { false };
        let image = if compact { compact_management_image(&mut candidate)? } else { checkpoint_bytes(&candidate)? };
        let sequence = self
            .floor
            .sequence
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("counter_exhausted")?;
        let digest = chain(&self.floor.digest, &image);
        // Derive diagnostic facts before entering the durable transaction. Only
        // publish them in memory after its protected floor is durable.
        let configuration_observations=self.configuration_observations.next(&candidate,
            &ControlFloor{sequence,digest:digest.clone()})?;
        fault("before_lineage_projection")?;
        let lineage=crate::control::continuity_index::LineageIndex::build(&candidate,
            &ControlFloor{sequence,digest:digest.clone()})?;
        fault("after_lineage_projection")?;
        let signed = key.sign(
            DOMAIN,
            &commitment(
                &self.marker.authority,
                sequence,
                &self.floor.digest,
                &digest,
            ),
        )?;
        if reduction {
            // Each host publication can contain the same policy. Its deterministic
            // derivation above keeps fan-out out of the independent redo budget.
            let publications = std::mem::take(&mut candidate.outbox);
            let raw = if compact { compact_management_image(&mut candidate) } else { checkpoint_bytes(&candidate) };
            candidate.outbox = publications;
            let raw = raw?;
            let pending = PendingReduction { successor: ControlFloor { sequence, digest: digest.clone() },
                length: raw.len() as u64, sha256: hash(&raw) };
            if let Some(selected) = &self.reduction {
                require(*selected == pending, "recovery_required")?;
            } else {
                require(protected == self.floor, "recovery_required")?;
                let mut file = self.funded_file("reduction.image", pending.length, false)?;
                io(file.write_all(&raw))?;
                io(file.sync_all())?;
                self.poisoned = true;
                self.publish_reserved_floor(key, &self.floor_record(Some(pending.clone())))?;
                self.reduction = Some(pending);
            }
        } else {
            require(self.reduction.is_none(), "revocation_recovery_required")?;
            self.fund_reduction(image.len())?;
        }
        self.poisoned = true;
        fault("before_wal_prepare")?;
        self.checkpoint_wal()?;
        fault("after_wal_prepare")?;
        let t = sql(self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate))?;
        let actual: (i64, String) = sql(t.query_row(
            "SELECT sequence,digest FROM history ORDER BY sequence DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        require(
            actual == (self.floor.sequence as i64, self.floor.digest.clone()),
            "writer_fenced",
        )?;
        sql(t.execute(
            "INSERT INTO history VALUES(?1,?2,?3,?4,?5)",
            params![
                sequence as i64,
                self.floor.digest,
                digest,
                image,
                signed.signature
            ],
        ))?;
        update_projection(&t, Some(&self.state), &candidate)?;
        // Reclaim superseded full images in the same transaction. Keep the exact
        // protected anchor through DB-commit/floor ambiguity, including recovery
        // attempts whose DB history is ahead of that independent floor.
        fault("before_checkpoint")?;
        sql(t.execute(
            "DELETE FROM history WHERE sequence < ?1",
            params![protected.sequence as i64],
        ))?;
        let retained_capabilities = {
            let mut caps = BTreeSet::new();
            let mut query = sql(t.prepare("SELECT image FROM history ORDER BY sequence"))?;
            let mut rows = sql(query.query([]))?;
            while let Some(row) = sql(rows.next())? {
                let state = stored_checkpoint(&t, &sql(row.get::<_,Vec<u8>>(0))?, &mut caps)?;
                caps.extend(image_capabilities(&state)?);
            }
            caps
        };
        fault("after_checkpoint")?;
        fault("before_commit")?;
        sql(t.commit())?;
        #[cfg(test)]
        self.observations.committed(image.len());
        fault("after_commit")?;
        self.state = candidate;
        self.retained_capabilities = retained_capabilities;
        self.floor = ControlFloor { sequence, digest };
        fault("before_floor")?;
        self.write_floor(key)?;
        self.reduction = None;
        fault("after_floor")?;
        fault("before_wal_finish")?;
        self.checkpoint_wal()?;
        fault("after_wal_finish")?;
        self.lineage=lineage;
        self.configuration_observations=configuration_observations;
        self.poisoned = false;
        Ok(())
    }
    fn checkpoint_wal(&self) -> Result<()> {
        // Caller is poisoned until the native write, signed floor and this
        // maintenance all complete. Never bypass the held owner/custody fence.
        if let Some(admission)=&self.admission {admission.check().map_err(activation_error)?;}
        self.protected_fence(false)?;
        let wal=self.path.join("coordinator.sqlite3-wal");
        private_file(&wal)?;
        let before=io(fs::symlink_metadata(&wal))?;
        #[cfg(test)]
        let start={
            self.observations.wal_peak_bytes.set(self.observations.wal_peak_bytes.get().max(before.len()));
            std::time::Instant::now()
        };
        let (busy,frames,done):(i64,i64,i64)=sql(self.conn.query_row(
            "PRAGMA wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
        require(busy==0 && frames==done,"checkpoint_incomplete")?;
        private_file(&wal)?;
        let after=io(fs::symlink_metadata(&wal))?;
        require(before.dev()==after.dev() && before.ino()==after.ino() && after.len()==0,"writer_fenced")?;
        self.protected_fence(false)?;
        #[cfg(test)] {
            self.observations.wal_checkpoints.set(self.observations.wal_checkpoints.get()+1);
            self.observations.wal_checkpoint_ns.set(self.observations.wal_checkpoint_ns.get()+start.elapsed().as_nanos());
        }
        Ok(())
    }
    pub fn backup(&self, destination: &Path, backup_key: &Secret) -> Result<()> {
        self.fence()?;
        require(!destination.exists(), "recovery_required")?;
        let pages: i64 = sql(self.conn.query_row("PRAGMA page_count", [], |r| r.get(0)))?;
        let page_size: i64 = sql(self.conn.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
        require(
            pages
                .checked_mul(page_size)
                .is_some_and(|n| (1..=134_217_728).contains(&n)),
            "backup_capacity",
        )?;
        let mut target = sql(Connection::open_in_memory())?;
        let backup = sql(rusqlite::backup::Backup::new(&self.conn, &mut target))?;
        sql(backup.run_to_completion(32, Duration::from_millis(1), None))?;
        drop(backup);
        sql(target.execute_batch("PRAGMA journal_mode=DELETE"))?;
        let mut image = sql(target.serialize(rusqlite::MAIN_DB))?.to_vec();
        // SQLite deserialize requires rollback-mode header bytes even for a
        // consistent WAL backup (sqlite.org/c3ref/deserialize.html). Only this
        // private backup copy changes; original signed history bytes do not.
        require(
            image.len() >= 100 && &image[..16] == b"SQLite format 3\0",
            "backup_schema",
        )?;
        image[18] = 1;
        image[19] = 1;
        let marker = bytes(&self.marker)?;
        let floor = io(fs::read(self.protection.join("FLOOR")))?;
        let aad = [BACKUP, &marker, &floor].concat();
        let encrypted = seal_backup(&image, backup_key, &aad)?;
        private_dir(destination)?;
        create_file(&destination.join("FORMAT"), BACKUP)?;
        create_file(&destination.join("INSTALLATION"), &marker)?;
        create_file(&destination.join("FLOOR"), &floor)?;
        create_file(&destination.join("snapshot.aead"), &encrypted)?;
        Ok(())
    }
    /// Restore bytes only into a fresh root. The protected current marker/floor
    /// stays authoritative; stale snapshots cannot overwrite acknowledged state.
    /// A caller must still enter recovery before this restored root can issue.
    pub fn restore(backup: &Path, path: &Path, protection: &Path, key: &SigningKey,
        peer: &LocalPeer, recovery: &Secret, backup_key: &Secret) -> Result<Self> {
        Self::restore_inner(backup, path, protection, key, peer, recovery, backup_key, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn restore_admitted(backup: &Path, path: &Path, source: &Path, protection: &Path, key: &SigningKey,
        peer: &LocalPeer, recovery: &Secret, backup_key: &Secret, activation: &Path) -> Result<Self> {
        if path.exists() && let Ok(current)=protected_identity(path,protection,key)
            && let Some(intent)=restore_intent(path,&current.marker,&current.floor)? {
            require(current.marker.local_uid==peer.uid
                && current.recovery_verifier==recovery.verifier("recovery",&current.marker.authority),"authentication")?;
            private_file(&backup.join("snapshot.aead"))?;
            private_file(&backup.join("FLOOR"))?;
            let encrypted=io(fs::read(backup.join("snapshot.aead")))?;
            require(intent.source.database_binding.rsplitn(3,':').last()==source.to_str()
                && intent.backup_binding==binding(backup)? && intent.floor==current.floor
                && intent.backup_sha256==hash(&encrypted),"stale_restore")?;
            let aad=[BACKUP,&bytes(&intent.source)?,&io(fs::read(backup.join("FLOOR")))?].concat();
            let mut verified=open_backup(&encrypted,backup_key,&aad)?;verified.fill(0);
            let gate=WriterAdmission::open(activation,"authority",&activation_owner(&intent.source)).map_err(activation_error)?;
            gate.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)?;
            activation_floor(&gate,&intent.floor)?;
            let store=Self::open_checked(path,protection,key,false,|| {
                gate.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)
            })?;
            authorize_retained(&store.retained_capabilities,Some(&gate))?;
            require(store.state.installation.maintenance && store.state.installation.issuer_fenced
                && store.state.recovery_generation==intent.recovery_generation
                && store.state.installation.authority_generation==intent.authority_generation,"stale_restore")?;
            return Ok(store);
        }
        let (owner, floor) = Self::activation_identity(source, protection, key)?;
        let admission = WriterAdmission::open(activation, "authority", &owner).map_err(activation_error)?;
        activation_floor(&admission, &floor)?;
        admission.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)?;
        Self::restore_inner(backup, path, protection, key, peer, recovery, backup_key, Some((admission, owner)))
    }
    #[allow(clippy::too_many_arguments)]
    fn restore_inner(backup: &Path, path: &Path, protection: &Path, key: &SigningKey,
        peer: &LocalPeer, recovery: &Secret, backup_key: &Secret, admission: Option<(WriterAdmission,Value)>) -> Result<Self> {
        binding(backup)?;
        private_file(&backup.join("FORMAT"))?;
        require(
            io(fs::read(backup.join("FORMAT")))? == BACKUP,
            "unsupported_schema",
        )?;
        // Read the current recovery floor only after holding its writer lease.
        let _protected_lease = lease(protection, false)?;
        let anchor: Marker = read(&protection.join("INSTALLATION"))?;
        let current: ProtectedFloor =
            read::<Signed>(&protection.join("FLOOR"))?.verify(FLOOR_DOMAIN, &key.public_key())?;
        require(current.reduction.is_none(), "revocation_recovery_required")?;
        let marker = current.marker.clone();
        require(same_installation(&anchor, &marker), "recovery_required")?;
        require(
            marker.local_uid == peer.uid && marker.public_key == key.public_key(),
            "authentication",
        )?;
        require(
            current.marker == marker
                && current.recovery_verifier == recovery.verifier("recovery", &marker.authority),
            "authentication",
        )?;
        let saved: Marker = read(&backup.join("INSTALLATION"))?;
        require(saved == marker, "recovery_required")?;
        private_file(&backup.join("snapshot.aead"))?;
        let mut source = sql(Connection::open_in_memory())?;
        let aad = [
            BACKUP,
            &bytes(&saved)?,
            &io(fs::read(backup.join("FLOOR")))?,
        ]
        .concat();
        let encrypted=io(fs::read(backup.join("snapshot.aead")))?;
        let backup_sha256=hash(&encrypted);
        let mut image = open_backup(&encrypted, backup_key, &aad)?;
        sql(source.deserialize_read_exact(rusqlite::MAIN_DB, image.as_slice(), image.len(), true))?;
        image.fill(0);
        sql(source.execute_batch("PRAGMA trusted_schema=OFF"))?;
        schema(&source).map_err(|_| "backup_schema")?;
        let (state, floor, retained_capabilities) = history(
            &source,
            &marker.authority,
            &marker.public_key,
            &current.floor,
        )?;
        require(
            floor == current.floor
                && state.installation.maintenance
                && state.installation.issuer_fenced,
            "recovery_required",
        )?;
        // A new inode-bound root needs a lifecycle recovery transition that
        // binds its new owner before it becomes an operational v2 domain.
        // Legacy restore bytes and behavior are unchanged.
        if let Some((gate, owner)) = &admission {
            require(*owner == activation_owner(&marker), "activation_owner")?;
            activation_floor(gate, &floor)?;
            gate.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)?;
            authorize_retained(&retained_capabilities, Some(gate))?;
        } else { require(!needs_activation(&retained_capabilities), "activation_restore_required")?; }
        // Planned restore requires the old writer root to be stopped and fenced.
        let old_path = PathBuf::from(
            marker
                .database_binding
                .rsplitn(3, ':')
                .last()
                .ok_or("recovery_required")?,
        );
        if admission.is_none() {require(restore_intent(&old_path,&marker,&current.floor)?.is_none(),"activation_restore_required")?;}
        // flock needs a descriptor, not write access to the stopped old root.
        private_file(&old_path.join("writer.lock"))?;
        let _old_writer = io(OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(old_path.join("writer.lock")))?;
        _old_writer.try_lock().map_err(|_| "writer_busy")?;
        if let Some((gate, owner)) = &admission {
            gate.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)?;
            let protected = protected_identity(&old_path, protection, key)?;
            require(activation_owner(&protected.marker) == *owner && protected.floor == floor, "activation_owner")?;
        }
        require(path != old_path, "recovery_required")?;
        let _new_lease=if admission.is_some() {
            require(!path.starts_with(&old_path) && !old_path.starts_with(path)
                && !path.starts_with(protection) && !protection.starts_with(path)
                && !path.starts_with(backup) && !backup.starts_with(path),"restore_destination")?;
            let created_destination=!path.exists();
            if created_destination {private_dir(path)?;}
            let intent=RestoreIntent{schema:"climax.authority-restore-intent/1".into(),source:marker.clone(),floor:floor.clone(),
                destination_binding:binding(path)?,backup_binding:binding(backup)?,backup_sha256,
                recovery_generation:state.recovery_generation,authority_generation:state.installation.authority_generation};
            // An existing empty/preexisting directory is not ours without signed
            // intent. A crash before this file requires a different fresh target.
            if !path.join("RESTORE-INTENT").exists() {
                require(created_destination,"restore_intent_required")?;
                create_file(&path.join("RESTORE-INTENT"),&bytes(&key.sign(RESTORE_DOMAIN,&intent)?)?)?;
            }
            fault("restore_after_intent")?;
            restore_stage(path,&intent,key)?
        } else {
            require(!path.exists(),"recovery_required")?;private_dir(path)?;lease(path,true)?
        };
        create_file(&path.join("FORMAT"), FORMAT)?;
        let mut target = connect(path, true)?;
        io(fs::set_permissions(path.join("coordinator.sqlite3"),fs::Permissions::from_mode(0o600)))?;
        let copy = sql(rusqlite::backup::Backup::new(&source, &mut target))?;
        sql(copy.run_to_completion(32, Duration::from_millis(1), None))?;
        drop(copy);
        fault("restore_after_copy")?;
        let mut next = marker.clone();
        next.database_binding = binding(path)?;
        sql(target.execute(
            "UPDATE identity SET binding=?1",
            params![next.database_binding],
        ))?;
        drop(target);
        io(fs::set_permissions(
            path.join("coordinator.sqlite3"),
            fs::Permissions::from_mode(0o600),
        ))?;
        let mut protected = current;
        protected.marker = next;
        let temp = protection.join(format!(
            ".restore-{}",
            super::super::control::auth::random_id()?
        ));
        create_file(&temp, &bytes(&key.sign(FLOOR_DOMAIN, &protected)?)?)?;
        fault("restore_before_floor")?;
        io(fs::rename(&temp, protection.join("FLOOR")))?;
        io(File::open(protection))?
            .sync_all()
            .map_err(|_| "recovery_required")?;
        fault("restore_after_floor")?;
        drop(_new_lease);
        drop(_protected_lease);
        Self::open_checked(path, protection, key, false, || {
            if let Some((gate,_))=&admission {
                gate.require_recovery_capability("authority-recovery/1",RESTORE_CAPABILITY).map_err(activation_error)?;
            }
            Ok(())
        })
    }
}
#[cfg(test)]
thread_local! {static RESTORE_FAULT: std::cell::Cell<Option<&'static str>>=const {std::cell::Cell::new(None)};}
#[cfg(test)]
pub(crate) fn with_restore_fault<T>(stage:&'static str, action:impl FnOnce()->T)->T {
    struct Reset(Option<&'static str>);
    impl Drop for Reset {fn drop(&mut self){RESTORE_FAULT.with(|fault|fault.set(self.0));}}
    let reset=Reset(RESTORE_FAULT.with(|fault|fault.replace(Some(stage))));
    let result=action();drop(reset);result
}
fn fault(stage: &str) -> Result<()> {
    #[cfg(test)]
    {
        // A test parent waits for this exact cut, then SIGKILLs only its child.
        // No fake successful commit and no production process-control hook.
        if std::env::var("CLIMAX_CONTROL_BARRIER").as_deref() == Ok(stage) {
            use std::io::{Read, Write};
            println!("CLIMAX_CONTROL_BARRIER_READY:{stage}");
            std::io::stdout().flush().expect("flush crash barrier");
            let mut byte=[0u8;1];
            loop {std::io::stdin().read_exact(&mut byte).expect("parent owns crash barrier");}
        }
        if RESTORE_FAULT.with(|fault|fault.get()==Some(stage)) {return Err("recovery_required");}
        if std::env::var("CLIMAX_CONTROL_CRASH").as_deref() == Ok(stage) {
            std::process::exit(86);
        }
        if std::env::var("CLIMAX_CONTROL_FAULT").as_deref() == Ok(stage) {
            return Err("recovery_required");
        }
    }
    let _ = stage;
    Ok(())
}

fn seal_backup(image: &[u8], key: &Secret, aad: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.expose()).map_err(|_| "crypto")?);
    let random = Secret::random()?;
    let nonce: [u8; 12] = random.expose()[..12].try_into().unwrap();
    let mut payload = image.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut payload,
    )
    .map_err(|_| "crypto")?;
    let mut out = nonce.to_vec();
    out.extend(payload);
    Ok(out)
}
fn open_backup(image: &[u8], key: &Secret, aad: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    require((28..=134_217_756).contains(&image.len()), "backup_capacity")?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.expose()).map_err(|_| "crypto")?);
    let nonce: [u8; 12] = image[..12].try_into().unwrap();
    let mut payload = image[12..].to_vec();
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut payload,
        )
        .map_err(|_| "authentication")?
        .len();
    payload.truncate(length);
    Ok(payload)
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeSet};
    struct Gate { allowed: BTreeSet<&'static str>, calls: RefCell<Vec<String>>, recovery_only: bool }
    impl CapabilityAdmission for Gate {
        fn read(&self, name: &str) -> Result<()> { require(self.allowed.contains(name), "activation_capability") }
        fn write(&self, name: &str) -> Result<()> {
            self.calls.borrow_mut().push(name.into());
            require(!self.recovery_only, "recovery_only")?;
            require(self.allowed.contains(name), "activation_capability")
        }
        fn recovery(&self, name: &str) -> Result<()> {
            self.calls.borrow_mut().push(name.into());
            require(self.allowed.contains(name), "activation_recovery")
        }
    }
    fn gate() -> Gate { Gate {allowed:BTreeSet::from(["control-authority/2", "configuration/3",
        "owner-connection/4", "provider-verified-local-session/1", "authority-recovery/1"]),
        calls:RefCell::new(Vec::new()), recovery_only:false} }
    fn state() -> State { State::new("a".repeat(32), 1000, "b".repeat(64), vec![3;32]) }
    #[test]
    fn compact_management_history_restores_every_original_and_refuses_missing_evidence() {
        let mut state = state();
        state.installation.control_revision = 257;
        for revision in 1u64..=257 {
            let result = crate::control::model::ManagementResult {
                schema: "climax.management-result/1".into(), actor: "original-owner".into(),
                request_id: format!("request-{revision}"), change_digest: hash(&revision.to_be_bytes()),
                expected_revision: revision - 1, committed_revision: revision, object_ids: vec![format!("object-{revision}")],
            };
            state.results.insert(State::result_key(&result.actor, &result.request_id), result);
        }
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SQL).unwrap();
        let t = conn.transaction().unwrap();
        projection(&t, &state).unwrap();
        t.commit().unwrap();
        let full = checkpoint_bytes(&state).unwrap();
        let checkpoint = compact_management_image(&mut state).unwrap();
        assert_eq!(checkpoint_bytes(&state).unwrap(), full);
        assert!(checkpoint.len() * 4 < full.len());
        assert!(matches!(checkpoint_read(&checkpoint), Err("incompatible_reader")));
        let mut caps = BTreeSet::new();
        let restored = stored_checkpoint(&conn, &checkpoint, &mut caps).unwrap();
        assert_eq!(restored, state);
        assert!(caps.contains(ARCHIVE_CAPABILITY));
        assert!(authorize_retained(&caps, Some(&gate())).is_err());
        let key = State::result_key("original-owner", "request-1");
        assert_eq!(restored.results[&key].object_ids, ["object-1"]);
        // A later result with the same cutoff revision is outside this predecessor prefix.
        let mut later = state.clone();
        let mut receipt = later.results[&key].clone();
        receipt.request_id = "later".into();
        receipt.committed_revision = 257;
        later.results.insert(State::result_key(&receipt.actor, &receipt.request_id), receipt);
        let t = conn.transaction().unwrap();
        update_projection(&t, Some(&state), &later).unwrap();
        t.commit().unwrap();
        assert_eq!(stored_checkpoint(&conn, &checkpoint, &mut caps).unwrap(), state);
        for sql in ["UPDATE management SET digest='foreign' WHERE request='request-1'",
            "UPDATE management SET result=(SELECT result FROM management WHERE request='request-2') WHERE request='request-1'",
            "DELETE FROM management WHERE request='request-1'"] {
            let t = conn.transaction().unwrap();
            t.execute(sql, []).unwrap();
            assert!(matches!(stored_checkpoint(&t, &checkpoint, &mut caps),Err("recovery_required")));
            t.rollback().unwrap();
        }
        eprintln!("257 receipts: full {} bytes, compact {} bytes",full.len(),checkpoint.len());
    }
    #[test]
    fn indexed_v3_requires_explicit_reader_writer_and_preserved_recovery_version() {
        let old=state();let mut next=old.clone();next.installation.control_revision=1;
        next.session_continuity_revision=Some(1);next.session_continuity_version=Some(3);
        let caps=image_capabilities(&next).unwrap();assert!(caps.contains("session-continuity/3"));
        let mut gate=gate();gate.allowed.extend(["session-continuity/1","session-continuity/2"]);
        assert_eq!(authorize_retained(&caps,Some(&gate)),Err("activation_capability"));
        assert_eq!(authorize_capabilities(&old,&next,false,Some(&gate)),Err("activation_capability"));
        gate.allowed.insert("session-continuity/3");authorize_retained(&caps,Some(&gate)).unwrap();
        authorize_capabilities(&old,&next,false,Some(&gate)).unwrap();
        let mut recovery=next.clone();recovery.recovery_open=true;recovery.installation.maintenance=true;
        recovery.installation.issuer_fenced=true;recovery.recovery_generation+=1;recovery.installation.control_revision+=1;
        recovery_preserves_formats(&next,&recovery).unwrap();recovery.session_continuity_version=Some(2);
        assert_eq!(recovery_preserves_formats(&next,&recovery),Err("recovery_capability_expansion"));
        assert_eq!(recovery.successor(&next),Err("recovery_required"));
    }
    #[test]
    fn prospective_coexistence_requires_v2_read_write_and_preserved_recovery_marker() {
        let old = state();let mut next = old.clone();
        next.installation.control_revision = 1;
        next.session_continuity_revision = Some(1);next.session_continuity_version = Some(2);
        let caps = image_capabilities(&next).unwrap();
        assert!(caps.contains("session-continuity/2"));
        assert!(!caps.contains("session-continuity/1"));
        let mut gate = gate();gate.allowed.insert("session-continuity/1");
        assert_eq!(authorize_retained(&caps, Some(&gate)), Err("activation_capability"), "old reader is barred");
        assert_eq!(authorize_capabilities(&old, &next, false, Some(&gate)), Err("activation_capability"), "old writer is barred");
        gate.allowed.insert("session-continuity/2");
        authorize_retained(&caps, Some(&gate)).unwrap();
        authorize_capabilities(&old, &next, false, Some(&gate)).unwrap();
        let mut recovery = next.clone();recovery.recovery_open = true;
        recovery.installation.maintenance = true;recovery.installation.issuer_fenced = true;
        recovery.recovery_generation += 1;recovery.installation.control_revision += 1;
        recovery_preserves_formats(&next, &recovery).unwrap();
        recovery.session_continuity_version = None;
        assert_eq!(recovery_preserves_formats(&next, &recovery), Err("recovery_capability_expansion"));
        let mut frozen = next.clone();frozen.session_continuity_version = None;
        assert_eq!(required_capabilities(&frozen), BTreeSet::from(["session-continuity/1"]), "old signed images retain their exact format fact");
        let image = checkpoint_bytes(&next).unwrap();
        assert_eq!(checkpoint_read(&image).unwrap(), next);
    }
    fn configured(schema: &str) -> State {
        let mut s=state();
        s.configuration=Some(serde_json::from_value(json!({"desired_revision":0,"components":{},"desired":{
            "schema":schema,"connections":{},"profiles":{},"diagnostics":{"enabled":true,"max_events":10,"retention_ms":1000}}})).unwrap());
        s
    }
    #[test]
    fn pure_inspection_configuration_is_exact_canonical_desired_metadata_only() {
        assert_eq!(inspection_configuration(&state()).unwrap(), Value::Null);
        let mut s = configured("climax.configuration/3");
        s.installation.control_revision = 7;
        s.configuration.as_mut().unwrap().desired_revision = 3;
        // Independently calculated from Python's canonical ASCII document.
        let expected = json!({"desired_revision":3,
            "desired_sha256":"44cd7f557a192ee61ba338cb1c77c766001c0998379500cc418e67c110cae457"});
        assert_eq!(inspection_configuration(&s).unwrap(), expected);
        s.last_now_ms += 100;
        s.installation.control_revision += 1;
        assert_eq!(inspection_configuration(&s).unwrap(), expected);
        s.configuration.as_mut().unwrap().desired_revision += 1;
        let revised = inspection_configuration(&s).unwrap();
        assert_eq!(revised["desired_sha256"], expected["desired_sha256"]);
        assert_eq!(revised["desired_revision"], 4);
        assert_eq!(revised.as_object().unwrap().len(), 2);
    }
    #[test]
    fn pure_inspection_configuration_changes_only_with_desired_document_or_revision() {
        let mut s = configured("climax.configuration/3");
        let before = checkpoint_bytes(&s).unwrap();
        let first = inspection_configuration(&s).unwrap();
        assert_eq!(checkpoint_bytes(&s).unwrap(), before, "inspection helper mutated source");
        s.configuration.as_mut().unwrap().desired.diagnostics.max_events += 1;
        let second = inspection_configuration(&s).unwrap();
        assert_ne!(first["desired_sha256"], second["desired_sha256"]);
        assert_eq!(first["desired_revision"], second["desired_revision"]);
        assert!(second.get("desired").is_none());
        assert!(second.get("settings").is_none());
    }
    fn provider() -> State {
        let mut s=configured("climax.configuration/3");
        s.local_admissions.insert("a".into(),serde_json::from_value(json!({
            "request":{"id":"a","application":"app","application_generation":1,"peer_uid":1001,"principal":"p","access_binding":"b",
                "expires_ms":1000,"max_session_ms":100,"owner_connection":{"schema":"climax.owner-connection/4","app_id":"app",
                "boundary_ref":"edge","context_digest":"c".repeat(64),"provider":"cloudflare_tunnel","connection_id":"one","generation":1}},
            "authority_generation":1,"credential_generation":1,"principal_generation":"1","membership_revision":"1","link_id":"l",
            "link_generation":"1","issued_ms":10,"creation_revision":1,"revocation_revision":null})).unwrap());
        s.sessions.insert("s".into(),serde_json::from_value(json!({"schema":"climax.application-session/2","verifier":"d".repeat(64),
            "authority_id":"a".repeat(32),"authority_generation":1,"principal_id":"p","principal_generation":"1","membership_revision":"1",
            "link_id":"l","link_generation":"1","profile_id":"native-local","profile_generation":"1","application":"app","application_generation":1,
            "application_session":"s","session_generation":1,"ceiling":["identity.self"],"issued_ms":10,"expires_ms":100,
            "provider_expires_ms":100,"creation_revision":1,"revocation_revision":null,"local_admission":"a"})).unwrap());
        s
    }
    #[test]
    fn pure_inspection_distinguishes_future_reader_corruption_and_resources() {
        let original=state();let bytes=checkpoint_bytes(&original).unwrap();
        assert!(checkpoint_read(&bytes).is_ok());
        let mut future=serde_json::to_value(&original).unwrap();future["schema"]=json!("climax.control-authority/999");
        assert!(matches!(checkpoint_read(&serde_json::to_vec(&future).unwrap()),Err("incompatible_reader")));
        future=serde_json::to_value(&original).unwrap();future["future_permission"]=json!({"opaque":true});
        assert!(matches!(checkpoint_read(&serde_json::to_vec(&future).unwrap()),Err("incompatible_reader")));
        future=serde_json::to_value(&original).unwrap();future["installation"]["mode"]=json!("future-mode");
        assert!(matches!(checkpoint_read(&serde_json::to_vec(&future).unwrap()),Err("incompatible_reader")));
        assert!(matches!(checkpoint_read(b"not JSON"),Err("recovery_required")));
        future=serde_json::to_value(&original).unwrap();future["last_now_ms"]=json!("invalid-number");
        assert!(matches!(checkpoint_read(&serde_json::to_vec(&future).unwrap()),Err("recovery_required")));
        assert_eq!(io::<()>(Err(std::io::Error::from_raw_os_error(rustix::io::Errno::MFILE.raw_os_error()))),Err("snapshot_resource_exhausted"));
        assert_eq!(io::<()>(Err(std::io::Error::from_raw_os_error(rustix::io::Errno::IO.raw_os_error()))),Err("snapshot_inconclusive"));
        assert_eq!(inspection_sql::<()>(Err(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),None))),Err("snapshot_resource_exhausted"));
        assert_eq!(inspection_sql::<()>(Err(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),None))),Err("snapshot_inconclusive"));
        assert_eq!(inspection_sql::<()>(Err(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),None))),Err("recovery_required"));
    }
    #[test]
    fn recovery_metadata_only_allows_monotonic_clock_and_existing_host_expiry() {
        let mut old=provider();old.last_now_ms=10;
        let key=SigningKey::ephemeral().unwrap();
        let signed=key.sign("fixture",&json!({})).unwrap();
        let host=HostRecord {registration:HostRegistration {enrollment:json!({}),evidence_key:key.public_key(),
            channel_fingerprint:"a".repeat(64),supported_modes:BTreeSet::from(["online".into()]),consent:signed,
            challenge:"fixture".into(),expires_ms:100},revoked:false,revocation_update:None,last_application_observed_ms:None,
            accepted_generation:Some(1),applied_revision:Some(1),applied_digest:Some("b".repeat(64)),last_evidence_expiry_ms:Some(20),policy_lease_retained:None};
        old.hosts.insert("host".into(),host);
        let mut next=old.clone();next.last_now_ms=11;next.hosts.get_mut("host").unwrap().last_evidence_expiry_ms=Some(21);
        recovery_metadata_delta(&old,&next).unwrap();
        for kind in ["clock","expiry","configuration","session","host","generation","policy"] {
            let mut changed=next.clone();match kind {
                "clock"=>changed.last_now_ms=9,
                "expiry"=>changed.hosts.get_mut("host").unwrap().last_evidence_expiry_ms=Some(19),
                "configuration"=>changed.configuration=None,
                "session"=>{changed.sessions.clear();},
                "host"=>{changed.hosts.insert("new".into(),changed.hosts["host"].clone());},
                "generation"=>changed.hosts.get_mut("host").unwrap().accepted_generation=Some(2),
                _=>changed.installation.control_revision+=1,
            }
            assert!(recovery_metadata_delta(&old,&changed).is_err(),"{kind}");
        }
        assert_eq!(old.last_now_ms,10);assert_eq!(old.hosts["host"].last_evidence_expiry_ms,Some(20));
    }
    fn group_state(retired: bool) -> State {
        let mut state = state();
        state.installation.initialized = true;
        state.installation.control_revision = 1;
        let group = serde_json::from_value(json!({"definition":{"id":"readers","display_name":"Readers",
            "members":[],"access":{},"entitlements":{}},"retired":retired,"changed_revision":1,
            "grants":{},"owned_access":{},"owned_entitlements":{}})).unwrap();
        state.groups.insert("readers".into(),group);
        state
    }
    #[test]
    fn pure_permission_group_reader_writer_and_retired_history_capability() {
        let old = state();
        for retired in [false,true] {
            let next = group_state(retired); next.validate().unwrap();
            let caps = image_capabilities(&next).unwrap();
            assert_eq!(caps,BTreeSet::from(["control-authority/2","permission-group/1"]));
            assert_eq!(authorize_retained(&caps,None),Err("activation_required"));
            assert_eq!(authorize_capabilities(&old,&next,false,None),Err("activation_required"));
            let mut gate = gate();
            assert_eq!(authorize_retained(&caps,Some(&gate)),Err("activation_capability"));
            assert_eq!(authorize_capabilities(&old,&next,false,Some(&gate)),Err("activation_capability"));
            gate.allowed.insert("permission-group/1");
            authorize_retained(&caps,Some(&gate)).unwrap();
            authorize_capabilities(&old,&next,false,Some(&gate)).unwrap();
            let image = checkpoint_bytes(&next).unwrap();
            assert_eq!(checkpoint_read(&image).unwrap(),next);
        }
        let bytes = checkpoint_bytes(&old).unwrap();
        assert!(!String::from_utf8(bytes.clone()).unwrap().contains("\"groups\""));
        assert_eq!(checkpoint_bytes(&checkpoint_read(&bytes).unwrap()).unwrap(),bytes);
    }
    #[test]
    fn pure_permission_group_recovery_cannot_edit_or_remove_provenance() {
        let old = group_state(true); let mut next = old.clone();
        next.recovery_open=true;next.installation.maintenance=true;next.installation.issuer_fenced=true;
        next.recovery_generation+=1;next.installation.control_revision+=1;
        recovery_preserves_formats(&old,&next).unwrap();
        next.groups.clear();
        assert_eq!(recovery_preserves_formats(&old,&next),Err("recovery_capability_expansion"));
    }
    #[test]
    fn pure_gate_requires_each_current_configuration_and_provider_format() {
        let old=state();
        assert!(authorize_capabilities(&old,&old,false,None).is_ok());
        let next=provider(); let before=checkpoint_bytes(&next).unwrap();
        assert_eq!(authorize_capabilities(&old,&next,false,None),Err("activation_required"));
        for absent in ["control-authority/2","configuration/3","owner-connection/4","provider-verified-local-session/1"] {
            let mut gate=gate(); gate.allowed.remove(absent);
            assert_eq!(authorize_capabilities(&old,&next,false,Some(&gate)),Err("activation_capability"),"{absent}");
        }
        let gate=gate(); authorize_capabilities(&old,&next,false,Some(&gate)).unwrap();
        assert_eq!(*gate.calls.borrow(),vec!["control-authority/2","configuration/3","owner-connection/4","provider-verified-local-session/1"]);
        assert_eq!(checkpoint_bytes(&next).unwrap(),before);
    }
    #[test]
    fn pure_gate_retained_records_still_require_their_reader_capability() {
        let mut retained=provider();retained.configuration=None;
        assert_eq!(required_capabilities(&retained),BTreeSet::from(["owner-connection/4","provider-verified-local-session/1"]));
        retained.sessions.clear();assert_eq!(required_capabilities(&retained),BTreeSet::from(["owner-connection/4"]));
        retained.local_admissions.clear();assert!(required_capabilities(&retained).is_empty());
        // Existing provider-backed remote sessions already carried expiry in
        // application-session/1; that historical field is not a new local format.
        let mut remote=provider().sessions.values().next().unwrap().clone();
        remote.schema="climax.application-session/1".into();remote.local_admission=None;
        retained.sessions.insert("historical-remote".into(),remote);
        assert!(required_capabilities(&retained).is_empty());
    }
    #[test]
    fn pure_signed_history_retains_read_capability_after_configuration_removed() {
        let key = SigningKey::ephemeral().unwrap();
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SQL).unwrap();
        let mut prior = String::new();
        let mut expected = Vec::new();
        for (sequence, present) in [false, true, false].iter().enumerate() {
            let mut state = if *present {configured("climax.configuration/3")} else {state()};
            state.installation.signing_key = key.public_key();
            state.installation.control_revision = sequence as u64;
            state.validate().unwrap();
            let image = checkpoint_bytes(&state).unwrap();
            let digest = chain(&prior, &image);
            let signed = key.sign(DOMAIN, &commitment(&state.installation.authority_id, sequence as u64, &prior, &digest)).unwrap();
            let t = conn.transaction().unwrap();
            t.execute("INSERT INTO history VALUES(?1,?2,?3,?4,?5)", params![sequence as i64, prior, digest, image, signed.signature]).unwrap();
            projection(&t, &state).unwrap(); t.commit().unwrap();
            prior = digest; expected.push(image);
        }
        let floor = ControlFloor {sequence:2,digest:prior};
        let (latest, found, caps) = history(&conn, &"a".repeat(32), &key.public_key(), &floor).unwrap();
        assert_eq!(found,floor);
        assert!(latest.configuration.is_none());
        assert_eq!(checkpoint_bytes(&latest).unwrap(),expected[2]);
        assert_eq!(caps,BTreeSet::from(["control-authority/2","configuration/3"]));
        assert_eq!(authorize_retained(&caps,None),Err("activation_required"));
        // Current configuration may be absent from the latest image, but the
        // retained signed anchor still requires its reader capability.
        conn.execute("DELETE FROM history WHERE sequence < 1",[]).unwrap();
        let (_,_,retained) = history(&conn,&"a".repeat(32),&key.public_key(),&floor).unwrap();
        assert_eq!(retained,caps);
        assert!(required_capabilities(&latest).is_empty());
        assert_eq!(authorize_capabilities(&configured("climax.configuration/3"),&latest,false,None),Err("activation_required"));
        let gate=gate();
        authorize_retained(&retained,Some(&gate)).unwrap();
        // Once compaction no longer retains a configuration, inspecting the
        // configuration-free current image needs only the authority reader.
        conn.execute("DELETE FROM history WHERE sequence < 2",[]).unwrap();
        let (_,_,configuration_free) = history(&conn,&"a".repeat(32),&key.public_key(),&floor).unwrap();
        assert_eq!(configuration_free,BTreeSet::from(["control-authority/2"]));
        authorize_retained(&configuration_free,None).unwrap();
        assert_eq!(conn.query_row("SELECT image FROM history",[],|row|row.get::<_,Vec<u8>>(0)).unwrap(),expected[2]);
    }
    #[test]
    fn pure_image_capabilities_reject_unsupported_desired_without_reinterpreting_other_state() {
        for schema in ["climax.configuration/1","climax.configuration/2","climax.configuration/999"] {
            assert_eq!(image_capabilities(&configured(schema)),Err("incompatible_reader"));
        }
        let mut current=configured("climax.configuration/3");
        // Authenticated historical format extraction does not run today's
        // policy validator against unrelated recorded workflow semantics.
        current.configuration.as_mut().unwrap().desired.diagnostics.max_events=0;
        assert!(current.validate().is_err());
        assert_eq!(image_capabilities(&current).unwrap(),BTreeSet::from(["control-authority/2","configuration/3"]));
        let mut provider=provider();provider.configuration=None;
        assert_eq!(image_capabilities(&provider).unwrap(),BTreeSet::from([
            "control-authority/2","owner-connection/4","provider-verified-local-session/1"]));
    }
    #[test]
    fn pure_signed_prior_desired_versions_reject_as_incompatible_readers() {
        let key=SigningKey::ephemeral().unwrap();
        for schema in ["climax.configuration/1","climax.configuration/2"] {
            let conn=Connection::open_in_memory().unwrap();conn.execute_batch(SQL).unwrap();
            let mut old=configured(schema);old.installation.signing_key=key.public_key();
            let image=checkpoint_bytes(&old).unwrap();let digest=chain("",&image);
            let signed=key.sign(DOMAIN,&commitment(&old.installation.authority_id,0,"",&digest)).unwrap();
            conn.execute("INSERT INTO history VALUES(?1,?2,?3,?4,?5)",params![0,"",digest,image,signed.signature]).unwrap();
            let floor=ControlFloor{sequence:0,digest};
            assert!(matches!(history(&conn,&old.installation.authority_id,&key.public_key(),&floor),Err("incompatible_reader")),"{schema}");
        }
    }
    #[test]
    fn pure_gate_recovery_uses_explicit_verb_and_rejects_format_expansion() {
        let old=provider();let mut next=old.clone();next.recovery_open=true;next.recovery_generation+=1;
        next.installation.maintenance=true;next.installation.issuer_fenced=true;next.installation.control_revision+=1;
        next.revoke_sessions(None,None,None);
        let mut gate=gate();gate.recovery_only=true;
        assert_eq!(authorize_capabilities(&old,&next,false,Some(&gate)),Err("recovery_only"));
        authorize_capabilities(&old,&next,true,Some(&gate)).unwrap();
        assert_eq!(gate.calls.borrow().last().unwrap(),"authority-recovery/1");
        for field in ["configuration","admission","session","revocation","recovery_generation"] {
            let mut altered=next.clone();
            match field {
                "configuration"=>altered.configuration.as_mut().unwrap().desired_revision+=1,
                "admission"=>altered.local_admissions.get_mut("a").unwrap().request.max_session_ms+=1,
                "session"=>{altered.sessions.insert("new".into(),altered.sessions["s"].clone());},
                "revocation"=>altered.sessions.get_mut("s").unwrap().expires_ms+=1,
                _=>altered.recovery_generation-=1,
            }
            assert_eq!(authorize_capabilities(&old,&altered,true,Some(&gate)),Err("recovery_capability_expansion"),"{field}");
        }
        gate.allowed.remove("authority-recovery/1");
        assert_eq!(authorize_capabilities(&old,&next,true,Some(&gate)),Err("activation_recovery"));
    }
}

#[cfg(test)]
mod restoration_tests {
    use super::*;
    use std::collections::BTreeMap;
    fn fixture() -> (PathBuf,RestoreIntent,SigningKey) {
        let root=std::env::temp_dir().join(format!("climax-restore-intent-{}",crate::control::auth::random_id().unwrap()));
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(),0o700).create(&root).unwrap();
        let key=SigningKey::ephemeral().unwrap();
        let marker=Marker{schema:SCHEMA.into(),authority:"a".repeat(32),public_key:key.public_key(),database_binding:"/original:1:2".into(),
            protection_binding:"/protected:3:4".into(),local_uid:rustix::process::geteuid().as_raw()};
        let intent=RestoreIntent{schema:"climax.authority-restore-intent/1".into(),source:marker,floor:ControlFloor{sequence:3,digest:"b".repeat(64)},
            destination_binding:binding(&root).unwrap(),backup_binding:"/backup:5:6".into(),backup_sha256:"c".repeat(64),recovery_generation:1,authority_generation:2};
        create_file(&root.join("RESTORE-INTENT"),&bytes(&key.sign(RESTORE_DOMAIN,&intent).unwrap()).unwrap()).unwrap();
        (root,intent,key)
    }
    fn files(root:&Path) -> BTreeMap<String,Vec<u8>> {
        fs::read_dir(root).unwrap().map(|row|{let row=row.unwrap();(row.file_name().into_string().unwrap(),fs::read(row.path()).unwrap())}).collect()
    }
    #[test]
    fn pure_restore_retry_recreates_only_signed_inode_bound_staging() {
        let (root,intent,key)=fixture();
        create_file(&root.join("FORMAT"),b"partial").unwrap();create_file(&root.join("coordinator.sqlite3"),b"partial database").unwrap();
        create_file(&root.join("coordinator.sqlite3-wal"),b"partial WAL").unwrap();
        let lock=restore_stage(&root,&intent,&key).unwrap();let inode=lock.metadata().unwrap().ino();
        assert_eq!(files(&root).keys().cloned().collect::<Vec<_>>(),vec!["RESTORE-INTENT","writer.lock"]);
        drop(lock);create_file(&root.join("coordinator.sqlite3"),b"another interrupted copy").unwrap();
        let lock=restore_stage(&root,&intent,&key).unwrap();assert_eq!(lock.metadata().unwrap().ino(),inode);drop(lock);
        let mut rebound=intent.source.clone();rebound.database_binding=intent.destination_binding.clone();
        assert!(restore_intent(&root,&rebound,&intent.floor).unwrap().is_some());
        let mut stale=intent.floor.clone();stale.sequence-=1;assert!(restore_intent(&root,&rebound,&stale).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn pure_restore_retry_rejects_unknown_files_wrong_backup_and_hardlinks_without_cleanup() {
        let (root,intent,key)=fixture();create_file(&root.join("coordinator.sqlite3"),b"owned partial").unwrap();
        create_file(&root.join("unrelated"),b"keep me").unwrap();let before=files(&root);
        assert!(matches!(restore_stage(&root,&intent,&key),Err("restore_staging_changed")));assert_eq!(files(&root),before);
        fs::remove_file(root.join("unrelated")).unwrap();let before=files(&root);
        let mut wrong=intent.clone();wrong.backup_sha256="d".repeat(64);
        assert!(matches!(restore_stage(&root,&wrong,&key),Err("restore_staging_changed")));assert_eq!(files(&root),before);
        let link=root.with_extension("external");fs::hard_link(root.join("coordinator.sqlite3"),&link).unwrap();
        assert!(matches!(restore_stage(&root,&intent,&key),Err("restore_staging_changed")));assert_eq!(files(&root),before);
        assert_eq!(fs::read(&link).unwrap(),b"owned partial");fs::remove_file(link).unwrap();fs::remove_dir_all(root).unwrap();
    }
}
#[cfg(test)]
#[path = "../../../ipc/tests/support/activation_fixture.rs"]
mod preflight_activation_fixture;

#[cfg(test)]
mod preflight_tests {
    use super::*;
    use std::collections::BTreeMap;
    thread_local! { static PROBE:std::cell::RefCell<Option<Box<dyn FnOnce()>>>=const {std::cell::RefCell::new(None)}; }
    pub(super) fn after_inspection() {if let Some(probe)=PROBE.with(|slot|slot.borrow_mut().take()){probe();}}
    struct Fixture { root:PathBuf, path:PathBuf, protection:PathBuf, key:SigningKey }
    impl Fixture {
        fn new()->Self { Self::with_verifier("b".repeat(64)) }
        fn with_verifier(verifier: String)->Self {
            let parent=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit qualified filesystem scratch"));
            let root=parent.join(format!("authority-preflight-{}",crate::control::auth::random_id().unwrap()));
            fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
            let path=root.join("db");let protection=root.join("protected");let key=SigningKey::ephemeral().unwrap();
            let state=State::new("a".repeat(32),rustix::process::geteuid().as_raw(),verifier,key.public_key());
            // This deliberately retains the real filesystem qualification guard.
            // tmpfs/overlay is not a substitute for ext4/xfs/btrfs evidence.
            drop(ControlStore::create(&path,&protection,state,&key).unwrap());
            Self{root,path,protection,key}
        }
        fn image(&self)->BTreeMap<String,Value> {Self::image_at(&self.root)}
        fn image_at(root:&Path)->BTreeMap<String,Value> {
            fn visit(root:&Path,path:&Path,images:&mut BTreeMap<String,Value>) {
                let m=fs::symlink_metadata(path).unwrap();
                let content=if m.is_file(){json!(hash(&fs::read(path).unwrap()))}else{Value::Null};
                images.insert(path.strip_prefix(root).unwrap().to_string_lossy().into(),json!({"dev":m.dev(),"ino":m.ino(),
                    "uid":m.uid(),"gid":m.gid(),"mode":m.mode(),"links":m.nlink(),"length":m.len(),
                    "mtime":[m.mtime(),m.mtime_nsec()],"ctime":[m.ctime(),m.ctime_nsec()],"content":content}));
                if m.is_dir(){for entry in fs::read_dir(path).unwrap(){visit(root,&entry.unwrap().path(),images);}}
            }
            let mut images=BTreeMap::new();visit(root,root,&mut images);images
        }
        fn replace_history(&self,images:&[Vec<u8>]) {
            let mut conn=connect(&self.path,false).unwrap();
            let transaction=conn.transaction().unwrap();transaction.execute("DELETE FROM history",[]).unwrap();
            let mut prior=String::new();let mut floor=ControlFloor{sequence:0,digest:String::new()};
            for (sequence,image) in images.iter().enumerate() {
                let digest=chain(&prior,image);
                let signature=self.key.sign(DOMAIN,&commitment(&"a".repeat(32),sequence as u64,&prior,&digest)).unwrap().signature;
                transaction.execute("INSERT INTO history VALUES(?1,?2,?3,?4,?5)",params![sequence as i64,prior,digest,image,signature]).unwrap();
                floor=ControlFloor{sequence:sequence as u64,digest:digest.clone()};prior=digest;
            }
            if let Ok(state)=checkpoint_read(images.last().unwrap()) {projection(&transaction,&state).unwrap();}
            transaction.commit().unwrap();drop(conn);
            let mut protected=protected_identity(&self.path,&self.protection,&self.key).unwrap();protected.floor=floor;
            fs::write(self.protection.join("FLOOR"),bytes(&self.key.sign(FLOOR_DOMAIN,&protected).unwrap()).unwrap()).unwrap();
        }
    }
    impl Drop for Fixture {fn drop(&mut self){let _=fs::remove_dir_all(&self.root);}}


    #[test]
    fn archived_management_receipt_survives_floor_interruption_and_encrypted_backup() {
        let recovery = Secret::random().unwrap();
        let f = Fixture::with_verifier(recovery.verifier("recovery", &"a".repeat(32)));
        let (owner, genesis) = ControlStore::activation_identity(&f.path, &f.protection, &f.key).unwrap();
        let caps = ["control-authority/2", ARCHIVE_CAPABILITY];
        let gate = super::preflight_activation_fixture::ActivationFixture::new("authority", owner,
            serde_json::to_value(&genesis).unwrap(), &caps, &caps, &["authority-recovery/1"]);
        let mut s = ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path).unwrap();
        let mut first = s.state.clone();
        first.installation.control_revision += 1;
        let receipt = crate::control::model::ManagementResult {
            schema:"climax.management-result/1".into(), actor:"original-owner".into(), request_id:"original-request".into(),
            expected_revision:first.installation.control_revision - 1, committed_revision:first.installation.control_revision,
            change_digest:hash(b"original-change"), object_ids:vec!["original-object".into()],
        };
        let key = State::result_key(&receipt.actor,&receipt.request_id);
        first.results.insert(key.clone(),receipt.clone());
        s.commit(first,&f.key).unwrap();
        let previous = s.floor();
        let mut next = s.state.clone();
        next.installation.control_revision += 1;
        assert!(with_restore_fault("before_floor", || s.commit(next.clone(), &f.key)).is_err());
        drop(s);
        let mut s = ControlStore::open_admitted(&f.path,&f.protection,&f.key,true,&gate.path).unwrap();
        assert_eq!(s.state,next);
        let selected = s.floor();
        let peer = LocalPeer {uid:s.state.local_uid};
        s.finish_committed_floor(&peer,&recovery,&f.key,&previous,&selected,Time{now_ms:s.state.last_now_ms,uncertainty_ms:0}).unwrap();
        let backup = f.root.join("backup");
        let secret = Secret::random().unwrap();
        s.backup(&backup,&secret).unwrap();
        let marker = fs::read(backup.join("INSTALLATION")).unwrap();
        let floor = fs::read(backup.join("FLOOR")).unwrap();
        let encrypted = fs::read(backup.join("snapshot.aead")).unwrap();
        let raw = open_backup(&encrypted,&secret,&[BACKUP,&marker,&floor].concat()).unwrap();
        let mut database = Connection::open_in_memory().unwrap();
        database.deserialize_read_exact(rusqlite::MAIN_DB,raw.as_slice(),raw.len(),true).unwrap();
        let (copy, head, required) = history(&database,&next.installation.authority_id,&f.key.public_key(),&selected).unwrap();
        assert_eq!(head,selected);
        assert_eq!(copy.results[&key],receipt);
        assert!(required.contains(ARCHIVE_CAPABILITY));
        drop(s);
        assert!(matches!(ControlStore::open(&f.path,&f.protection,&f.key,false),Err("activation_required")));
        let s = ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path).unwrap();
        assert_eq!(s.floor(),selected);
        assert_eq!(s.state,next);
    }
    #[test]
    fn floor_only_recovery_publishes_the_signed_successor_and_replays_without_a_revision() {
        let recovery = Secret::random().unwrap();
        let f = Fixture::with_verifier(recovery.verifier("recovery", &"a".repeat(32)));
        let (owner, previous) = ControlStore::activation_identity(&f.path, &f.protection, &f.key).unwrap();
        let gate = super::preflight_activation_fixture::ActivationFixture::new("authority", owner,
            serde_json::to_value(&previous).unwrap(), &["control-authority/2"], &["control-authority/2"],
            &["authority-recovery/1"]);
        let mut s = ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path).unwrap();
        let mut next = s.state.clone();
        next.last_now_ms = 100;
        assert!(with_restore_fault("before_floor", || s.commit(next.clone(), &f.key)).is_err());
        drop(s);
        let mut s = ControlStore::open_admitted(&f.path,&f.protection,&f.key,true,&gate.path).unwrap();
        let selected = s.floor();
        let peer = LocalPeer { uid: s.state.local_uid };
        let time = Time { now_ms:100, uncertainty_ms:0 };
        let wrong = ControlFloor { sequence:previous.sequence, digest:"f".repeat(64) };
        let count = s.history_totals().unwrap();
        assert!(s.finish_committed_floor(&peer,&recovery,&f.key,&wrong,&selected,time).is_err());
        assert!(s.finish_committed_floor(&peer,&Secret::random().unwrap(),&f.key,&previous,&selected,time).is_err());
        assert!(s.finish_committed_floor(&peer,&recovery,&f.key,&previous,&selected,
            Time { now_ms:99, uncertainty_ms:0 }).is_err());
        assert_eq!(s.protected_floor().unwrap(),previous);
        s.finish_committed_floor(&peer,&recovery,&f.key,&previous,&selected,time).unwrap();
        let published = fs::read(f.protection.join("FLOOR")).unwrap();
        drop(s);
        let mut s = ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path).unwrap();
        s.finish_committed_floor(&peer,&recovery,&f.key,&previous,&selected,time).unwrap();
        assert_eq!(fs::read(f.protection.join("FLOOR")).unwrap(),published);
        assert_eq!(s.history_totals().unwrap(),count);
        assert_eq!(checkpoint_bytes(&s.state).unwrap(),checkpoint_bytes(&next).unwrap());
        assert_eq!(s.protected_floor().unwrap(),selected);
    }
    #[test]
    fn storage_authority_wal_failure_keeps_signed_original_and_requires_reopen() {
        for stage in ["before_wal_prepare","after_wal_prepare","after_commit",
                      "before_floor","before_wal_finish","after_wal_finish"] {
            let f=Fixture::new();
            let mut store=ControlStore::open(&f.path,&f.protection,&f.key,false).unwrap();
            let old=store.floor();let mut candidate=store.state.clone();candidate.last_now_ms=1;
            let expected=checkpoint_bytes(&candidate).unwrap();
            assert_eq!(with_restore_fault(stage,||store.commit(candidate,&f.key)),Err("recovery_required"),"{stage}");
            assert_eq!(store.healthy(),Err("recovery_required"));
            let protected=store.protected_floor().unwrap();
            let committed=!matches!(stage,"before_wal_prepare"|"after_wal_prepare");
            let published=matches!(stage,"before_wal_finish"|"after_wal_finish");
            assert_eq!(protected.sequence,u64::from(published));
            let (replayed,head,_)=history(&store.conn,&store.marker.authority,&store.marker.public_key,&protected).unwrap();
            assert_eq!(head.sequence,u64::from(committed));
            if committed {assert_eq!(checkpoint_bytes(&replayed).unwrap(),expected);}
            else {assert_eq!(head,old);}
            let floor_bytes=fs::read(f.protection.join("FLOOR")).unwrap();
            drop(store);
            if committed && !published {
                assert!(matches!(ControlStore::open(&f.path,&f.protection,&f.key,false),Err("recovery_required")));
            }
            let mut recovered=ControlStore::open(&f.path,&f.protection,&f.key,committed&&!published).unwrap();
            assert_eq!(recovered.floor(),head);
            assert_eq!(fs::read(f.protection.join("FLOOR")).unwrap(),floor_bytes);
            // A new, authenticated monotonic transition preserves the committed
            // state and bridges its existing independently protected anchor.
            let mut next=recovered.state.clone();next.last_now_ms=2;
            recovered.commit(next,&f.key).unwrap();
            assert_eq!(recovered.protected_floor().unwrap(),recovered.floor());
            assert_eq!(fs::metadata(f.path.join("coordinator.sqlite3-wal")).unwrap().len(),0);
            assert_eq!(recovered.state.last_now_ms,2);
        }
    }

    #[test]
    #[ignore="explicit bounded Authority WAL measurement; disposable native fixture"]
    fn storage_measurement_authority_wal_and_existing_floor_pruning() {
        let f=Fixture::new();
        let mut store=ControlStore::open(&f.path,&f.protection,&f.key,false).unwrap();
        let sizes=|| {
            let mut out=serde_json::Map::new();
            for name in ["coordinator.sqlite3","coordinator.sqlite3-wal","coordinator.sqlite3-shm"] {
                let value=match fs::metadata(f.path.join(name)) {
                    Ok(m)=>json!({"bytes":m.len(),"allocated_bytes":m.blocks()*512}),
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>json!({"bytes":0,"allocated_bytes":0}),
                    Err(e)=>panic!("{e}"),
                };
                out.insert(name.into(),value);
            }
            Value::Object(out)
        };
        let before=sizes();let mut samples=Vec::new();let mut peak=0u64;
        for tick in 1..=128 {
            let mut candidate=store.state.clone();candidate.last_now_ms=tick;
            let start=std::time::Instant::now();
            store.commit(candidate,&f.key).unwrap();
            samples.push(start.elapsed().as_secs_f64()*1000.0);
            peak=peak.max(sizes()["coordinator.sqlite3-wal"]["bytes"].as_u64().unwrap());
            assert_eq!(store.protected_floor().unwrap(),store.floor());
            let rows:i64=store.conn.query_row("SELECT count(*) FROM history",[],|r|r.get(0)).unwrap();
            assert_eq!(rows,2);
        }
        let before_drain=sizes();let expected=checkpoint_bytes(&store.state).unwrap();
        let floor=store.floor();let floor_bytes=fs::read(f.protection.join("FLOOR")).unwrap();
        let start=std::time::Instant::now();
        let counts:(i64,i64,i64)=store.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        let drain_ms=start.elapsed().as_secs_f64()*1000.0;
        assert_eq!(counts.0,0);assert_eq!(counts.1,counts.2);
        assert_eq!(fs::read(f.protection.join("FLOOR")).unwrap(),floor_bytes);
        let (state,verified,_)=history(&store.conn,&store.marker.authority,&store.marker.public_key,&floor).unwrap();
        assert_eq!(checkpoint_bytes(&state).unwrap(),expected);assert_eq!(verified,floor);
        let after_drain=sizes();assert_eq!(after_drain["coordinator.sqlite3-wal"]["bytes"],0);
        println!("AUTHORITY_STORAGE_PROFILE {}",json!({"genuine_clock_commits":128,"encoded_image_bytes":expected.len(),
            "before":before,"before_explicit_drain":before_drain,"after_explicit_drain":after_drain,
            "observed_wal_peak_bytes":peak,"retained_history_rows":2,"protected_floor":floor,
            "maintenance_wal_peak_bytes":store.observations.wal_peak_bytes.get(),
            "maintenance_checkpoint_count":store.observations.wal_checkpoints.get(),
            "maintenance_checkpoint_total_ns":store.observations.wal_checkpoint_ns.get(),
            "explicit_checkpoint_wall_ms":drain_ms,"commit_wall_ms":samples,
            "scope":"disposable native Authority commit primitive; no service or packaged throughput claim"}));
        drop(store);
        let reopened=ControlStore::open(&f.path,&f.protection,&f.key,false).unwrap();
        assert_eq!(checkpoint_bytes(&reopened.state).unwrap(),expected);assert_eq!(reopened.floor(),floor);
    }

    #[test]
    fn authority_held_inspection_configuration_matches_verified_snapshot_without_source_writes() {
        let f=Fixture::new();
        let empty=ControlStore::inspect(&f.path,&f.protection,&f.key).unwrap();
        assert_eq!(empty.report()["control_revision"],0);
        assert!(empty.report()["configuration"].is_null());
        empty.check().unwrap(); drop(empty);
        let mut state=State::new("a".repeat(32),rustix::process::geteuid().as_raw(),"b".repeat(64),f.key.public_key());
        state.configuration=Some(serde_json::from_value(json!({"desired_revision":0,"components":{},"desired":{
            "schema":"climax.configuration/3","connections":{},"profiles":{},
            "diagnostics":{"enabled":true,"max_events":10,"retention_ms":1000}}})).unwrap());
        state.validate().unwrap();f.replace_history(&[checkpoint_bytes(&state).unwrap()]);
        let before=f.image();
        let held=ControlStore::inspect(&f.path,&f.protection,&f.key).unwrap();
        assert_eq!(held.report()["configuration"],inspection_configuration(&state).unwrap());
        assert_eq!(held.report()["control_revision"],state.installation.control_revision);
        held.check().unwrap();held.check().unwrap();assert_eq!(f.image(),before);
        // Changed protected evidence invalidates this same held report.
        let mut floor=fs::read(f.protection.join("FLOOR")).unwrap();floor.push(b' ');
        fs::write(f.protection.join("FLOOR"),floor).unwrap();
        let changed=f.image();assert!(held.check().is_err());assert_eq!(f.image(),changed);
    }
    #[test]
    fn authority_preflight_initial_state_and_admitted_configuration_remain_openable() {
        let f=Fixture::new();
        let store=ControlStore::open(&f.path,&f.protection,&f.key,false).unwrap();
        let before=checkpoint_bytes(&store.state).unwrap();drop(store);
        let store=ControlStore::open_checked(&f.path,&f.protection,&f.key,false,||Ok(())).unwrap();
        assert_eq!(checkpoint_bytes(&store.state).unwrap(),before);drop(store);
        let (owner,floor)=ControlStore::activation_identity(&f.path,&f.protection,&f.key).unwrap();
        let gate=super::preflight_activation_fixture::ActivationFixture::new("authority",owner,serde_json::to_value(floor).unwrap(),
            &["control-authority/2","configuration/3"],&["control-authority/2","configuration/3"],&["authority-recovery/1"]);
        let mut store=ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path).unwrap();
        let mut next=store.state.clone();next.installation.control_revision+=1;
        next.configuration=Some(serde_json::from_value(json!({"desired_revision":1,"components":{},"desired":{
            "schema":"climax.configuration/3","connections":{},"profiles":{},
            "diagnostics":{"enabled":true,"max_events":10,"retention_ms":1000}}})).unwrap());
        store.commit(next,&f.key).unwrap();
        let before=checkpoint_bytes(&store.state).unwrap();let floor=store.floor();drop(store);
        let store=ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path).unwrap();
        assert_eq!(checkpoint_bytes(&store.state).unwrap(),before);assert_eq!(store.floor(),floor);
    }
    #[test]
    fn authority_preflight_future_sqlite_schema_never_opens_source_writer() {
        let f=Fixture::new();
        let conn=connect(&f.path,false).unwrap();conn.pragma_update(None,"user_version",999).unwrap();drop(conn);
        let before=f.image();let called=std::cell::Cell::new(false);
        let result=ControlStore::open_checked(&f.path,&f.protection,&f.key,false,||{called.set(true);Ok(())});
        assert!(matches!(result,Err("unsupported_schema")));assert!(!called.get());assert_eq!(f.image(),before);
        assert!(!f.path.join("coordinator.sqlite3-wal").exists());assert!(!f.path.join("coordinator.sqlite3-shm").exists());
    }
    #[test]
    fn authority_preflight_signed_future_image_never_opens_source_writer() {
        let f=Fixture::new();
        for kind in ["schema","field","owner-schema"] {
            let mut state=State::new("a".repeat(32),rustix::process::geteuid().as_raw(),"b".repeat(64),f.key.public_key());
            let mut value=serde_json::to_value(&state).unwrap();
            match kind {"schema"=>value["schema"]=json!("climax.control-authority/999"),
                "field"=>value["future_permission"]=json!(true),_=>{
                    state.configuration=Some(serde_json::from_value(json!({"desired_revision":0,"components":{},"desired":{
                        "schema":"climax.configuration/999","connections":{},"profiles":{},"diagnostics":{"enabled":true,"max_events":10,"retention_ms":1000}}})).unwrap());
                    value=serde_json::to_value(&state).unwrap();}};
            let image=if kind=="owner-schema"{checkpoint_bytes(&state).unwrap()}else{serde_json::to_vec(&value).unwrap()};
            f.replace_history(&[image]);let before=f.image();
            assert!(matches!(ControlStore::inspect(&f.path,&f.protection,&f.key),Err("incompatible_reader")),"{kind}");
            assert!(matches!(ControlStore::open_checked(&f.path,&f.protection,&f.key,false,||panic!("preflight must reject")),Err("incompatible_reader")),"{kind}");
            assert_eq!(f.image(),before,"{kind}");
        }
    }
    #[test]
    fn authority_preflight_retained_capability_denied_before_source_writer() {
        let f=Fixture::new();let mut images=Vec::new();
        for (sequence,present) in [true,false].iter().enumerate() {
            let mut state=State::new("a".repeat(32),rustix::process::geteuid().as_raw(),"b".repeat(64),f.key.public_key());
            state.installation.control_revision=sequence as u64;
            state.configuration=Some(serde_json::from_value(json!({"desired_revision":0,"components":{},"desired":{
                "schema":"climax.configuration/3","connections":{},"profiles":{},"diagnostics":{"enabled":true,"max_events":10,"retention_ms":1000}}})).unwrap());
            if !*present {state.configuration=None;}
            state.validate().unwrap();images.push(checkpoint_bytes(&state).unwrap());
        }
        f.replace_history(&images);
        let inspection=ControlStore::inspect(&f.path,&f.protection,&f.key).unwrap();
        assert!(inspection.report()["history"].as_array().unwrap().contains(&json!("configuration/3")));
        let owner=inspection.report()["owner"].clone();let floor=inspection.report()["floor"].clone();drop(inspection);
        let gate=super::preflight_activation_fixture::ActivationFixture::new("authority",owner,floor,
            &["control-authority/2"],&["control-authority/2"],&["authority-recovery/1"]);
        let before=f.image();
        assert_eq!(ControlStore::open(&f.path,&f.protection,&f.key,false).err(),Some("activation_required"));
        assert_eq!(f.image(),before);
        assert!(matches!(ControlStore::open_admitted(&f.path,&f.protection,&f.key,false,&gate.path),Err("activation_read_capability")));
        assert_eq!(f.image(),before);
        assert!(!f.path.join("coordinator.sqlite3-wal").exists());assert!(!f.path.join("coordinator.sqlite3-shm").exists());
    }
    #[test]
    fn authority_preflight_changed_original_identity_during_lease_promotion_is_inconclusive() {
        for (protected,name) in [(false,"writer.lock"),(true,"writer.lock"),(true,"FLOOR"),(true,"INSTALLATION")] {
            let f=Fixture::new();let root=f.root.clone();let path=if protected{f.protection.clone()}else{f.path.clone()}.join(name);
            let after=std::rc::Rc::new(std::cell::RefCell::new(None));let captured=after.clone();
            PROBE.with(|slot|*slot.borrow_mut()=Some(Box::new(move||{
                // The test changes an original identity after valid private
                // replay and before promotion. The guard must add no writes.
                fs::rename(&path,path.with_extension("prior")).unwrap();
                let content=fs::read(path.with_extension("prior")).unwrap();create_file(&path,&content).unwrap();
                *captured.borrow_mut()=Some(Fixture::image_at(&root));
            })));
            let result=ControlStore::open_checked(&f.path,&f.protection,&f.key,false,||panic!("changed source must reject before callback"));
            assert!(matches!(result,Err("snapshot_inconclusive")),"{protected}:{name}");
            assert!(after.borrow().is_some());assert!(!f.path.join("coordinator.sqlite3-wal").exists());
            assert!(!f.path.join("coordinator.sqlite3-shm").exists());assert!(!f.path.join("QUARANTINE").exists());
            // The exact injected bytes, inodes, modes and entries remain; no
            // reset/repair or marker append follows the losing promotion.
            assert_eq!(f.image(),after.borrow_mut().take().unwrap());
        }
    }
    #[test]
    fn authority_preflight_callback_and_post_promotion_races_leave_no_additional_changes() {
        let f=Fixture::new();let before=f.image();
        assert!(matches!(ControlStore::open_checked(&f.path,&f.protection,&f.key,false,||Err("activation_changed")),Err("activation_changed")));
        assert_eq!(f.image(),before);
        for (protected,name) in [(false,"writer.lock"),(true,"writer.lock"),(true,"FLOOR"),(true,"INSTALLATION")] {
            let f=Fixture::new();let mut after_injection=None;
            let result=ControlStore::open_checked(&f.path,&f.protection,&f.key,false,||{
                let path=if protected{&f.protection}else{&f.path}.join(name);
                if name=="writer.lock" {
                    fs::rename(&path,path.with_extension("replaced")).unwrap();create_file(&path,b"").unwrap();
                } else {let mut content=fs::read(&path).unwrap();content.push(b' ');fs::write(path,content).unwrap();}
                after_injection=Some(f.image());Ok(())
            });
            assert!(result.is_err(),"{protected}:{name}");assert_eq!(f.image(),after_injection.unwrap(),"{protected}:{name}");
            assert!(!f.path.join("coordinator.sqlite3-wal").exists());assert!(!f.path.join("QUARANTINE").exists());
        }
    }
}
