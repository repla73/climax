//! Prepared-custody authority genesis only. This does not construct or relax the
//! broker/supervisor InitializationAdmission and is not a repair/reset interface.
//! Every writer inode is signed and durable before the first writable SQLite
//! open. Resumed SQL is inspected through ReadSnapshot before lease conversion.
use super::*;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::DirBuilderExt;

const PREPARED_DOMAIN: &str = "climax.authority-prepared-root/1";
const JOURNAL_DOMAIN: &str = "climax.authority-genesis/1";
const LIMIT: u64 = 65_536;
const DATABASE: &str = "coordinator.sqlite3";
type Hook<'a> = dyn FnMut(&str) -> Result<()> + 'a;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PreparedIntent {
    schema: String,
    intent: String,
    authority: String,
    public_key: Vec<u8>,
    root_binding: String,
    custody_sha256: String,
    plan_sha256: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Pin {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct NativePins {
    data: Pin,
    protection: Pin,
    database: Pin,
    data_lease: Pin,
    protection_lease: Pin,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Reserved,
    Bound,
    Complete,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    prepared: PreparedIntent,
    root: Pin,
    proof: Pin,
    genesis_sha256: String,
    phase: Phase,
    native: Option<NativePins>,
    floor: Option<ControlFloor>,
}

/// Deliberately no public fields or unchecked constructor. The public expected
/// intent comes from the installer's freshly authenticated private custody. No
/// secret, recovery token or signing key is copied into this proof or journal.
struct PreparedProof {
    root: PathBuf,
    intent: PreparedIntent,
    state_sha256: String,
    root_pin: Pin,
    proof_pin: Pin,
    proof_bytes: Vec<u8>,
    lease: File,
}
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("genesis_io_inconclusive"),
    }
}
// The attempt hook can inject a syscall error before fsync in disposable tests.
// Reaching a prior rename or seeing matching bytes never substitutes for these
// barriers. Every retry repeats them against the retained original inode.
fn sync_file(file: &File, label: &str, hook: &mut Hook<'_>) -> Result<()> {
    hook(&format!("{label}_sync_attempt"))?;
    #[cfg(test)]
    let result = tests::sync_all(file, label);
    #[cfg(not(test))]
    let result = file.sync_all();
    io(result)?;
    hook(&format!("{label}_synced"))
}
fn sync_regular(path: &Path, label: &str, hook: &mut Hook<'_>) -> Result<()> {
    let file = open_file(path, false)?;
    let before = metadata_pin(&io(file.metadata())?);
    sync_file(&file, label, hook)?;
    require(
        pin(path, false)? == before && io(file.metadata())?.nlink() == 1,
        "genesis_changed",
    )
}
fn sync_directory(path: &Path, label: &str, hook: &mut Hook<'_>) -> Result<()> {
    let before = pin(path, true)?;
    let file = io(OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC)
                .bits() as i32,
        )
        .open(path))?;
    require(
        metadata_pin(&io(file.metadata())?) == before,
        "genesis_changed",
    )?;
    sync_file(&file, &format!("{label}_directory"), hook)?;
    require(pin(path, true)? == before, "genesis_changed")
}
fn sync_exact_file(path: &Path, wanted: &[u8], label: &str, hook: &mut Hook<'_>) -> Result<()> {
    require(contents(path)? == wanted, "genesis_changed")?;
    sync_regular(path, &format!("{label}_final"), hook)?;
    require(contents(path)? == wanted, "genesis_changed")
}
fn sync_exact(path: &Path, wanted: &[u8], label: &str, hook: &mut Hook<'_>) -> Result<()> {
    sync_exact_file(path, wanted, label, hook)?;
    sync_directory(path.parent().ok_or("prepared_path")?, label, hook)?;
    require(contents(path)? == wanted, "genesis_changed")
}
fn metadata_pin(m: &fs::Metadata) -> Pin {
    Pin {
        dev: m.dev(),
        ino: m.ino(),
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode(),
    }
}
fn pin(path: &Path, directory: bool) -> Result<Pin> {
    let m = fs::symlink_metadata(path).map_err(|_| "genesis_custody")?;
    require(
        !m.file_type().is_symlink()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0
            && if directory {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            },
        "genesis_custody",
    )?;
    if directory {
        require(io(fs::canonicalize(path))? == path, "genesis_custody")?;
    }
    Ok(metadata_pin(&m))
}
fn open_file(path: &Path, write: bool) -> Result<File> {
    let before = pin(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NONBLOCK)
                .bits() as i32,
        )
        .open(path)
        .map_err(|_| "genesis_io_inconclusive")?;
    let m = io(file.metadata())?;
    require(
        metadata_pin(&m) == before && m.nlink() == 1,
        "genesis_changed",
    )?;
    Ok(file)
}
fn contents(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_file(path, false)?;
    let m = io(file.metadata())?;
    require(m.len() <= LIMIT, "genesis_bounds")?;
    let mut out = Vec::new();
    io((&mut file).take(LIMIT + 1).read_to_end(&mut out))?;
    require(
        out.len() as u64 == m.len() && metadata_pin(&io(file.metadata())?) == pin(path, false)?,
        "genesis_changed",
    )?;
    Ok(out)
}
fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn parse_intent(expected: &Value, state: &State, key: &SigningKey) -> Result<PreparedIntent> {
    let intent: PreparedIntent =
        serde_json::from_value(expected.clone()).map_err(|_| "prepared_custody_mismatch")?;
    require(
        intent.schema == PREPARED_DOMAIN
            && hex(&intent.intent, 32)
            && hex(&intent.authority, 32)
            && hex(&intent.custody_sha256, 64)
            && hex(&intent.plan_sha256, 64)
            && intent.authority == state.installation.authority_id
            && intent.public_key == key.public_key()
            && state.local_uid == rustix::process::geteuid().as_raw(),
        "prepared_custody_mismatch",
    )?;
    let pristine = State::new(
        intent.authority.clone(),
        state.local_uid,
        state.recovery_verifier.clone(),
        key.public_key(),
    );
    require(
        checkpoint_bytes(state)? == checkpoint_bytes(&pristine)?,
        "prepared_genesis_state",
    )?;
    state.validate()?;
    Ok(intent)
}
impl PreparedProof {
    fn verify(
        path: &Path,
        protection: &Path,
        state: &State,
        key: &SigningKey,
        expected: &Value,
    ) -> Result<Self> {
        let intent = parse_intent(expected, state, key)?;
        let root = path.parent().ok_or("prepared_path")?;
        require(
            path == root.join("data")
                && protection == root.join("protection")
                && root.is_absolute(),
            "prepared_path",
        )?;
        let root_pin = pin(root, true)?;
        require(
            binding(root)? == intent.root_binding,
            "prepared_custody_mismatch",
        )?;
        let proof_path = root.join("SETUP-INTENT");
        let proof_pin = pin(&proof_path, false)?;
        let proof_bytes = contents(&proof_path)?;
        let signed: Signed = serde_json::from_value(committed(&proof_bytes)?)
            .map_err(|_| "prepared_root_unbound")?;
        let actual: PreparedIntent = signed.verify(PREPARED_DOMAIN, &key.public_key())?;
        require(actual == intent, "prepared_root_unbound")?;
        let lease = open_file(&proof_path, false)?;
        lease.try_lock().map_err(|_| "prepared_busy")?;
        let out = Self {
            root: root.into(),
            intent,
            state_sha256: hash(&checkpoint_bytes(state)?),
            root_pin,
            proof_pin,
            proof_bytes,
            lease,
        };
        out.check()?;
        Ok(out)
    }
    fn check(&self) -> Result<()> {
        let m = io(self.lease.metadata())?;
        require(
            pin(&self.root, true)? == self.root_pin
                && pin(&self.root.join("SETUP-INTENT"), false)? == self.proof_pin
                && metadata_pin(&m) == self.proof_pin
                && m.nlink() == 1
                && contents(&self.root.join("SETUP-INTENT"))? == self.proof_bytes,
            "prepared_root_changed",
        )?;
        allowed(
            &self.root,
            &[
                "SETUP-INTENT",
                "signing.pk8",
                "data",
                "protection",
                "GENESIS",
                "GENESIS.pending",
            ],
            &["data", "protection"],
        )
    }
    fn reserved(&self) -> Record {
        Record {
            schema: JOURNAL_DOMAIN.into(),
            prepared: self.intent.clone(),
            root: self.root_pin.clone(),
            proof: self.proof_pin.clone(),
            genesis_sha256: self.state_sha256.clone(),
            phase: Phase::Reserved,
            native: None,
            floor: None,
        }
    }
}
fn allowed(path: &Path, names: &[&str], directories: &[&str]) -> Result<()> {
    for entry in io(fs::read_dir(path))? {
        let entry = io(entry)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "genesis_unknown_state")?;
        require(names.contains(&name.as_str()), "genesis_unknown_state")?;
        pin(&entry.path(), directories.contains(&name.as_str()))?;
    }
    Ok(())
}
fn native_pins(path: &Path, protection: &Path) -> Result<NativePins> {
    Ok(NativePins {
        data: pin(path, true)?,
        protection: pin(protection, true)?,
        database: pin(&path.join(DATABASE), false)?,
        data_lease: pin(&path.join("writer.lock"), false)?,
        protection_lease: pin(&protection.join("writer.lock"), false)?,
    })
}
fn native_tree(path: &Path, protection: &Path) -> Result<()> {
    allowed(
        path,
        &[
            "FORMAT",
            "FORMAT.pending",
            "writer.lock",
            DATABASE,
            "coordinator.sqlite3-wal",
            "coordinator.sqlite3-shm",
            "coordinator.sqlite3-journal",
        ],
        &[],
    )?;
    allowed(
        protection,
        &[
            "writer.lock",
            "INSTALLATION",
            "INSTALLATION.pending",
            "FLOOR",
            "FLOOR.pending",
        ],
        &[],
    )?;
    for dir in [path, protection] {
        require(
            io(fs::metadata(dir.join("writer.lock")))?.len() == 0,
            "genesis_lock",
        )?;
    }
    Ok(())
}
fn signed_record(record: &Record, key: &SigningKey) -> Result<Vec<u8>> {
    bytes(&key.sign(JOURNAL_DOMAIN, record)?)
}
fn check_prefix(path: &Path, wanted: &[u8]) -> Result<()> {
    if exists(path)? {
        require(wanted.starts_with(&contents(path)?), "genesis_conflict")?;
    }
    Ok(())
}
fn check_publication(path: &Path, wanted: &[u8]) -> Result<()> {
    let pending = path.with_extension("pending");
    if exists(path)? {
        require(
            contents(path)? == wanted && !exists(&pending)?,
            "genesis_conflict",
        )
    } else {
        check_prefix(&pending, wanted)
    }
}
fn write_prefix(path: &Path, wanted: &[u8], label: &str, hook: &mut Hook<'_>) -> Result<()> {
    require(wanted.len() as u64 <= LIMIT, "genesis_bounds")?;
    check_prefix(path, wanted)?;
    let mut f = if exists(path)? {
        open_file(path, true)?
    } else {
        io(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC).bits() as i32,
            )
            .open(path))?
    };
    let opened = metadata_pin(&io(f.metadata())?);
    require(pin(path, false)? == opened, "genesis_changed")?;
    hook(&format!("{label}_created"))?;
    let length = usize::try_from(io(f.metadata())?.len()).map_err(|_| "genesis_bounds")?;
    require(length <= wanted.len(), "genesis_conflict")?;
    let mut old = Vec::new();
    io((&mut f).take(LIMIT + 1).read_to_end(&mut old))?;
    require(old == wanted[..length], "genesis_conflict")?;
    io(f.seek(SeekFrom::End(0)))?;
    let middle = length + (wanted.len() - length) / 2;
    io(f.write_all(&wanted[length..middle]))?;
    hook(&format!("{label}_partial"))?;
    io(f.write_all(&wanted[middle..]))?;
    hook(&format!("{label}_written"))?;
    sync_file(&f, label, hook)?;
    require(
        pin(path, false)? == opened && io(f.metadata())?.nlink() == 1,
        "genesis_changed",
    )
}
fn publish(
    path: &Path,
    wanted: &[u8],
    previous: Option<&[u8]>,
    label: &str,
    hook: &mut Hook<'_>,
) -> Result<()> {
    let pending = path.with_extension("pending");
    if exists(path)? {
        let current = contents(path)?;
        if current == wanted {
            check_publication(path, wanted)?;
            // The previous invocation may have renamed successfully and then
            // failed its directory barrier. Reaffirm both file and parent.
            return sync_exact(path, wanted, label, hook);
        }
        require(previous == Some(current.as_slice()), "genesis_changed")?;
    } else {
        require(previous.is_none(), "genesis_changed")?;
    }
    write_prefix(&pending, wanted, label, hook)?;
    require(contents(&pending)? == wanted, "genesis_changed")?;
    if let Some(previous) = previous {
        require(contents(path)? == previous, "genesis_changed")?;
        io(fs::rename(&pending, path))?;
    } else {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &pending,
            rustix::fs::CWD,
            path,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "genesis_changed")?;
    }
    hook(&format!("{label}_renamed"))?;
    sync_exact(path, wanted, label, hook)
}
fn empty_reservation(path: &Path, protection: &Path) -> Result<()> {
    for (directory, names) in [
        (path, &[DATABASE, "writer.lock"][..]),
        (protection, &["writer.lock"][..]),
    ] {
        if exists(directory)? {
            pin(directory, true)?;
            allowed(directory, names, &[])?;
            for entry in io(fs::read_dir(directory))? {
                require(
                    io(io(entry)?.metadata())?.len() == 0,
                    "genesis_unowned_state",
                )?;
            }
        }
    }
    Ok(())
}
fn create_empty(path: &Path, protection: &Path, hook: &mut Hook<'_>) -> Result<()> {
    for (directory, label) in [(path, "data"), (protection, "protection")] {
        if !exists(directory)? {
            io(fs::DirBuilder::new().mode(0o700).create(directory))?;
            hook(&format!("{label}_created"))?;
        }
        // Repeat mkdir's parent barrier even when the prior attempt left the
        // exact empty directory visible after a failed fsync.
        sync_directory(directory.parent().ok_or("prepared_path")?, label, hook)?;
    }
    for (p, label) in [
        (path.join(DATABASE), "database"),
        (path.join("writer.lock"), "data_lease"),
        (protection.join("writer.lock"), "protection_lease"),
    ] {
        if !exists(&p)? {
            let f = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(&p))?;
            hook(&format!("{label}_created"))?;
            drop(f);
        }
        require(io(fs::metadata(&p))?.len() == 0, "genesis_unowned_state")?;
        // Retained empty files need the same successful barrier as new files.
        sync_regular(&p, label, hook)?;
    }
    sync_directory(path, "empty_data", hook)?;
    sync_directory(protection, "empty_protection", hook)?;
    hook("empty_files_synced")
}
fn sync_proof(proof: &PreparedProof, hook: &mut Hook<'_>) -> Result<()> {
    proof.check()?;
    sync_exact(
        &proof.root.join("SETUP-INTENT"),
        &proof.proof_bytes,
        "prepared_proof",
        hook,
    )?;
    sync_directory(
        proof.root.parent().ok_or("prepared_path")?,
        "prepared_root",
        hook,
    )?;
    proof.check()
}
fn sync_sql_files(path: &Path, label: &str, hook: &mut Hook<'_>) -> Result<()> {
    // WAL before database preserves the write-ahead ordering. SHM is a
    // reconstructible index, not independent durable authority state.
    let wal = path.join(format!("{DATABASE}-wal"));
    if exists(&wal)? {
        sync_regular(&wal, &format!("{label}_wal"), hook)?;
    }
    sync_regular(&path.join(DATABASE), &format!("{label}_database"), hook)?;
    sync_directory(path, label, hook)
}
fn marker(path: &Path, protection: &Path, state: &State, key: &SigningKey) -> Result<Marker> {
    Ok(Marker {
        schema: SCHEMA.into(),
        authority: state.installation.authority_id.clone(),
        public_key: key.public_key(),
        database_binding: binding(path)?,
        protection_binding: binding(protection)?,
        local_uid: state.local_uid,
    })
}
fn genesis_floor(state: &State) -> Result<ControlFloor> {
    Ok(ControlFloor {
        sequence: 0,
        digest: chain("", &checkpoint_bytes(state)?),
    })
}
fn floor_bytes(
    state: &State,
    marker: &Marker,
    floor: &ControlFloor,
    key: &SigningKey,
) -> Result<Vec<u8>> {
    bytes(&key.sign(
        FLOOR_DOMAIN,
        &ProtectedFloor {
            marker: marker.clone(),
            floor: floor.clone(),
            reduction: None,
            initialized: state.installation.initialized,
            authority_generation: state.installation.authority_generation,
            recovery_verifier: state.recovery_verifier.clone(),
            recovery_generation: state.recovery_generation,
        },
    )?)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SqlState {
    Empty,
    Genesis,
}
/// This connection is always the disposable ReadSnapshot copy, never source SQL.
fn inspect_sql(
    conn: &Connection,
    marker: &Marker,
    state: &State,
    floor: &ControlFloor,
) -> Result<SqlState> {
    sql(conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON"))?;
    let objects: i64 = sql(conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0)))?;
    if objects == 0 {
        let application: i64 = sql(conn.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
        let version: i64 = sql(conn.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        let pages: i64 = sql(conn.query_row("PRAGMA page_count", [], |r| r.get(0)))?;
        let free: i64 = sql(conn.query_row("PRAGMA freelist_count", [], |r| r.get(0)))?;
        require(
            application == 0 && version == 0 && (0..=1).contains(&pages) && free == 0,
            "genesis_unowned_state",
        )?;
        require(
            sql(conn.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0)))? == "ok",
            "genesis_unowned_state",
        )?;
        return Ok(SqlState::Empty);
    }
    schema(conn)?;
    let identities: Vec<(String, String)> = {
        let mut statement = sql(conn.prepare("SELECT binding,authority FROM identity"))?;
        sql(sql(statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?.collect())?
    };
    require(
        identities == vec![(marker.database_binding.clone(), marker.authority.clone())],
        "genesis_unowned_state",
    )?;
    let (actual, actual_floor, _) = history(conn, &marker.authority, &marker.public_key, floor)?;
    require(
        actual_floor == *floor && checkpoint_bytes(&actual)? == checkpoint_bytes(state)?,
        "genesis_unowned_state",
    )?;
    Ok(SqlState::Genesis)
}
fn initialize_sql(
    conn: &mut Connection,
    marker: &Marker,
    state: &State,
    key: &SigningKey,
) -> Result<()> {
    let image = checkpoint_bytes(state)?;
    let digest = chain("", &image);
    let signed = key.sign(DOMAIN, &commitment(&marker.authority, 0, "", &digest))?;
    let transaction =
        sql(conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate))?;
    sql(transaction.execute_batch(SQL))?;
    sql(transaction.pragma_update(None, "application_id", APPLICATION))?;
    sql(transaction.pragma_update(None, "user_version", 4))?;
    sql(transaction.execute(
        "INSERT INTO identity VALUES(?1,?2)",
        params![marker.database_binding, marker.authority],
    ))?;
    sql(transaction.execute(
        "INSERT INTO history VALUES(0,'',?1,?2,?3)",
        params![digest, image, signed.signature],
    ))?;
    projection(&transaction, state)?;
    sql(transaction.commit())
}
fn check_bound(
    proof: &PreparedProof,
    record: &Record,
    path: &Path,
    protection: &Path,
    key: &SigningKey,
) -> Result<()> {
    proof.check()?;
    local_filesystem(path)?;
    local_filesystem(protection)?;
    require(
        contents(&proof.root.join("GENESIS"))? == signed_record(record, key)?,
        "genesis_changed",
    )?;
    require(
        record.native.as_ref() == Some(&native_pins(path, protection)?),
        "genesis_inode_changed",
    )?;
    if record.phase != Phase::Complete {
        native_tree(path, protection)?;
    }
    // Once complete, authenticated native history and protected files may
    // evolve normally (for example policy-lease caches). The ordinary native
    // reader owns their validation; the genesis-only allowlist no longer does.
    Ok(())
}

/// Reaffirm a completed publication under a read-only native inspection first.
/// The protected floor may have advanced after initial owner setup: retain its
/// current signed bytes and use the normal reader, never restore genesis bytes.
fn open_complete(
    proof: &PreparedProof,
    record: &Record,
    path: &Path,
    protection: &Path,
    key: &SigningKey,
    hook: &mut Hook<'_>,
) -> Result<ControlStore> {
    let inspected = ControlStore::inspect(path, protection, key)?;
    require(
        inspected.report()["floor"] == inspected.report()["protected_floor"],
        "recovery_required",
    )?;
    inspected.check()?;
    check_bound(proof, record, path, protection, key)?;
    // Reaffirm dependent file contents before their directory barriers. In
    // particular do not sync ROOT (which also contains GENESIS) before the
    // current native SQL and FLOOR have been reaffirmed.
    sync_exact_file(&path.join("FORMAT"), FORMAT, "completed_format", hook)?;
    sync_sql_files(path, "completed_sql", hook)?;
    sync_exact_file(
        &protection.join("INSTALLATION"),
        &inspected.installation_bytes,
        "completed_installation",
        hook,
    )?;
    sync_exact(
        &protection.join("FLOOR"),
        &inspected.floor_bytes,
        "completed_floor",
        hook,
    )?;
    sync_proof(proof, hook)?;
    sync_exact(
        &proof.root.join("GENESIS"),
        &signed_record(record, key)?,
        "completed_journal",
        hook,
    )?;
    inspected.check()?;
    check_bound(proof, record, path, protection, key)?;
    drop(inspected);
    let store = ControlStore::open(path, protection, key, false)?;
    // The ordinary opener can checkpoint/create WAL files. Reaffirm that
    // handoff while it holds both original native writer leases.
    store.fence()?;
    check_bound(proof, record, path, protection, key)?;
    sync_sql_files(path, "handoff_sql", hook)?;
    require(
        store.marker.authority == record.prepared.authority
            && store.marker.public_key == record.prepared.public_key
            && store.marker.local_uid == rustix::process::geteuid().as_raw(),
        "prepared_custody_mismatch",
    )?;
    require(
        store.protected_floor()? == store.floor(),
        "recovery_required",
    )?;
    // A normal writer may have advanced the floor between the shared preflight
    // and the native lease acquisition. Acknowledge that freshly verified floor,
    // not the earlier inspection's bytes, while holding the writer leases.
    let current_floor = contents(&protection.join("FLOOR"))?;
    store.fence()?;
    sync_exact_file(
        &protection.join("INSTALLATION"),
        &bytes(&store.marker)?,
        "handoff_installation",
        hook,
    )?;
    sync_exact(
        &protection.join("FLOOR"),
        &current_floor,
        "handoff_floor",
        hook,
    )?;
    sync_exact(
        &proof.root.join("GENESIS"),
        &signed_record(record, key)?,
        "handoff_journal",
        hook,
    )?;
    store.fence()?;
    check_bound(proof, record, path, protection, key)?;

    hook("native_handoff_synced")?;
    Ok(store)
}

pub(super) fn create_prepared(
    path: &Path,
    protection: &Path,
    state: State,
    key: &SigningKey,
    expected_intent: &Value,
) -> Result<ControlStore> {
    create_with(path, protection, state, key, expected_intent, &mut |_| {
        Ok(())
    })
}
fn create_with(
    path: &Path,
    protection: &Path,
    state: State,
    key: &SigningKey,
    expected_intent: &Value,
    hook: &mut Hook<'_>,
) -> Result<ControlStore> {
    let proof = PreparedProof::verify(path, protection, &state, key, expected_intent)?;
    // The production durable-filesystem guard is deliberately not bypassed by
    // tests. Unsupported environments can exercise pure verification only.
    local_filesystem(&proof.root)?;
    let journal = proof.root.join("GENESIS");
    let reserved = proof.reserved();
    let mut record = if exists(&journal)? {
        let signed: Signed = serde_json::from_value(committed(&contents(&journal)?)?)
            .map_err(|_| "genesis_journal")?;
        let record: Record = signed.verify(JOURNAL_DOMAIN, &key.public_key())?;
        require(
            record.schema == reserved.schema
                && record.prepared == reserved.prepared
                && record.root == reserved.root
                && record.proof == reserved.proof
                && record.genesis_sha256 == reserved.genesis_sha256,
            "genesis_intent_changed",
        )?;
        require(
            match record.phase {
                Phase::Reserved => record.native.is_none() && record.floor.is_none(),
                Phase::Bound => record.native.is_some() && record.floor.is_none(),
                Phase::Complete => {
                    record.native.is_some()
                        && record.floor.as_ref() == Some(&genesis_floor(&state)?)
                }
            },
            "genesis_journal",
        )?;
        record
    } else {
        require(
            !exists(path)? && !exists(protection)?,
            "genesis_unowned_state",
        )?;
        let wanted = signed_record(&reserved, key)?;
        check_prefix(&journal.with_extension("pending"), &wanted)?;
        proof.check()?;
        sync_proof(&proof, hook)?;
        publish(&journal, &wanted, None, "reserved", hook)?;
        reserved
    };
    if record.phase == Phase::Reserved {
        empty_reservation(path, protection)?;
        // A pending bound record may pin the original files. Verify it before
        // creating anything, so replaced inodes cannot be adopted after a torn
        // bound publication. Partial signed bytes must match the exact proposal.
        if exists(&journal.with_extension("pending"))? {
            let mut wanted = record.clone();
            wanted.phase = Phase::Bound;
            wanted.native = Some(native_pins(path, protection)?);
            check_prefix(
                &journal.with_extension("pending"),
                &signed_record(&wanted, key)?,
            )?;
        }
        proof.check()?;
        sync_proof(&proof, hook)?;
        sync_exact(
            &journal,
            &signed_record(&record, key)?,
            "reserved_resume",
            hook,
        )?;
        create_empty(path, protection, hook)?;
        let mut bound = record.clone();
        bound.phase = Phase::Bound;
        bound.native = Some(native_pins(path, protection)?);
        publish(
            &journal,
            &signed_record(&bound, key)?,
            Some(&signed_record(&record, key)?),
            "bound",
            hook,
        )?;
        record = bound;
    }
    check_bound(&proof, &record, path, protection, key)?;
    let marker = marker(path, protection, &state, key)?;
    let floor = genesis_floor(&state)?;
    if record.phase == Phase::Complete {
        require(
            !exists(&journal.with_extension("pending"))?,
            "genesis_conflict",
        )?;
        require(
            contents(&path.join("FORMAT"))? == FORMAT
                && contents(&protection.join("INSTALLATION"))? == bytes(&marker)?
                && exists(&protection.join("FLOOR"))?,
            "genesis_completed_state_missing",
        )?;
        for pending in [
            path.join("FORMAT.pending"),
            protection.join("INSTALLATION.pending"),
            protection.join("FLOOR.pending"),
        ] {
            require(!exists(&pending)?, "genesis_conflict")?;
        }
        // Completion is permanent, but a visible complete rename is not proof
        // its parent barrier succeeded. Reaffirm current native state first.
        return open_complete(&proof, &record, path, protection, key, hook);
    }
    let mut complete = record.clone();
    complete.phase = Phase::Complete;
    complete.floor = Some(floor.clone());
    let installation = bytes(&marker)?;
    let protected_floor = floor_bytes(&state, &marker, &floor, key)?;
    check_prefix(
        &journal.with_extension("pending"),
        &signed_record(&complete, key)?,
    )?;
    check_publication(&path.join("FORMAT"), FORMAT)?;
    check_publication(&protection.join("INSTALLATION"), &installation)?;
    check_publication(&protection.join("FLOOR"), &protected_floor)?;
    // This read-only lease and copy precede every writable SQLite open,
    // including an empty-but-bound interrupted genesis.
    let snapshot =
        climax_ipc::production::ReadSnapshot::open(path, DATABASE).map_err(inspection_error)?;
    let copy = sql(Connection::open_with_flags(
        snapshot.database(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    ))?;
    let sql_state = inspect_sql(&copy, &marker, &state, &floor)?;
    drop(copy);
    // A published or pending initial floor can only follow committed genesis.
    if exists(&protection.join("FLOOR"))?
        || exists(&protection.join("FLOOR.pending"))?
        || exists(&journal.with_extension("pending"))?
    {
        require(sql_state == SqlState::Genesis, "genesis_unowned_floor")?;
    }
    check_bound(&proof, &record, path, protection, key)?;
    let lease = snapshot.into_writer().map_err(inspection_error)?;
    let protection_lease = open_file(&protection.join("writer.lock"), true)?;
    protection_lease.try_lock().map_err(|_| "writer_busy")?;
    check_bound(&proof, &record, path, protection, key)?;
    sync_proof(&proof, hook)?;
    sync_exact(
        &journal,
        &signed_record(&record, key)?,
        "bound_resume",
        hook,
    )?;
    hook("before_native_publication")?;
    publish(&path.join("FORMAT"), FORMAT, None, "format", hook)?;
    publish(
        &protection.join("INSTALLATION"),
        &installation,
        None,
        "installation",
        hook,
    )?;
    check_bound(&proof, &record, path, protection, key)?;
    hook("before_sql")?;
    let mut conn = connect(path, false)?;
    hook("after_writer_open")?;
    if sql_state == SqlState::Empty {
        initialize_sql(&mut conn, &marker, &state, key)?;
    }
    hook("after_sql")?;
    // Exact visible signed SQL may come from an earlier fsync error, so a
    // resumed transaction needs this barrier even when no SQL is rewritten.
    sync_sql_files(path, "genesis_sql", hook)?;
    check_bound(&proof, &record, path, protection, key)?;
    hook("before_floor")?;
    publish(
        &protection.join("FLOOR"),
        &protected_floor,
        None,
        "floor",
        hook,
    )?;
    hook("after_floor")?;
    check_bound(&proof, &record, path, protection, key)?;
    // Closing the native connection may checkpoint WAL into the database and
    // unlink sidecars. Make that handoff durable before publishing completion.
    sql(conn.close().map_err(|(_, error)| error))?;
    hook("after_sql_close")?;
    sync_sql_files(path, "closed_sql", hook)?;
    check_bound(&proof, &record, path, protection, key)?;
    publish(
        &journal,
        &signed_record(&complete, key)?,
        Some(&signed_record(&record, key)?),
        "complete",
        hook,
    )?;
    check_bound(&proof, &complete, path, protection, key)?;
    hook("before_publication")?;
    drop(lease);
    drop(protection_lease);
    open_complete(&proof, &complete, path, protection, key, hook)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, process::Command};

    thread_local! { static SYNC_ERROR: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) }; }
    // Inject the same I/O error a failing fsync syscall returns, through the
    // production error classifier. This never turns an unsupported filesystem
    // or a failed operation into success.
    pub(super) fn sync_all(file: &File, label: &str) -> std::io::Result<()> {
        if SYNC_ERROR.with(|value| value.get() == Some(label)) {
            return Err(std::io::Error::from_raw_os_error(
                rustix::io::Errno::IO.raw_os_error(),
            ));
        }
        file.sync_all()
    }
    struct SyncFailure(Option<&'static str>);
    impl SyncFailure {
        fn at(label: &'static str) -> Self {
            Self(SYNC_ERROR.with(|value| value.replace(Some(label))))
        }
    }
    impl Drop for SyncFailure {
        fn drop(&mut self) {
            SYNC_ERROR.with(|value| value.set(self.0));
        }
    }

    struct Fixture {
        parent: PathBuf,
        root: PathBuf,
        key: SigningKey,
        state: State,
        intent: Value,
    }
    impl Fixture {
        fn new(parent: &Path) -> Self {
            let parent = parent.join(format!(
                "climax-authority-genesis-{}",
                crate::control::auth::random_id().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
            let root = parent.join("authority");
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let document = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(
                &aws_lc_rs::rand::SystemRandom::new(),
            )
            .unwrap();
            let key = SigningKey::from_pkcs8(document.as_ref()).unwrap();
            create_file(&root.join("signing.pk8"), document.as_ref()).unwrap();
            let state = State::new(
                "a".repeat(32),
                rustix::process::geteuid().as_raw(),
                "b".repeat(64),
                key.public_key(),
            );
            let intent = json!({"schema":PREPARED_DOMAIN,"intent":"c".repeat(32),"authority":"a".repeat(32),
                "public_key":key.public_key(),"root_binding":binding(&root).unwrap(),
                "custody_sha256":"d".repeat(64),"plan_sha256":"e".repeat(64)});
            create_file(
                &root.join("SETUP-INTENT"),
                &bytes(&key.sign(PREPARED_DOMAIN, &intent).unwrap()).unwrap(),
            )
            .unwrap();
            Self {
                parent,
                root,
                key,
                state,
                intent,
            }
        }
        fn data(&self) -> PathBuf {
            self.root.join("data")
        }
        fn protection(&self) -> PathBuf {
            self.root.join("protection")
        }
        fn proof(&self) -> Result<PreparedProof> {
            PreparedProof::verify(
                &self.data(),
                &self.protection(),
                &self.state,
                &self.key,
                &self.intent,
            )
        }
        fn resume(&self) -> Result<ControlStore> {
            create_prepared(
                &self.data(),
                &self.protection(),
                self.state.clone(),
                &self.key,
                &self.intent,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.parent).unwrap();
        }
    }
    fn snapshot(path: &Path) -> BTreeMap<PathBuf, Value> {
        fn walk(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, Value>) {
            let m = fs::symlink_metadata(path).unwrap();
            out.insert(path.strip_prefix(root).unwrap().into(), json!({"dev":m.dev(),"ino":m.ino(),
                "mode":m.mode(),"nlink":m.nlink(),"length":m.len(),"mtime":[m.mtime(),m.mtime_nsec()],
                "bytes":if m.is_file() { hash(&fs::read(path).unwrap()) } else { String::new() }}));
            if m.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    walk(root, &entry.unwrap().path(), out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(path, path, &mut out);
        out
    }
    fn memory() -> (Connection, State, SigningKey, Marker, ControlFloor) {
        let key = SigningKey::ephemeral().unwrap();
        let state = State::new(
            "a".repeat(32),
            rustix::process::geteuid().as_raw(),
            "b".repeat(64),
            key.public_key(),
        );
        let marker = Marker {
            schema: SCHEMA.into(),
            authority: state.installation.authority_id.clone(),
            public_key: key.public_key(),
            database_binding: "/fixture/data:1:2".into(),
            protection_binding: "/fixture/protection:1:3".into(),
            local_uid: state.local_uid,
        };
        let floor = genesis_floor(&state).unwrap();
        (
            Connection::open_in_memory().unwrap(),
            state,
            key,
            marker,
            floor,
        )
    }
    #[test]
    fn pure_sql_accepts_only_empty_or_exact_signed_genesis() {
        let (mut c, state, key, marker, floor) = memory();
        assert_eq!(
            inspect_sql(&c, &marker, &state, &floor).unwrap(),
            SqlState::Empty
        );
        c.execute_batch("PRAGMA query_only=OFF").unwrap();
        initialize_sql(&mut c, &marker, &state, &key).unwrap();
        assert_eq!(
            inspect_sql(&c, &marker, &state, &floor).unwrap(),
            SqlState::Genesis
        );
        let mut wrong = state.clone();
        wrong.recovery_verifier = "c".repeat(64);
        assert!(inspect_sql(&c, &marker, &wrong, &floor).is_err());
        let mut wrong_marker = marker.clone();
        wrong_marker.database_binding.push('x');
        assert!(inspect_sql(&c, &wrong_marker, &state, &floor).is_err());
        c.execute_batch("PRAGMA query_only=OFF; UPDATE history SET signature=zeroblob(64)")
            .unwrap();
        assert!(inspect_sql(&c, &marker, &state, &floor).is_err());
    }
    #[test]
    fn pure_sql_rejects_unknown_schema_metadata_and_later_history() {
        for change in [
            "CREATE TABLE foreign_state(v TEXT)",
            "PRAGMA user_version=99",
            "PRAGMA application_id=123",
        ] {
            let (c, state, _, marker, floor) = memory();
            c.execute_batch(change).unwrap();
            assert!(
                inspect_sql(&c, &marker, &state, &floor).is_err(),
                "{change}"
            );
        }
        for change in [
            "PRAGMA user_version=99",
            "INSERT INTO identity VALUES('other','other')",
            "INSERT INTO management VALUES('actor','request','digest',x'00')",
            "CREATE TABLE future(v TEXT)",
            "INSERT INTO history SELECT 1,previous,digest,image,signature FROM history",
        ] {
            let (mut c, state, key, marker, floor) = memory();
            initialize_sql(&mut c, &marker, &state, &key).unwrap();
            c.execute_batch(change).unwrap();
            assert!(
                inspect_sql(&c, &marker, &state, &floor).is_err(),
                "{change}"
            );
        }
    }
    #[test]
    fn prepared_proof_rejects_wrong_intent_key_and_state_without_mutation() {
        let f = Fixture::new(&std::env::temp_dir());
        let before = snapshot(&f.root);
        for field in [
            "intent",
            "custody_sha256",
            "plan_sha256",
            "root_binding",
            "authority",
            "schema",
            "unknown",
        ] {
            let mut intent = f.intent.clone();
            intent[field] = json!("f".repeat(if field.contains("sha256") { 64 } else { 32 }));
            assert!(
                PreparedProof::verify(&f.data(), &f.protection(), &f.state, &f.key, &intent)
                    .is_err(),
                "{field}"
            );
        }
        let wrong_key = SigningKey::ephemeral().unwrap();
        assert!(
            PreparedProof::verify(&f.data(), &f.protection(), &f.state, &wrong_key, &f.intent)
                .is_err()
        );
        let mut changed = f.state.clone();
        changed.last_now_ms = 1;
        assert!(
            PreparedProof::verify(&f.data(), &f.protection(), &changed, &f.key, &f.intent).is_err()
        );
        let proof = f.proof().unwrap();
        proof.check().unwrap();
        assert_eq!(f.proof().err().unwrap(), "prepared_busy");
        drop(proof);
        assert_eq!(snapshot(&f.root), before);
    }
    #[test]
    fn prepared_proof_rejects_replaced_root_proof_inode_and_unknown_files() {
        let f = Fixture::new(&std::env::temp_dir());
        let proof = f.proof().unwrap();
        let original = f.parent.join("original-proof");
        fs::rename(f.root.join("SETUP-INTENT"), &original).unwrap();
        create_file(&f.root.join("SETUP-INTENT"), &fs::read(&original).unwrap()).unwrap();
        let before = snapshot(&f.root);
        assert!(proof.check().is_err());
        assert_eq!(snapshot(&f.root), before);
        drop(proof);
        create_file(&f.root.join("unknown"), b"unrelated").unwrap();
        let before = snapshot(&f.root);
        assert!(f.proof().is_err());
        assert_eq!(snapshot(&f.root), before);
    }
    #[test]
    fn atomic_publication_resumes_every_partial_prefix_and_rejects_conflict() {
        let f = Fixture::new(&std::env::temp_dir());
        let target = f.parent.join("publication");
        let wanted = bytes(&f.key.sign("fixture", &json!({"id":"original"})).unwrap()).unwrap();
        for stage in [
            "test_created",
            "test_partial",
            "test_written",
            "test_synced",
            "test_renamed",
            "test_directory_synced",
        ] {
            let path = target.with_extension(stage);
            let result = publish(&path, &wanted, None, "test", &mut |at| {
                if at == stage { Err("fault") } else { Ok(()) }
            });
            assert_eq!(result, Err("fault"));
            publish(&path, &wanted, None, "test", &mut |_| Ok(())).unwrap();
            assert_eq!(contents(&path).unwrap(), wanted);
        }
        let path = f.parent.join("conflict");
        create_file(&path.with_extension("pending"), b"unrelated").unwrap();
        let before = snapshot(&f.parent);
        assert!(publish(&path, &wanted, None, "test", &mut |_| Ok(())).is_err());
        assert_eq!(snapshot(&f.parent), before);
    }
    #[test]
    fn renamed_publication_retries_failed_file_and_parent_barriers() {
        // These are real disposable renames with an injected fsync error at the
        // attempted syscall, not process exits after successful fsync.
        for replacement in [false, true] {
            for fail_at in ["test_final_sync_attempt", "test_directory_sync_attempt"] {
                let f = Fixture::new(&std::env::temp_dir());
                let path = f.parent.join("publication");
                let old = b"old signed record";
                let wanted = b"new signed record";
                if replacement {
                    create_file(&path, old).unwrap();
                }
                let previous = replacement.then_some(old.as_slice());
                assert_eq!(
                    publish(
                        &path,
                        wanted,
                        previous,
                        "test",
                        &mut |at| if at == fail_at {
                            Err("injected_sync_error")
                        } else {
                            Ok(())
                        }
                    ),
                    Err("injected_sync_error")
                );
                assert_eq!(contents(&path).unwrap(), wanted);
                assert!(!path.with_extension("pending").exists());
                let original = pin(&path, false).unwrap();
                // The already-renamed retry must still fail at the same barrier,
                // rather than report success merely because its bytes match.
                assert_eq!(
                    publish(
                        &path,
                        wanted,
                        previous,
                        "test",
                        &mut |at| if at == fail_at {
                            Err("injected_sync_error")
                        } else {
                            Ok(())
                        }
                    ),
                    Err("injected_sync_error")
                );
                let mut events = Vec::new();
                publish(&path, wanted, previous, "test", &mut |at| {
                    events.push(at.to_string());
                    Ok(())
                })
                .unwrap();
                assert_eq!(
                    events,
                    [
                        "test_final_sync_attempt",
                        "test_final_synced",
                        "test_directory_sync_attempt",
                        "test_directory_synced"
                    ]
                );
                assert!(pin(&path, false).unwrap() == original);
            }
        }
    }
    #[test]
    fn actual_sync_io_error_after_disposable_rename_retries_original_inode() {
        for replacement in [false, true] {
            for label in ["test", "test_final", "test_directory"] {
                let f = Fixture::new(&std::env::temp_dir());
                let path = f.parent.join("publication");
                let old = b"previous signed record";
                let wanted = b"current signed record";
                if replacement {
                    create_file(&path, old).unwrap();
                }
                let previous = replacement.then_some(old.as_slice());
                let failure = SyncFailure::at(label);
                assert_eq!(
                    publish(&path, wanted, previous, "test", &mut |_| Ok(())),
                    Err("snapshot_inconclusive")
                );
                let retained = if label == "test" {
                    path.with_extension("pending")
                } else {
                    path.clone()
                };
                assert_eq!(contents(&retained).unwrap(), wanted);
                let original = pin(&retained, false).unwrap();
                assert_eq!(
                    publish(&path, wanted, previous, "test", &mut |_| Ok(())),
                    Err("snapshot_inconclusive")
                );
                assert!(pin(&retained, false).unwrap() == original);
                drop(failure);
                let mut events = Vec::new();
                publish(&path, wanted, previous, "test", &mut |at| {
                    events.push(at.to_string());
                    Ok(())
                })
                .unwrap();
                assert!(pin(&path, false).unwrap() == original);
                assert!(!path.with_extension("pending").exists());
                assert!(events.iter().any(|event| event == "test_final_synced"));
                assert!(events.iter().any(|event| event == "test_directory_synced"));
            }
        }
    }
    #[test]
    fn retained_pending_and_empty_files_repeat_failed_syncs_without_replacement() {
        let f = Fixture::new(&std::env::temp_dir());
        let target = f.parent.join("publication");
        let pending = target.with_extension("pending");
        create_file(&pending, b"par").unwrap();
        let original = pin(&pending, false).unwrap();
        assert_eq!(
            publish(&target, b"partial completed", None, "test", &mut |at| if at
                == "test_sync_attempt"
            {
                Err("injected_sync_error")
            } else {
                Ok(())
            }),
            Err("injected_sync_error")
        );
        assert!(!target.exists());
        assert_eq!(contents(&pending).unwrap(), b"partial completed");
        assert!(pin(&pending, false).unwrap() == original);
        assert_eq!(
            publish(&target, b"partial completed", None, "test", &mut |at| if at
                == "test_sync_attempt"
            {
                Err("injected_sync_error")
            } else {
                Ok(())
            }),
            Err("injected_sync_error")
        );
        publish(&target, b"partial completed", None, "test", &mut |_| Ok(())).unwrap();
        assert!(pin(&target, false).unwrap() == original);

        for fail_at in [
            "data_directory_sync_attempt",
            "protection_directory_sync_attempt",
            "database_sync_attempt",
            "data_lease_sync_attempt",
            "protection_lease_sync_attempt",
            "empty_data_directory_sync_attempt",
            "empty_protection_directory_sync_attempt",
        ] {
            let f = Fixture::new(&std::env::temp_dir());
            assert_eq!(
                create_empty(&f.data(), &f.protection(), &mut |at| if at == fail_at {
                    Err("injected_sync_error")
                } else {
                    Ok(())
                }),
                Err("injected_sync_error")
            );
            let retained: Vec<_> = [
                f.data(),
                f.protection(),
                f.data().join(DATABASE),
                f.data().join("writer.lock"),
                f.protection().join("writer.lock"),
            ]
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| {
                let pin = metadata_pin(&fs::metadata(&p).unwrap());
                (p, pin)
            })
            .collect();
            assert_eq!(
                create_empty(&f.data(), &f.protection(), &mut |at| if at == fail_at {
                    Err("injected_sync_error")
                } else {
                    Ok(())
                }),
                Err("injected_sync_error")
            );
            create_empty(&f.data(), &f.protection(), &mut |_| Ok(())).unwrap();
            for (path, original) in retained {
                assert!(metadata_pin(&fs::metadata(path).unwrap()) == original);
            }
        }
    }
    #[test]
    fn sql_and_proof_barriers_have_explicit_retryable_dependency_order() {
        let f = Fixture::new(&std::env::temp_dir());
        create_empty(&f.data(), &f.protection(), &mut |_| Ok(())).unwrap();
        create_file(
            &f.data().join(format!("{DATABASE}-wal")),
            b"disposable WAL bytes",
        )
        .unwrap();
        let before = snapshot(&f.root);
        for fail_at in [
            "sql_wal_sync_attempt",
            "sql_database_sync_attempt",
            "sql_directory_sync_attempt",
        ] {
            assert_eq!(
                sync_sql_files(&f.data(), "sql", &mut |at| if at == fail_at {
                    Err("injected_sync_error")
                } else {
                    Ok(())
                }),
                Err("injected_sync_error")
            );
        }
        let mut events = Vec::new();
        sync_sql_files(&f.data(), "sql", &mut |at| {
            events.push(at.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            events,
            [
                "sql_wal_sync_attempt",
                "sql_wal_synced",
                "sql_database_sync_attempt",
                "sql_database_synced",
                "sql_directory_sync_attempt",
                "sql_directory_synced"
            ]
        );
        let proof = f.proof().unwrap();
        for fail_at in [
            "prepared_proof_final_sync_attempt",
            "prepared_proof_directory_sync_attempt",
            "prepared_root_directory_sync_attempt",
        ] {
            assert_eq!(
                sync_proof(&proof, &mut |at| if at == fail_at {
                    Err("injected_sync_error")
                } else {
                    Ok(())
                }),
                Err("injected_sync_error")
            );
        }
        sync_proof(&proof, &mut |_| Ok(())).unwrap();
        assert_eq!(snapshot(&f.root), before);
    }
    #[test]
    fn production_guard_keeps_unsupported_filesystem_unchanged() {
        let f = Fixture::new(&std::env::temp_dir());
        if local_filesystem(&f.root).is_ok() {
            return;
        }
        let before = snapshot(&f.root);
        assert_eq!(f.resume().err().unwrap(), "unsupported_filesystem");
        assert_eq!(snapshot(&f.root), before);
    }
    #[test]
    fn read_only_snapshot_preflight_rejects_foreign_sql_without_source_writes() {
        for foreign in [false, true] {
            let f = Fixture::new(&std::env::temp_dir());
            create_empty(&f.data(), &f.protection(), &mut |_| Ok(())).unwrap();
            let marker = marker(&f.data(), &f.protection(), &f.state, &f.key).unwrap();
            let floor = genesis_floor(&f.state).unwrap();
            if foreign {
                let c = Connection::open(f.data().join(DATABASE)).unwrap();
                c.execute_batch("CREATE TABLE foreign_state(v TEXT); INSERT INTO foreign_state VALUES('unrelated')").unwrap();
            }
            let before = snapshot(&f.root);
            let source = climax_ipc::production::ReadSnapshot::open(&f.data(), DATABASE).unwrap();
            let copy = Connection::open_with_flags(
                source.database(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let result = inspect_sql(&copy, &marker, &f.state, &floor);
            if foreign {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), SqlState::Empty);
            }
            drop(copy);
            source.check().unwrap();
            drop(source);
            assert_eq!(snapshot(&f.root), before);
        }
    }
    fn durable_parent() -> PathBuf {
        let parent = PathBuf::from(std::env::var_os("CLIMAX_DURABLE_TEST_ROOT").expect(
            "set CLIMAX_DURABLE_TEST_ROOT to a qualified private ext4/XFS/Btrfs directory",
        ));
        pin(&parent, true).unwrap();
        local_filesystem(&parent).unwrap();
        parent
    }
    #[test]
    fn durable_crash_child() {
        let Some(root) = std::env::var_os("CLIMAX_AUTHORITY_GENESIS_CHILD") else {
            return;
        };
        let root = PathBuf::from(root);
        let stage = std::env::var("CLIMAX_AUTHORITY_GENESIS_STAGE").unwrap();
        let key = SigningKey::from_pkcs8(&fs::read(root.join("signing.pk8")).unwrap()).unwrap();
        let signed: Signed =
            serde_json::from_slice(&fs::read(root.join("SETUP-INTENT")).unwrap()).unwrap();
        let intent: Value = signed.verify(PREPARED_DOMAIN, &key.public_key()).unwrap();
        let state = State::new(
            "a".repeat(32),
            rustix::process::geteuid().as_raw(),
            "b".repeat(64),
            key.public_key(),
        );
        create_with(
            &root.join("data"),
            &root.join("protection"),
            state,
            &key,
            &intent,
            &mut |at| {
                if at == stage {
                    std::process::exit(87);
                }
                Ok(())
            },
        )
        .unwrap();
        panic!("did not reach durable crash boundary {stage}");
    }
    #[test]
    #[ignore = "requires qualified ext4/XFS/Btrfs, exact release SQLite, and CLIMAX_DURABLE_TEST_ROOT; overlay is unsupported"]
    fn durable_all_genesis_boundaries_resume_original_inodes() {
        let parent = durable_parent();
        let mut stages = vec![
            "empty_files_synced".to_string(),
            "before_native_publication".into(),
            "before_sql".into(),
            "after_writer_open".into(),
            "after_sql".into(),
            "before_floor".into(),
            "after_floor".into(),
            "before_publication".into(),
        ];
        for label in ["data", "protection"] {
            for suffix in ["created", "directory_synced"] {
                stages.push(format!("{label}_{suffix}"));
            }
        }
        for label in ["database", "data_lease", "protection_lease"] {
            for suffix in ["created", "synced"] {
                stages.push(format!("{label}_{suffix}"));
            }
        }
        for label in [
            "reserved",
            "bound",
            "format",
            "installation",
            "floor",
            "complete",
        ] {
            for suffix in [
                "created",
                "partial",
                "written",
                "synced",
                "renamed",
                "directory_synced",
            ] {
                stages.push(format!("{label}_{suffix}"));
            }
        }
        for stage in stages {
            let f = Fixture::new(&parent);
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store::control::genesis::tests::durable_crash_child",
                    "--nocapture",
                ])
                .env("CLIMAX_AUTHORITY_GENESIS_CHILD", &f.root)
                .env("CLIMAX_AUTHORITY_GENESIS_STAGE", &stage)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(87), "{stage}");
            let original: BTreeMap<_, _> = [
                f.data(),
                f.protection(),
                f.data().join(DATABASE),
                f.data().join("writer.lock"),
                f.protection().join("writer.lock"),
            ]
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| {
                let value = metadata_pin(&fs::symlink_metadata(&p).unwrap());
                (p, value)
            })
            .collect();
            let store = f.resume().unwrap_or_else(|e| panic!("{stage}: {e}"));
            assert_eq!(store.floor(), genesis_floor(&f.state).unwrap());
            drop(store);
            for (path, before) in original {
                assert!(
                    metadata_pin(&fs::symlink_metadata(&path).unwrap()) == before,
                    "{stage}: {}",
                    path.display()
                );
            }
            let pins = native_pins(&f.data(), &f.protection()).unwrap();
            drop(f.resume().unwrap());
            assert!(
                native_pins(&f.data(), &f.protection()).unwrap() == pins,
                "{stage}"
            );
            // A completed reservation must reopen later native history rather
            // than requiring or recreating a zero-revision genesis image.
            let mut store = f.resume().unwrap();
            let mut later = store.state.clone();
            later.last_now_ms = 1;
            store.commit(later, &f.key).unwrap();
            drop(store);
            let resumed = f.resume().unwrap();
            assert_eq!(resumed.floor().sequence, 1, "{stage}");
            assert_eq!(resumed.state.last_now_ms, 1, "{stage}");
        }
    }
    #[test]
    #[ignore = "requires qualified ext4/XFS/Btrfs, exact release SQLite and CLIMAX_DURABLE_TEST_ROOT; no power-loss claim"]
    fn durable_sync_errors_retry_the_full_dependency_graph() {
        let parent = durable_parent();
        let stages = [
            "prepared_proof_final_sync_attempt",
            "prepared_root_directory_sync_attempt",
            "reserved_sync_attempt",
            "reserved_final_sync_attempt",
            "reserved_directory_sync_attempt",
            "reserved_resume_final_sync_attempt",
            "reserved_resume_directory_sync_attempt",
            "data_directory_sync_attempt",
            "database_sync_attempt",
            "data_lease_sync_attempt",
            "protection_lease_sync_attempt",
            "empty_data_directory_sync_attempt",
            "empty_protection_directory_sync_attempt",
            "bound_sync_attempt",
            "bound_final_sync_attempt",
            "bound_directory_sync_attempt",
            "bound_resume_final_sync_attempt",
            "bound_resume_directory_sync_attempt",
            "format_sync_attempt",
            "format_final_sync_attempt",
            "format_directory_sync_attempt",
            "installation_sync_attempt",
            "installation_final_sync_attempt",
            "installation_directory_sync_attempt",
            "genesis_sql_database_sync_attempt",
            "genesis_sql_directory_sync_attempt",
            "floor_sync_attempt",
            "floor_final_sync_attempt",
            "floor_directory_sync_attempt",
            "closed_sql_database_sync_attempt",
            "closed_sql_directory_sync_attempt",
            "complete_sync_attempt",
            "complete_final_sync_attempt",
            "complete_directory_sync_attempt",
            "completed_sql_database_sync_attempt",
            "completed_sql_directory_sync_attempt",
            "completed_floor_final_sync_attempt",
            "completed_floor_directory_sync_attempt",
            "completed_journal_final_sync_attempt",
            "completed_journal_directory_sync_attempt",
            "handoff_sql_database_sync_attempt",
            "handoff_sql_directory_sync_attempt",
            "handoff_floor_final_sync_attempt",
            "handoff_floor_directory_sync_attempt",
            "handoff_journal_final_sync_attempt",
            "handoff_journal_directory_sync_attempt",
        ];
        for fail_at in stages {
            let f = Fixture::new(&parent);
            assert_eq!(
                create_with(
                    &f.data(),
                    &f.protection(),
                    f.state.clone(),
                    &f.key,
                    &f.intent,
                    &mut |at| if at == fail_at {
                        Err("injected_sync_error")
                    } else {
                        Ok(())
                    }
                )
                .err()
                .unwrap(),
                "injected_sync_error",
                "{fail_at}"
            );
            let retained: Vec<_> = [
                f.data(),
                f.protection(),
                f.data().join(DATABASE),
                f.data().join("writer.lock"),
                f.protection().join("writer.lock"),
            ]
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| {
                let pin = metadata_pin(&fs::metadata(&p).unwrap());
                (p, pin)
            })
            .collect();
            let mut events = Vec::new();
            let store = create_with(
                &f.data(),
                &f.protection(),
                f.state.clone(),
                &f.key,
                &f.intent,
                &mut |at| {
                    events.push(at.to_string());
                    Ok(())
                },
            )
            .unwrap_or_else(|e| panic!("{fail_at}: {e}"));
            assert_eq!(store.floor(), genesis_floor(&f.state).unwrap(), "{fail_at}");
            assert!(
                events
                    .iter()
                    .any(|at| at == "completed_floor_directory_synced"),
                "{fail_at}"
            );
            assert!(
                events
                    .iter()
                    .any(|at| at == "completed_journal_directory_synced"),
                "{fail_at}"
            );
            assert!(
                events.iter().any(|at| at == "native_handoff_synced"),
                "{fail_at}"
            );
            for (path, original) in retained {
                assert!(
                    metadata_pin(&fs::metadata(path).unwrap()) == original,
                    "{fail_at}"
                );
            }
        }
    }
    #[test]
    #[ignore = "requires qualified ext4/XFS/Btrfs and CLIMAX_DURABLE_TEST_ROOT; overlay is unsupported"]
    fn durable_wrong_intent_inodes_unknown_bytes_and_schema_remain_untouched() {
        let parent = durable_parent();
        for mutation in [
            "intent",
            "key",
            "database",
            "data",
            "protection",
            "data_lease",
            "protection_lease",
            "unknown",
            "bytes",
            "schema",
        ] {
            let f = Fixture::new(&parent);
            assert_eq!(
                create_with(
                    &f.data(),
                    &f.protection(),
                    f.state.clone(),
                    &f.key,
                    &f.intent,
                    &mut |at| if at == "before_sql" {
                        Err("fault")
                    } else {
                        Ok(())
                    }
                )
                .err()
                .unwrap(),
                "fault"
            );
            let mut intent = f.intent.clone();
            let wrong_key = SigningKey::ephemeral().unwrap();
            match mutation {
                "intent" => intent["intent"] = json!("f".repeat(32)),
                "key" => {}
                "unknown" => create_file(&f.data().join("foreign"), b"foreign").unwrap(),
                "bytes" => fs::write(f.data().join(DATABASE), b"foreign database").unwrap(),
                "schema" => {
                    let c = Connection::open(f.data().join(DATABASE)).unwrap();
                    c.execute_batch("CREATE TABLE foreign_data(x TEXT)")
                        .unwrap();
                }
                other => {
                    let path = match other {
                        "database" => f.data().join(DATABASE),
                        "data" => f.data(),
                        "protection" => f.protection(),
                        "data_lease" => f.data().join("writer.lock"),
                        _ => f.protection().join("writer.lock"),
                    };
                    let retained = f.parent.join("retained");
                    fs::rename(&path, &retained).unwrap();
                    if retained.is_dir() {
                        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
                    } else {
                        create_file(&path, &fs::read(&retained).unwrap()).unwrap();
                    }
                }
            }
            let before = snapshot(&f.root);
            assert!(
                create_prepared(
                    &f.data(),
                    &f.protection(),
                    f.state.clone(),
                    if mutation == "key" {
                        &wrong_key
                    } else {
                        &f.key
                    },
                    &intent
                )
                .is_err(),
                "{mutation}"
            );
            assert_eq!(snapshot(&f.root), before, "{mutation}");
        }
    }
}
