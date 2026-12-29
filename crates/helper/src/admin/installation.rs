//! Narrow first-disabled-install support. The fixed root launcher validates the
//! complete policy/release/activation pins before entering this module. There is
//! no reset, adoption, migration, arbitrary path or runtime initialization API.
use super::{Floor, Installation, Owner, launcher, store};
use crate::{Result, need, protected::mac};
use climax_contracts::canonical::{canonical, committed, hex, raw_digest};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, fs::{FileExt, MetadataExt, OpenOptionsExt}},
    path::Path,
};

const STATE: &str = "/var/lib/climax/admin/state";
const KEY: &str = "/var/lib/climax/admin/journal.key";
const FLOOR: &str = "/var/lib/climax/admin/floor.json";
// An empty owner contains only its bounded policy fingerprint and three tables.
// This is an inspection bound, not an increase to any runtime journal allowance.
const GENESIS_LIMIT: usize = 4 * 1_048_576;
const CORRECTION: &str = "admin_initialize_correction_required";

fn root_only() -> Result<()> {
    need(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root()
        && rustix::process::getegid().as_raw() == 0, "admin_initialize_root_required")
}

/// Borrow the coordinator's existing exclusive open-file description. Calling
/// try_lock on a duplicate of that description retains the same exclusive lock;
/// independently opening a busy lock cannot pass. Never unlock this File: its
/// close leaves the coordinator's retained duplicate, and lock, intact.
pub(super) fn borrow_activation_lease(policy: &Value, activation: &File, lease: File) -> Result<File> {
    root_only()?;
    let raw = launcher::read_file(activation, 16_777_216)?;
    need(raw_digest(&raw) == policy["activation"]["sha256"], "admin_activation_digest")?;
    let value: Value = serde_json::from_slice(&raw)?;
    let root = launcher::path(&value["root"])?;
    need(launcher::path(&policy["activation"]["path"])? == root.join("lifecycle/activation.json"),
        "admin_activation_locator")?;
    let uid = u32::try_from(policy["activation"]["uid"].as_u64().ok_or("admin_activation_owner")?)?;
    let current = launcher::activation_file(&root.join("lifecycle/writer.lock"), uid)?;
    same_exclusive(&current, &lease)?;
    launcher::check_activation_selection(policy, &value, &lease)?;
    Ok(lease)
}

fn same_exclusive(current: &File, inherited: &File) -> Result<()> {
    let actual = current.metadata()?;
    let held = inherited.metadata()?;
    need(actual.is_file() && actual.nlink() == 1 && actual.len() == 0
        && actual.mode() & 0o7777 == 0o600
        && stamp(&actual) == stamp(&held), "admin_activation_lease_changed")?;
    inherited.try_lock().map_err(|_| "admin_activation_busy")?;
    need(stamp(&current.metadata()?) == stamp(&inherited.metadata()?), "admin_activation_lease_changed")
}

#[derive(Clone, Copy)]
struct Paths<'a> { state: &'a Path, key: &'a Path, floor: &'a Path }
fn fixed_paths<'a>(policy: &'a Value, installation: &Installation) -> Result<Paths<'a>> {
    need(policy["enabled"] == false && !installation.enabled()
        && policy["installation"] == *installation.value(), "admin_initialize_disabled_required")?;
    let paths = Paths { state: launcher::path(&policy["state_root"])?,
        key: launcher::path(&policy["journal_key_path"])?, floor: launcher::path(&policy["floor_path"])? };
    need(paths.state == Path::new(STATE) && paths.key == Path::new(KEY) && paths.floor == Path::new(FLOOR),
        "admin_initialize_fixed_layout")?;
    Ok(paths)
}
fn protected_parents(paths: Paths<'_>) -> Result<()> {
    for target in [paths.state, paths.key, paths.floor] {
        let parent = crate::workload::protected_path(target.parent().ok_or("admin_initialize_parent")?, 0, true, true)?;
        need(parent.metadata()?.mode() & 0o7777 == 0o700 && parent.metadata()?.gid() == 0,
            "admin_initialize_parent")?;
    }
    Ok(())
}

/// Empty, unpublished data for the root installer's existing transaction.
/// This entrance never reads host-owned state, opens activation, or launches.
pub(crate) fn prepare_successor_store(transaction: &str, provision: &Value,
    check: &dyn Fn() -> Result<()>) -> Result<Value> {
    root_only()?;
    super::keys(provision, &["release", "installation", "directory"])?;
    climax_contracts::schema::validate(&provision["release"], "digest")?;
    need(!transaction.is_empty() && transaction.len()<=96
        && transaction.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        CORRECTION)?;
    let release=Path::new("/opt/climax/releases").join(provision["release"].as_str().ok_or(CORRECTION)?);
    need(std::env::current_exe()? == release.join("bin/climax-workload-launcher"), CORRECTION)?;
    let installation=Installation::decode(&canonical(&provision["installation"])?)?;
    let stage=Path::new("/var/lib/climax/admin").join(format!(".successor-{transaction}"));
    let paths=Paths {state:&stage.join("state"),key:&stage.join("journal.key"),
        floor:&stage.join("floor.json")};
    protected_parents(paths)?;
    let unchanged=|| -> Result<()> {
        check()?;
        let m=crate::workload::protected_path(&stage,0,true,true)?.metadata()?;
        need(m.gid()==0 && m.mode()&0o7777==0o700
            && provision["directory"]==json!([m.dev(),m.ino()]), CORRECTION)
    };
    unchanged()?;
    // Reuse complete empty genesis after lost acknowledgement. A partial
    // creation can only be reclaimed inside this journal-owned staging inode.
    let floor=match inspect_paths(paths,&installation) {
        Ok(floor)=>floor,
        Err(_)=>{
            discard_partial_successor(&stage,paths,&unchanged)?;
            create_fresh(paths,&installation)?
        },
    };
    unchanged()?;
    Ok(json!({"owner":installation.value()["helper"],"floor":floor.value(),
        "used":{"events":0,"attempts":0,"exchanges":0},"originals":[]}))
}

fn discard_partial_successor(stage: &Path, paths: Paths<'_>,
    check: &dyn Fn()->Result<()>) -> Result<()> {
    let valid=|path:&Path| -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(m)=>{need(m.is_file() && m.uid()==0 && m.gid()==0 && m.mode()&0o7777==0o600
                && m.nlink()==1, CORRECTION)?;Ok(true)},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
            Err(e)=>Err(e.into()),
        }
    };
    for entry in fs::read_dir(stage)? {
        need(["state","journal.key","floor.json"].iter().any(|name|entry.as_ref()
            .is_ok_and(|entry|entry.file_name()==*name)), CORRECTION)?;
    }
    let state_present=match fs::symlink_metadata(paths.state) {
        Ok(_)=>true,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
        Err(e)=>return Err(e.into()),
    };
    let mut files=Vec::new();
    if state_present {
        let state=crate::workload::protected_path(paths.state,0,true,true)?;
        need(state.metadata()?.mode()&0o7777==0o700 && state.metadata()?.gid()==0,CORRECTION)?;
        for entry in fs::read_dir(paths.state)? {
            let entry=entry?;
            need(["helper.sqlite3","helper.sqlite3-wal","helper.sqlite3-shm","helper.sqlite3-journal","writer.lock"]
                .iter().any(|name|entry.file_name()==*name) && valid(&entry.path())?, CORRECTION)?;
            files.push(entry.path());
        }
    }
    for path in [paths.key,paths.floor] {
        if valid(path)? {files.push(path.into());}
    }
    for path in files {check()?;fs::remove_file(path)?;}
    if state_present {fs::remove_dir(paths.state)?;}
    File::open(stage)?.sync_all()?;
    check()
}

/// Only fresh exclusive creation. A failure retains every artifact and cannot be
/// retried as creation. The caller must durably record its attempted phase before
/// invoking this entry; a later exact inspection is not permission to adopt an
/// owner found during a new installation's absence preflight.
pub(super) fn create_owner(policy: &Value, installation: &Installation) -> Result<Floor> {
    root_only()?;
    let paths = fixed_paths(policy, installation)?;
    protected_parents(paths)?;
    create_fresh(paths, installation).map_err(|_| CORRECTION.into())
}

struct Secret([u8; 32]);
impl Drop for Secret { fn drop(&mut self) { self.0.fill(0); } }
fn create_fresh(paths: Paths<'_>, installation: &Installation) -> Result<Floor> {
    need(paths.state != paths.key && paths.state != paths.floor && paths.key != paths.floor
        && !paths.key.starts_with(paths.state) && !paths.floor.starts_with(paths.state), "admin_initialize_paths")?;
    for target in [paths.state, paths.key, paths.floor] {
        match fs::symlink_metadata(target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            _ => return Err(CORRECTION.into()),
        }
    }
    let mut key = Secret([0; 32]);
    File::open("/dev/urandom")?.read_exact(&mut key.0)?;
    // These are the first effects. No error path removes or repairs evidence.
    let mut key_file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(paths.key)?;
    key_file.write_all(&key.0)?;
    key_file.sync_all()?;
    File::open(paths.key.parent().ok_or("admin_initialize_parent")?)?.sync_all()?;
    let owner = Owner::create(paths.state, installation, key.0)?;
    let floor = owner.floor();
    // Close the writer before inspection. An uncheckpointed WAL after an
    // interrupted/failed close is uncertainty, not recoverable empty genesis.
    drop(owner);
    let mut checkpoint = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(paths.floor)?;
    checkpoint.write_all(&canonical(&floor.value())?)?;
    checkpoint.sync_all()?;
    File::open(paths.floor.parent().ok_or("admin_initialize_parent")?)?.sync_all()?;
    need(inspect_paths(paths, installation)? == floor, CORRECTION)?;
    Ok(floor)
}

/// Non-mutating lost-ack inspection only. It deliberately rejects any sidecar,
/// partial initialization or nonempty history. It never calls Store::open,
/// Owner::open, WAL recovery, checkpoint repair, or any CREATE/UPDATE on source.
pub(super) fn inspect_owner(policy: &Value, installation: &Installation) -> Result<Floor> {
    root_only()?;
    let paths = fixed_paths(policy, installation)?;
    protected_parents(paths).map_err(|_| CORRECTION)?;
    crate::workload::protected_path(paths.state, 0, true, true).map_err(|_| CORRECTION)?;
    inspect_paths(paths, installation).map_err(|_| CORRECTION.into())
}

// Include times and length so stable inode alone cannot conceal a rewritten
// snapshot. atime is deliberately excluded: reads need not preserve access time.
fn stamp(m: &fs::Metadata) -> (u64, u64, u32, u32, u32, u64, u64, i64, i64, i64, i64) {
    (m.dev(), m.ino(), m.uid(), m.gid(), m.mode(), m.nlink(), m.len(),
        m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())
}
fn private_file(path: &Path, maximum: usize) -> Result<File> {
    let before = fs::symlink_metadata(path)?;
    need(before.is_file() && !before.file_type().is_symlink() && before.nlink() == 1
        && before.uid() == rustix::process::geteuid().as_raw()
        && before.gid() == rustix::process::getegid().as_raw()
        && before.mode() & 0o7777 == 0o600 && before.len() <= maximum as u64, CORRECTION)?;
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path)?;
    need(stamp(&before) == stamp(&file.metadata()?), CORRECTION)?;
    Ok(file)
}
fn bytes(file: &File, maximum: usize) -> Result<Vec<u8>> {
    let len = usize::try_from(file.metadata()?.len())?;
    need(len <= maximum, CORRECTION)?;
    let mut raw = vec![0; len]; file.read_exact_at(&mut raw, 0)?; Ok(raw)
}
fn inventory(root: &Path) -> Result<()> {
    let m = fs::symlink_metadata(root)?;
    need(m.is_dir() && !m.file_type().is_symlink() && m.uid() == rustix::process::geteuid().as_raw()
        && m.gid() == rustix::process::getegid().as_raw() && m.mode() & 0o7777 == 0o700
        && fs::canonicalize(root)? == root, CORRECTION)?;
    let mut names = fs::read_dir(root)?.map(|e| e.map(|e| e.file_name())).collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    need(names == ["helper.sqlite3", "writer.lock"].map(std::ffi::OsString::from), CORRECTION)
}
fn unchanged(path: &Path, file: &File, before: &fs::Metadata, raw: &[u8]) -> Result<()> {
    need(stamp(&fs::symlink_metadata(path)?) == stamp(before)
        && stamp(&file.metadata()?) == stamp(before)
        && bytes(file, raw.len())? == raw, CORRECTION)
}
fn immutable_uri(path: &Path) -> String {
    // Quote every byte, including URI metacharacters; no caller data becomes a
    // SQLite URI parameter. immutable guarantees no source -wal/-shm creation.
    let quoted = path.as_os_str().as_bytes().iter().map(|b| format!("%{b:02X}")).collect::<String>();
    format!("file:{quoted}?immutable=1")
}
fn inspect_paths(paths: Paths<'_>, installation: &Installation) -> Result<Floor> {
    inventory(paths.state)?;
    let root_before = fs::symlink_metadata(paths.state)?;
    let lock_path = paths.state.join("writer.lock");
    let lease = private_file(&lock_path, 0)?;
    let lock_before = lease.metadata()?;
    lease.try_lock().map_err(|_| CORRECTION)?;
    inventory(paths.state)?;
    let key_file = private_file(paths.key, 32)?;
    let key_before = key_file.metadata()?;
    let key_raw = bytes(&key_file, 32)?;
    let key = Secret(key_raw.as_slice().try_into()?);
    let floor_file = private_file(paths.floor, 4096)?;
    let floor_before = floor_file.metadata()?;
    let floor_raw = bytes(&floor_file, 4096)?;
    let floor = Floor::decode(&committed(&floor_raw)?)?;
    need(floor.sequence == 0, CORRECTION)?;
    let db_path = paths.state.join("helper.sqlite3");
    let db_file = private_file(&db_path, GENESIS_LIMIT)?;
    let db_before = db_file.metadata()?;
    let db_raw = bytes(&db_file, GENESIS_LIMIT)?;
    // The held exclusive helper lease and absent sidecars make immutable safe:
    // there is no live writer or WAL whose committed pages could be ignored.
    let db = Connection::open_with_flags(immutable_uri(&db_path), OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    need(rusqlite::version() == "3.53.4", "unqualified_sqlite")?;
    let selected: Value = serde_json::from_slice(include_bytes!("../../../../tools/climax/sqlite.json"))?;
    need(db.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0))? == selected["source_id"],
        "unqualified_sqlite")?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(store::SQL)?;
    need(store::schema(&db)? == store::schema(&reference)?
        && db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == 1129138490
        && db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 1
        && db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok", CORRECTION)?;
    let identity = canonical(&store::identity(paths.state, &installation.fingerprint())?)?;
    let saved: Vec<u8> = db.query_row("SELECT bytes FROM identity WHERE singleton=1", [], |r| r.get(0))?;
    let high: (i64, String) = db.query_row("SELECT sequence,digest FROM high_water WHERE singleton=1", [],
        |r| Ok((r.get(0)?, r.get(1)?)))?;
    let genesis = hex(&mac(&key.0, b"climax.admin.helper-identity/1\0", &identity));
    need(saved == identity && floor.digest == genesis && high == (0, genesis)
        && db.query_row("SELECT count(*) FROM identity", [], |r| r.get::<_, i64>(0))? == 1
        && db.query_row("SELECT count(*) FROM high_water", [], |r| r.get::<_, i64>(0))? == 1
        && db.query_row("SELECT count(*) FROM journal", [], |r| r.get::<_, i64>(0))? == 0, CORRECTION)?;
    drop(db);
    inventory(paths.state)?;
    need(stamp(&fs::symlink_metadata(paths.state)?) == stamp(&root_before), CORRECTION)?;
    unchanged(&lock_path, &lease, &lock_before, &[])?;
    unchanged(paths.key, &key_file, &key_before, &key_raw)?;
    unchanged(paths.floor, &floor_file, &floor_before, &floor_raw)?;
    unchanged(&db_path, &db_file, &db_before, &db_raw)?;
    Ok(floor)
}

#[cfg(test)]
#[path = "installation_tests.rs"]
mod tests;
