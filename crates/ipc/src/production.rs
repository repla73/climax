//! Host-local bootstrap primitives, not an authority or operation store.
use crate::{Result, decode, err, need, private_root, read_regular};
use climax_contracts::canonical::{canonical, raw_digest};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Read-only evidence capture of an existing, idle native domain. SQLite is
/// never opened against the source. A shared lease excludes the native writer;
/// an active owner is inconclusive, not corrupt. The disposable DB + WAL copy
/// may build its own SHM, but can never be admitted or restored as a domain.
/// Direct same-UID mutation outside the native lease protocol is not supported.
pub struct ReadSnapshot {
    source: PathBuf,
    directory: PathBuf,
    database: String,
    lease: Option<File>,
    root: FileStamp,
    files: std::collections::BTreeMap<String, (FileStamp, String)>,
    limits: Option<(std::collections::BTreeMap<String, u64>, u64)>,
    reserved:Option<reserved::Reserved>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl FileStamp {
    fn of(m: &fs::Metadata) -> Self {
        Self { dev: m.dev(), ino: m.ino(), uid: m.uid(), gid: m.gid(),
            mode: m.mode(), links: m.nlink(), bytes: m.len(),
            modified: (m.mtime(), m.mtime_nsec()), changed: (m.ctime(), m.ctime_nsec()) }
    }
    fn value(&self) -> Value {
        serde_json::json!({"dev":self.dev,"ino":self.ino,"uid":self.uid,
            "gid":self.gid,"mode":self.mode,"links":self.links,"bytes":self.bytes,
            "modified":self.modified,"changed":self.changed})
    }
}
/// Only validated structural/history failures certify corruption. Resource,
/// custody, caller-context and otherwise unknown failures cannot poison a store.
pub fn proven_store_corruption(error: &str) -> bool {
    matches!(error, "quarantined" | "quarantined_schema" | "quarantined_integrity"
        | "quarantined_identity" | "quarantined_history" | "quarantined_stale_history"
        | "quarantined_files")
}
fn snapshot_io(error: std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOSPC | libc::EDQUOT) =>
            "snapshot_resource_exhausted".into(),
        _ => "snapshot_inconclusive".into(),
    }
}
fn snapshot_parent(source: &Path, root: &FileStamp, parent: &Path) -> Result<(PathBuf, File)> {
    let parent = fs::canonicalize(parent).map_err(snapshot_io)?;
    need(!parent.starts_with(source), "unsafe_snapshot_source")?;
    for ancestor in parent.ancestors() {
        let m = fs::symlink_metadata(ancestor).map_err(snapshot_io)?;
        need(m.dev() != root.dev || m.ino() != root.ino, "unsafe_snapshot_source")?;
        let sticky_system = m.uid() == 0 && m.mode() & 0o1000 != 0;
        need(m.is_dir() && !m.file_type().is_symlink()
            && (m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw())
            && (m.mode() & 0o022 == 0 || sticky_system), "unsafe_snapshot_source")?;
    }
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&parent).map_err(snapshot_io)?;
    let held = file.metadata().map_err(snapshot_io)?;
    let actual = fs::symlink_metadata(&parent).map_err(snapshot_io)?;
    need(FileStamp::of(&actual) == FileStamp::of(&held), "snapshot_inconclusive")?;
    Ok((parent, file))
}
/// Stream exactly the independently expected byte count, optionally copying to
/// an already authorized writer. This conveys no filesystem or snapshot lease.
pub fn snapshot_stream(source: &mut impl Read, mut destination: Option<&mut dyn Write>, expected: u64)
    -> Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65_536];
    let mut count = 0u64;
    loop {
        let read = source.read(&mut buffer).map_err(snapshot_io)?;
        if read == 0 { break; }
        count = count.checked_add(read as u64).ok_or("snapshot_inconclusive")?;
        need(count <= expected, "snapshot_inconclusive")?;
        if let Some(output) = destination.as_mut() {
            output.write_all(&buffer[..read]).map_err(snapshot_io)?;
        }
        hash.update(&buffer[..read]);
    }
    need(count == expected, "snapshot_inconclusive")?;
    Ok(climax_contracts::canonical::hex(&hash.finalize()))
}
fn snapshot_file(path: &Path, destination: Option<&Path>) -> Result<(FileStamp, String)> {
    let before = fs::symlink_metadata(path).map_err(snapshot_io)?;
    need(before.is_file() && !before.file_type().is_symlink() && before.nlink() == 1
        && before.uid() == rustix::process::geteuid().as_raw(), "unsafe_snapshot_source")?;
    let mut file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path).map_err(snapshot_io)?;
    let stamp = FileStamp::of(&before);
    need(FileStamp::of(&file.metadata().map_err(snapshot_io)?) == stamp, "snapshot_inconclusive")?;
    // Fixed memory budget, not a smaller supported-state ceiling. Broker
    // histories accepted before this inspector may exceed hundreds of MiB.
    let mut output = destination.map(|path| OpenOptions::new().write(true).create_new(true)
        .mode(0o600).open(path).map_err(|_| "snapshot_resource_exhausted")).transpose()?;
    #[cfg(test)] if let Some(path)=destination {crate::capacity_extent::edge(path,"snapshot.copy_created")?;}
    let digest = snapshot_stream(&mut file, output.as_mut().map(|f| f as &mut dyn Write), before.len())?;
    #[cfg(test)] if let Some(path)=destination {crate::capacity_extent::edge(path,"snapshot.copy_written")?;}
    need(FileStamp::of(&file.metadata().map_err(snapshot_io)?) == stamp
        && FileStamp::of(&fs::symlink_metadata(path).map_err(snapshot_io)?) == stamp,
        "snapshot_inconclusive")?;
    Ok((stamp, digest))
}
fn snapshot_space(directory: &Path, bytes: u64) -> Result<()> {
    let stats = rustix::fs::statvfs(directory).map_err(|_| "snapshot_resource_exhausted")?;
    // DB + WAL are exact copies. Reserve a measured-size-derived allowance for
    // the scratch WAL-index (one percent, at least one MiB), not native growth.
    let wanted = bytes.checked_add((bytes / 100).max(1_048_576)).ok_or("snapshot_resource_exhausted")?;
    let available = (stats.f_bavail as u128) * (stats.f_frsize as u128);
    need(wanted as u128 <= available, "snapshot_resource_exhausted")
}

#[path="reserved_snapshot.rs"]
mod reserved;
impl ReadSnapshot {
    /// Production callers hold an acknowledged original completion transfer
    /// BEFORE entering this function and through replay, cleanup and floor ack.
    /// Every locator/size comes from the fixed root policy, not TMPDIR or IPC.
    pub fn open_reserved(domain:&str)->Result<Self> {
        let slot=reserved::Reserved::runtime(domain)?;
        let source=slot.source()?;let database=slot.database()?;let limits=slot.limits()?;
        Self::open_inner(&source,&database,Some(limits),Some(slot))
    }
    pub fn open(source: &Path, database: &str) -> Result<Self> {
        Self::open_inner(source, database, None,None)
    }
    /// Explicit new-format inventory only. Legacy callers keep their existing
    /// accepted history sizes. Every entry is checked before copying or hashing;
    /// unknown entries are refused, never silently omitted from custody checks.
    pub fn open_bounded(source: &Path, database: &str, files: &[(&str, u64)],
        total_bytes: u64) -> Result<Self> {
        need(!files.is_empty() && files.len() <= 16, "snapshot_limit")?;
        let mut limits = std::collections::BTreeMap::new();
        for (name, bytes) in files {
            need(!name.is_empty() && !name.contains('/') && *name != "." && *name != ".."
                && limits.insert((*name).to_owned(), *bytes).is_none(), "snapshot_limit")?;
        }
        need(limits.contains_key(database) && limits.contains_key("writer.lock"), "snapshot_limit")?;
        Self::open_inner(source, database, Some((limits, total_bytes)),None)
    }
    fn inventory(source: &Path, limits: &Option<(std::collections::BTreeMap<String, u64>, u64)>) -> Result<()> {
        let Some((limits, budget)) = limits else { return Ok(()); };
        let mut total = 0u64;
        let mut count = 0usize;
        for entry in fs::read_dir(source).map_err(snapshot_io)? {
            count += 1; need(count <= limits.len(), "snapshot_limit")?;
            let entry = entry.map_err(snapshot_io)?;
            let name = entry.file_name().into_string().map_err(|_| "snapshot_limit")?;
            let maximum = limits.get(&name).ok_or("snapshot_limit")?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(snapshot_io)?;
            need(metadata.is_file() && !metadata.file_type().is_symlink(), "unsafe_snapshot_source")?;
            need(metadata.len() <= *maximum, "snapshot_limit")?;
            total = total.checked_add(metadata.len()).ok_or("snapshot_limit")?;
            need(total <= *budget, "snapshot_limit")?;
        }
        Ok(())
    }
    fn open_inner(source: &Path, database: &str,
        limits: Option<(std::collections::BTreeMap<String, u64>, u64)>,reserved:Option<reserved::Reserved>) -> Result<Self> {
        need(matches!(database, "physical.sqlite3" | "broker.sqlite3" | "coordinator.sqlite3")
            || database=="helper.sqlite3" && reserved.is_some(),"snapshot_database")?;
        if let Some(slot)=&reserved {slot.check()?;need(slot.source()?==source,"snapshot_reserved_changed")?;}
        else {private_root(source).map_err(|_| "unsafe_snapshot_source")?;}
        need(fs::canonicalize(source).map_err(snapshot_io)? == source, "unsafe_snapshot_source")?;
        let root = FileStamp::of(&fs::symlink_metadata(source).map_err(snapshot_io)?);
        Self::inventory(source, &limits)?;
        let lock_path = source.join("writer.lock");
        let (lock_stamp, _) = snapshot_file(&lock_path, None)?;
        let lease = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&lock_path).map_err(snapshot_io)?;
        need(FileStamp::of(&lease.metadata().map_err(snapshot_io)?) == lock_stamp,
            "snapshot_inconclusive")?;
        lease.try_lock_shared().map_err(|_| "snapshot_inconclusive")?;
        Self::inventory(source, &limits)?;
        // Validate TMPDIR and every ancestor before the first mkdir. Inode
        // ancestry catches symlink aliases and bind aliases of the native root.
        // Creation is relative to the pinned scratch-parent descriptor.
        let directory=if let Some(slot)=&reserved {
            slot.clear()?;slot.path()?
        } else {
        let (scratch, parent) = snapshot_parent(source, &root, &std::env::temp_dir())?;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut directory = None;
        for _ in 0..32 {
            let name = format!("climax-inspect-{}-{}", std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            // An out-of-protocol rename is uncertainty, never a reason to
            // create via a newly resolved path or mutate the native domain.
            let now = fs::symlink_metadata(&scratch).map_err(snapshot_io)?;
            let held = parent.metadata().map_err(snapshot_io)?;
            need(now.dev() == held.dev() && now.ino() == held.ino(), "snapshot_inconclusive")?;
            match rustix::fs::mkdirat(&parent, name.as_str(), rustix::fs::Mode::from_raw_mode(0o700)) {
                Ok(()) => { directory = Some(scratch.join(name)); break; }
                Err(e) if e == rustix::io::Errno::EXIST => continue,
                Err(e) => return Err(snapshot_io(e.into())),
            }
        }
        directory.ok_or("snapshot_unavailable")?
        };
        let mut out = Self { source: source.into(), directory,
            database: database.into(), lease: Some(lease), root,
            files: std::collections::BTreeMap::new(), limits, reserved };
        let wal = format!("{database}-wal");
        let journal = format!("{database}-journal");
        let bytes = [database, wal.as_str()].into_iter().try_fold(0u64, |total, name| {
            let size = match fs::symlink_metadata(source.join(name)) {
                Ok(m) => m.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && name == wal => 0,
                Err(_) => return Err("snapshot_inconclusive"),
            };
            total.checked_add(size).ok_or("snapshot_resource_exhausted")
        })?;
        snapshot_space(&out.directory, bytes)?;
        for entry in fs::read_dir(source).map_err(snapshot_io)? {
            let entry = entry.map_err(snapshot_io)?;
            let name = entry.file_name().into_string().map_err(|_| "unsafe_snapshot_source")?;
            let destination = (name == database || name == wal).then(|| out.directory.join(&name));
            let (stamp, digest) = snapshot_file(&entry.path(), destination.as_deref())?;
            // A hot rollback journal requires an owner recovery decision. Cold
            // persistent journals have a zero header and need no source repair.
            if name == journal {
                let mut f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW)
                    .open(entry.path()).map_err(snapshot_io)?;
                let mut header = [0u8; 8];
                let n = f.read(&mut header).map_err(snapshot_io)?;
                need(header[..n].iter().all(|byte| *byte == 0), "snapshot_inconclusive")?;
            }
            out.files.insert(name, (stamp, digest));
        }
        need(out.files.contains_key(database) && out.files.contains_key("writer.lock"),
            "snapshot_inconclusive")?;
        out.check()?;
        Ok(out)
    }
    pub fn source_path(&self)->&Path {&self.source}
    pub fn database(&self) -> PathBuf { self.directory.join(&self.database) }
    pub fn check(&self) -> Result<()> {
        if let Some(slot)=&self.reserved {slot.check()?;slot.copied()?;}
        need(FileStamp::of(&fs::symlink_metadata(&self.source).map_err(snapshot_io)?) == self.root,
            "snapshot_inconclusive")?;
        Self::inventory(&self.source, &self.limits)?;
        let mut actual = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&self.source).map_err(snapshot_io)? {
            let entry = entry.map_err(snapshot_io)?;
            let name = entry.file_name().into_string().map_err(|_| "snapshot_inconclusive")?;
            let (stamp, digest) = snapshot_file(&entry.path(), None)?;
            actual.insert(name, (stamp, digest));
        }
        need(actual == self.files, "snapshot_inconclusive")?;
        let lock = &self.files.get("writer.lock").ok_or("snapshot_inconclusive")?.0;
        need(FileStamp::of(&self.lease.as_ref().ok_or("snapshot_inconclusive")?
            .metadata().map_err(snapshot_io)?) == *lock, "snapshot_inconclusive")
    }
    pub fn binding(&self) -> Value {
        let files: std::collections::BTreeMap<_, _> = self.files.iter()
            .map(|(name, (stamp, digest))| (name, serde_json::json!({"identity":stamp.value(),"sha256":digest})))
            .collect();
        serde_json::json!({"root":self.root.value(),"files":files})
    }
    /// Keep the exact source pins alive while a multi-domain owner promotes
    /// another independently held lease and runs its final admission callback.
    pub fn promote(&mut self) -> Result<()> {
        // flock conversion is NOT an atomic upgrade. Recheck every source and
        // the original lock inode after acquiring exclusive ownership. A losing
        // conversion/race is bounded and never writes a quarantine marker.
        self.lease.as_ref().ok_or("snapshot_inconclusive")?.try_lock()
            .map_err(|_| "snapshot_inconclusive")?;
        self.check()
    }
    /// End a read-only reserved inspection only after durable copy retirement.
    pub fn finish(self)->Result<()> {
        self.check()?;if let Some(slot)=&self.reserved {slot.clear()?;}Ok(())
    }
    pub fn into_writer(mut self) -> Result<File> {
        self.promote()?;
        if let Some(slot)=&self.reserved {slot.clear()?;}
        Ok(self.lease.take().ok_or("snapshot_inconclusive")?)
    }
}
impl Drop for ReadSnapshot {
    fn drop(&mut self) {
        // An abandoned reserved copy belongs to the still-pending original
        // storage transfer. Explicit recovery/finish performs bounded cleanup.
        if self.reserved.is_none() {let _=fs::remove_dir_all(&self.directory);}
    }
}
/// Stable failure vocabulary for the inspection protocol, not a permission or
/// recovery result. Unsupported semantics must never be relabelled corruption.
pub fn inspection_failure(domain: &str, owner: &Value, error: &str) -> Value {
    let outcome = if error == "incompatible_reader" || error == "unsupported_version" {
        "incompatible_reader"
    } else if proven_store_corruption(error) { "corrupt" } else { "inconclusive" };
    serde_json::json!({"schema":"climax.store-inspection/1","domain":domain,
        "owner":owner,"outcome":outcome,"error":error})
}

pub fn load(path: &Path) -> Result<Value> {
    private_root(path.parent().ok_or("unsafe_root")?)?;
    let m = fs::symlink_metadata(path).map_err(err)?;
    need(
        m.is_file()
            && !m.file_type().is_symlink()
            && m.nlink() == 1
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "unsafe_configuration",
    )?;
    decode(&read_regular(path, 1_048_576)?)
}

/// Native preparation borrows the installer and both already-held owner
/// locks. It cannot acquire online admission or select a replacement.
pub struct ExecutionReplacement {
    root: PathBuf,
    fence: Value,
    installer: File,
    lifecycle: File,
    custody: crate::host_custody::HostCustody,
}

impl ExecutionReplacement {
    fn descriptor(name: &str, path: &Path, uid: u32) -> Result<File> {
        let descriptor = std::env::var(name).map_err(|_| "replacement_custody")?;
        need(descriptor.bytes().all(|b| b.is_ascii_digit()), "replacement_custody")?;
        let file = crate::host_custody::duplicate_fd(descriptor.parse().map_err(|_| "replacement_custody")?)?;
        Self::check_descriptor(&file, path, uid)?;
        file.try_lock().map_err(|_| "replacement_custody")?;
        Ok(file)
    }

    fn check_descriptor(file: &File, path: &Path, uid: u32) -> Result<()> {
        use std::os::fd::AsRawFd;
        let info = file.metadata().map_err(err)?;
        need(info.is_file() && info.uid() == uid && info.nlink() == 1
            && info.len() == 0 && info.mode() & 0o7777 == 0o600
            && fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(err)? == path,
            "replacement_custody")
    }

    pub fn open(root: &Path, fence: &Value) -> Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        need(uid != 0 && rustix::process::getuid().as_raw() == uid
            && fs::canonicalize(root).map_err(err)? == root, "replacement_custody")?;
        crate::keys(fence, &["schema", "transaction_id", "expected_binding", "expected_activation", "current"])?;
        let transaction = crate::text(&fence["transaction_id"])?;
        need(fence["schema"] == "climax.execution-replacement/1" && !transaction.is_empty()
            && transaction.len() <= 96
            && transaction.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
            "replacement_transaction")?;
        let image = std::env::current_exe().map_err(err)?;
        let release = image.parent().and_then(Path::parent).ok_or("replacement_custody")?;
        need(release.parent() == Some(Path::new("/opt/climax/releases"))
            && release.file_name().and_then(|n| n.to_str()) == fence["current"].as_str(),
            "replacement_custody")?;
        let installer = Self::descriptor("CLIMAX_INSTALLER_FD", Path::new("/run/climax-installer/lock"), 0)?;
        let lifecycle = Self::descriptor("CLIMAX_LIFECYCLE_WRITER_FD", &root.join("lifecycle/writer.lock"), uid)?;
        let custody = crate::host_custody::HostCustody::open(root)?;
        let result = Self { root: root.into(), fence: fence.clone(), installer, lifecycle, custody };
        result.check()?;
        Ok(result)
    }

    pub fn check(&self) -> Result<()> {
        self.custody.check()?;
        Self::check_descriptor(&self.installer, Path::new("/run/climax-installer/lock"), 0)?;
        Self::check_descriptor(&self.lifecycle, &self.root.join("lifecycle/writer.lock"),
            rustix::process::geteuid().as_raw())?;
        need(load(&self.root.join("lifecycle/transition.json"))? == self.fence
            && raw_digest(&canonical(&load(&self.root.join("installation.json"))?)?) == self.fence["expected_binding"]
            && raw_digest(&canonical(&load(&self.root.join("lifecycle/activation.json"))?)?) == self.fence["expected_activation"],
            "replacement_selection_changed")
    }
}

pub fn save(path: &Path, value: &Value, first: bool) -> Result<()> {
    let parent = path.parent().ok_or("unsafe_root")?;
    private_root(parent)?;
    if first {
        need(!path.try_exists().map_err(err)?, "already_initialized")?;
    } else {
        load(path)?;
    }
    let temp = path.with_extension("pending");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(err)?;
    file.write_all(&canonical(value)?).map_err(err)?;
    file.sync_all().map_err(err)?;
    fs::rename(&temp, path).map_err(err)?;
    File::open(parent).map_err(err)?.sync_all().map_err(err)
}
pub fn image(path: &Path, expected: &Value) -> Result<()> {
    need(
        raw_digest(&read_regular(path, 134_217_728)?)
            == expected.as_str().ok_or("schema_invalid")?,
        "build_identity_mismatch",
    )
}
pub fn hostname(expected: &Value) -> Result<()> {
    need(
        fs::read_to_string("/proc/sys/kernel/hostname")
            .map_err(err)?
            .trim()
            == expected.as_str().ok_or("schema_invalid")?,
        "wrong_host",
    )
}

pub const PROFILE: &[u8] =
    include_bytes!("../../../schemas/climax/v1/linux-production-profile.json");

/// Reviewed software compatibility is separate from the immutable M01 owner.
/// This is installation authorization, never operation/retry/store authority.
pub const COMPATIBILITY: &[u8] =
    include_bytes!("../../../tools/climax/production/compatibility.json");
pub const CHECKPOINT_COMPATIBILITY: &[u8] =
    include_bytes!("../../../tools/climax/production/compatibility-checkpoint.json");

/// Closed compiled declarations. A caller cannot construct a third profile by
/// combining accepted fields; active selection is separately manifest-bound.
pub fn compiled_compatibility(value: &Value) -> Result<&'static [u8]> {
    for raw in [COMPATIBILITY, CHECKPOINT_COMPATIBILITY] {
        if *value == climax_contracts::canonical::parse(raw)? { return Ok(raw); }
    }
    Err("runtime_contract".into())
}
fn compiled_compatibility_digest(digest: &Value) -> Result<&'static [u8]> {
    for raw in [COMPATIBILITY, CHECKPOINT_COMPATIBILITY] {
        if digest.as_str() == Some(raw_digest(raw).as_str()) { return Ok(raw); }
    }
    Err("runtime_contract".into())
}
pub struct RuntimePin {
    path: std::path::PathBuf,
    binding: Value,
    bootstrap: Option<(std::path::PathBuf, String)>,
    admission: Option<WriterAdmission>,
    compatibility: &'static [u8],
    domain: String,
    custody: Option<crate::host_custody::HostCustody>,
}
// Package inventories are larger than M01 messages. Keep that message/history
// parser unchanged and separately bound canonical, authenticated release bytes.
pub(crate) fn release_manifest(raw: &[u8]) -> Result<Value> {
    need(raw.len() <= 16 * 1_048_576, "runtime_manifest_limit")?;
    let mut value: Value = serde_json::from_slice(raw).map_err(err)?;
    fn order(value: &mut Value) {
        match value {
            Value::Object(map) => {
                let sorted = std::mem::take(map)
                    .into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>();
                for (key, mut value) in sorted {
                    order(&mut value);
                    map.insert(key, value);
                }
            }
            Value::Array(values) => {
                for value in values {
                    order(value);
                }
            }
            _ => {}
        }
    }
    order(&mut value);
    need(
        serde_json::to_vec(&value).map_err(err)? == raw,
        "runtime_manifest_canonical",
    )?;
    Ok(value)
}
fn manifest(root: &Path, digest: &Value, purpose: &str, qualification: Option<&Value>) -> Result<Value> {
    let id = digest.as_str().ok_or("runtime_binding")?;
    need(
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "runtime_binding",
    )?;
    let path = root.join(id).join("manifest.json");
    let m = activation::manifest_document(&path)?;
    need(raw_digest(&serde_json::to_vec(&m).map_err(err)?) == id, "runtime_manifest")?;
    if m["code_layout"] != "root-owned-readable/1" { private_root(path.parent().ok_or("unsafe_root")?)?; }
    crate::platform::require_runtime_manifest_with_qualification(&m, id, purpose, qualification)?;
    if m.get("target_build").is_some() {
        crate::platform::require_target_provenance(path.parent().ok_or("runtime_manifest")?, &m)?;
    }
    Ok(m)
}
fn asset<'a>(m: &'a Value, name: &str) -> Result<&'a Value> {
    let rows = m["files"].as_array().ok_or("runtime_manifest")?;
    let found = rows
        .iter()
        .filter(|r| r["path"] == name)
        .collect::<Vec<_>>();
    need(found.len() == 1, "runtime_manifest")?;
    Ok(&found[0]["sha256"])
}
impl RuntimePin {
    pub fn open(state: &Path, role: &str, owner: &Value, first: bool) -> Result<Self> {
        Self::open_with_activation(state, role, owner, first, None)
    }
    pub fn open_with_activation(state: &Path, role: &str, owner: &Value, first: bool,
        activation: Option<&Path>) -> Result<Self> {
        need(["broker", "supervisor"].contains(&role), "runtime_role")?;
        let root = state.parent().ok_or("runtime_binding")?;
        let custody = crate::host_custody::HostCustody::open(root)?;
        let path = root.join("installation.json");
        let binding = load(&path)?;
        let modern = binding["schema"] == "climax.installation/3";
        let mut fields = vec!["schema","hostname","release","revision","durable_release",
            "durable_contract","bootstrap_sha256","previous"];
        if modern { fields.extend(["activation_epoch","activation_digest","release_store"]); }
        for name in ["purpose","qualification_sha256"] {if binding.get(name).is_some() {fields.push(name);}}
        crate::keys(&binding, &fields)?;
        let purpose = binding.get("purpose").map(crate::text).transpose()?.unwrap_or("production");
        need(["production", "qualification"].contains(&purpose), "installation_purpose")?;
        need(modern || binding["schema"] == "climax.installation/2", "runtime_binding")?;
        need(modern == activation.is_some(), "activation_required")?;
        let admission = activation.map(|path| WriterAdmission::open(path, role, owner)).transpose()?;
        hostname(&binding["hostname"])?;
        crate::uint(&binding["revision"])?;
        let releases = if modern { PathBuf::from(crate::text(&binding["release_store"])?) } else { root.join("releases") };
        need(releases.is_absolute() && fs::canonicalize(&releases).map_err(err)?==releases,"runtime_release_store")?;
        let current = manifest(&releases, &binding["release"], purpose, admission.as_ref().map(|a|a.qualification_record()))?;
        if purpose == "production" && current["qualification"] == crate::platform::CANDIDATE {
            need(admission.is_some(), "activation_required")?;
        }
        let compatibility = compiled_compatibility_digest(asset(&current, "compatibility.json")?)?;
        need(modern || compatibility == COMPATIBILITY, "activation_required")?;
        let policy = climax_contracts::canonical::parse(compatibility)?;
        need(binding["durable_contract"] == policy["writes"]
            && policy["reads"].as_array().ok_or("runtime_contract")?
                .contains(&binding["durable_contract"]), "runtime_contract")?;
        if let Some(admission) = &admission {
            need(policy["domains"][role]["store_format"] == admission.store_format()?,
                "activation_store_format")?;
        }
        let executable = format!("bin/climax-{role}-service");
        image(
            &std::env::current_exe().map_err(err)?,
            asset(&current, &executable)?,
        )?;
        // Modern admission binds the unchanged owner through its root-authorized
        // domain and the protected bootstrap below. Original build hashes remain
        // provenance, not a requirement to retain every original helper/client.
        // Legacy installations keep their original reader behavior.
        if !modern {
        let durable = manifest(&releases, &binding["durable_release"], purpose, None)?;
        need(
            asset(&durable, &executable)? == &owner["build_digest"],
            "durable_build_binding",
        )?;
        let has_contract = durable["files"]
            .as_array()
            .ok_or("runtime_manifest")?
            .iter()
            .any(|r| r["path"] == "compatibility.json");
        if has_contract {
            let contract_path = releases
                .join(
                    binding["durable_release"]
                        .as_str()
                        .ok_or("runtime_binding")?,
                )
                .join("compatibility.json");
            image(&contract_path, asset(&durable, "compatibility.json")?)?;
            need(
                activation::manifest_document(&contract_path)?["durable_contract"] == binding["durable_contract"],
                "runtime_contract",
            )?;
        } else {
            need(
                policy["legacy_releases"]
                    .as_array()
                    .ok_or("runtime_contract")?
                    .contains(&binding["durable_release"]),
                "unsupported_legacy_release",
            )?;
        }
        }
        let bootstrap_path = state.join("bootstrap.json");
        let bootstrap = if first {
            need(
                binding["revision"] == 0
                    && binding["release"] == binding["durable_release"]
                    && binding["bootstrap_sha256"].is_null()
                    && !bootstrap_path.exists(),
                "runtime_initialization",
            )?;
            None
        } else {
            let hash = binding["bootstrap_sha256"]
                .as_str()
                .ok_or("runtime_bootstrap")?
                .to_owned();
            image(&bootstrap_path, &binding["bootstrap_sha256"])?;
            let envelope = load(&bootstrap_path)?;
            crate::keys(&envelope, &["schema", "genesis_hex"])?;
            need(
                envelope["schema"] == "climax.bootstrap/2",
                "runtime_bootstrap",
            )?;
            let raw = climax_contracts::canonical::unhex(
                envelope["genesis_hex"]
                    .as_str()
                    .ok_or("runtime_bootstrap")?,
            )?;
            let genesis = climax_contracts::canonical::parse(&raw)?;
            need(
                genesis["components"][role] == *owner,
                "durable_owner_binding",
            )?;
            Some((bootstrap_path, hash))
        };
        Ok(Self {
            path,
            binding,
            bootstrap,
            admission,
            compatibility,
            domain: role.into(),
            custody: Some(custody),
        })
    }
    pub fn require_compatibility(&self, value: &Value) -> Result<()> {
        self.check()?;
        need(compiled_compatibility(value)? == self.compatibility, "runtime_contract")
    }
    pub fn current_release(&self) -> Result<&Value> {
        self.check()?;
        self.admission.as_ref().ok_or("activation_required")?.current_release()
    }
    pub fn current_host_dependencies(&self) -> Result<&Value> {
        self.check()?;
        self.admission.as_ref().ok_or("activation_required")?.current_host_dependencies()
    }
    pub fn current_asset(&self, name: &str) -> Result<&Value> {
        self.check()?;
        self.admission.as_ref().ok_or("activation_required")?.current_asset(name)
    }
    pub fn check(&self) -> Result<()> {
        if let Some(admission) = &self.admission { admission.check()?; }
        self.check_binding()
    }
    fn check_binding(&self) -> Result<()> {
        if let Some(custody) = &self.custody { custody.check()?; }
        need(load(&self.path)? == self.binding, "runtime_binding_changed")?;
        if let Some((path, hash)) = &self.bootstrap {
            image(path, &Value::String(hash.clone()))?;
        }
        Ok(())
    }
    pub fn check_background(&self, cursor: &mut usize, slices: usize) -> Result<()> {
        if let Some(admission) = &self.admission { admission.check_background(cursor, slices)?; }
        self.check_binding()
    }
    pub fn watch(&self) -> Result<crate::custody_watch::CustodyWatch> {
        let mut paths = self.admission.as_ref().map_or_else(Vec::new, WriterAdmission::watch_paths);
        if let Some(custody) = &self.custody { paths.extend(custody.watch_paths()); }
        paths.push(self.path.clone());
        if let Some((path, _)) = &self.bootstrap { paths.push(path.clone()); }
        let watch = crate::custody_watch::CustodyWatch::open(paths)?;
        // Registration is only a hint. Recheck authoritative pins after all
        // watches exist, closing the registration/verification race.
        self.check()?;
        Ok(watch)
    }
    pub fn recovery_only(&self) -> bool {
        self.admission.as_ref().is_some_and(WriterAdmission::recovery_only)
    }
    pub fn require_dispatch(&self, capability: &str) -> Result<()> {
        self.require_dispatch_with(capability, &[])
    }
    /// Check all capability predicates at one synchronous admission boundary.
    /// Added writes require activation even for legacy dispatch installations.
    pub fn require_dispatch_with(&self, capability: &str, added_writes: &[&str]) -> Result<()> {
        self.check_binding()?;
        if let Some(admission) = &self.admission {
            let mut capabilities = added_writes.to_vec(); capabilities.push(capability);
            admission.require_dispatches(&capabilities)?;
        } else { need(added_writes.is_empty(), "activation_required")?; }
        Ok(())
    }
    /// A read-only status observation, never an admission token. The caller
    /// must retain bounded custody sweeps and use require_dispatch at effects.
    pub fn check_readiness(&self, capabilities: &[&str]) -> Result<()> {
        self.check_binding()?;
        if let Some(admission) = &self.admission { admission.check_readiness(capabilities)?; }
        Ok(())
    }
    pub fn require_new_write(&self, capability: &str) -> Result<()> {
        self.check_binding()?;
        self.admission.as_ref().ok_or("activation_required")?.require_dispatch(capability)
    }
    pub fn require_recovery(&self, verb: &str, expanded: bool) -> Result<()> {
        self.check_binding()?;
        if let Some(admission) = &self.admission { admission.require_recovery(verb) }
        else { need(!expanded, "activation_required") }
    }
    pub fn check_floor(&self, current: &Value) -> Result<()> {
        if let Some(custody) = &self.custody { custody.check()?; }
        if self.domain == "broker" {
            let checkpoint = self.compatibility == CHECKPOINT_COMPATIBILITY;
            if current.get("migration").is_some() {
                need(checkpoint,"activation_store_format")?;
                self.admission.as_ref().ok_or("activation_required")?
                    .require_read("broker.migrated-history/1")?;
            }
            need(if checkpoint {
                current["schema"] == "climax.broker-floor/2"
                    && current["format"] == "climax.broker-store/2"
            } else { current.get("schema").is_none() && current.get("format").is_none() },
                "activation_store_format")?;
        }
        if let Some(admission) = &self.admission {
            let previous = admission.floor();
            // A higher revision cannot discard or replace the root-authenticated
            // history bridge selected by the immutable activation floor.
            if previous.get("migration").is_some() {
                need(current.get("migration")==previous.get("migration"),"activation_migration_floor")?;
            }
            let field = if current.get("revision").is_some() { "revision" } else { "sequence" };
            let old = crate::uint(&previous[field])?; let now = crate::uint(&current[field])?;
            need(now >= old && (now != old || current == previous), "activation_domain_floor")?;
        }
        Ok(())
    }
    pub fn value(&self) -> &Value {
        &self.binding
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    #[test]
    fn compiled_storage_profiles_are_exact_and_cannot_be_substituted() {
        for raw in [COMPATIBILITY, CHECKPOINT_COMPATIBILITY] {
            let value = climax_contracts::canonical::parse(raw).unwrap();
            assert_eq!(compiled_compatibility(&value).unwrap(), raw);
            assert_eq!(compiled_compatibility_digest(&Value::String(raw_digest(raw))).unwrap(), raw);
            let mut changed = value.clone();
            changed["version"] = serde_json::json!("99.0.0");
            assert!(compiled_compatibility(&changed).is_err());
            changed = value;
            changed["domains"]["broker"]["store_format"] = serde_json::json!("climax.broker-store/999");
            assert!(compiled_compatibility(&changed).is_err());
        }
        let mut hybrid = climax_contracts::canonical::parse(COMPATIBILITY).unwrap();
        hybrid["domains"]["broker"]["store_format"] = serde_json::json!("climax.broker-store/2");
        assert!(compiled_compatibility(&hybrid).is_err());
        assert!(compiled_compatibility_digest(&Value::String("0".repeat(64))).is_err());
    }
    #[test]
    fn selected_broker_profile_rejects_another_format_floor() {
        let legacy = serde_json::json!({"revision":0,"sequence":0,"claims":0,"attempts":0,"digest":"a".repeat(64)});
        let mut bounded = legacy.clone();
        bounded["schema"] = serde_json::json!("climax.broker-floor/2");
        bounded["format"] = serde_json::json!("climax.broker-store/2");
        for (compatibility, good, bad) in [(COMPATIBILITY, &legacy, &bounded),
            (CHECKPOINT_COMPATIBILITY, &bounded, &legacy)] {
            let pin = RuntimePin { path: PathBuf::new(), binding: Value::Null, bootstrap: None,
                admission: None, compatibility, domain: "broker".into(), custody: None };
            pin.check_floor(good).unwrap();
            assert_eq!(pin.check_floor(bad), Err("activation_store_format".into()));
        }
    }
    #[test]
    fn actual_runtime_pin_binds_the_manifested_profile_and_preserves_recovery_only() {
        use std::os::unix::fs::DirBuilderExt;
        use serde_json::json;
        for (selected, other) in [(COMPATIBILITY, CHECKPOINT_COMPATIBILITY),
            (CHECKPOINT_COMPATIBILITY, COMPATIBILITY)] {
            let policy=climax_contracts::canonical::parse(selected).unwrap();
            let owner=json!({"owner":"test"});
            let mut floor=json!({"revision":0,"sequence":0,"claims":0,"attempts":0,"digest":"a".repeat(64)});
            if selected==CHECKPOINT_COMPATIBILITY {
                floor["schema"]=json!("climax.broker-floor/2");floor["format"]=json!("climax.broker-store/2");
                floor["migration"]=json!({"fixture":"original immutable bridge"});
            }
            let mut f=activation::fixture::ActivationFixture::new_with_policy("broker",owner.clone(),floor.clone(),policy.clone());
            let state=f.root.join("state");fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
            let original=json!({"identity":{},"components":{"broker":owner},"workspace":f.root.join("workspace")});
            let bootstrap=json!({"schema":"climax.bootstrap/2","genesis_hex":climax_contracts::canonical::hex(&canonical(&original).unwrap())});
            save(&state.join("bootstrap.json"),&bootstrap,true).unwrap();
            let host=fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
            f.installation["hostname"]=json!(format!("{}-wrong-fixture",host.trim()));
            f.installation["bootstrap_sha256"]=json!(raw_digest(&canonical(&bootstrap).unwrap()));f.publish();
            assert_eq!(RuntimePin::open_with_activation(&state,"broker",&owner,false,Some(&f.path)).err().unwrap(),"wrong_host");
            f.installation["hostname"]=json!(host.trim());f.publish();
            let pin=RuntimePin::open_with_activation(&state,"broker",&owner,false,Some(&f.path)).unwrap();
            pin.require_compatibility(&policy).unwrap();pin.check_floor(&floor).unwrap();
            if selected==CHECKPOINT_COMPATIBILITY {
                let mut later=floor.clone();later["revision"]=json!(7);later["digest"]=json!("b".repeat(64));
                pin.check_floor(&later).unwrap();
                later["migration"]=json!({"fixture":"substituted bridge"});
                assert_eq!(pin.check_floor(&later).unwrap_err(),"activation_migration_floor");
                later.as_object_mut().unwrap().remove("migration");
                assert_eq!(pin.check_floor(&later).unwrap_err(),"activation_migration_floor");
            }
            assert_eq!(pin.require_compatibility(&climax_contracts::canonical::parse(other).unwrap()),Err("runtime_contract".into()));
            pin.require_new_write("broker.native-policy/1").unwrap();
            // Every hot/background/recovery edge checks mutable host custody,
            // independent of full artifact sweep cadence or watcher hints.
            let lock=f.root.join("run/launcher.lock");let saved=f.root.join("run/held.lock");
            fs::rename(&lock,&saved).unwrap();
            OpenOptions::new().write(true).create_new(true).mode(0o600).open(&lock).unwrap();
            let mut cursor=0;
            for result in [pin.check_background(&mut cursor,10),pin.check_readiness(&[]),
                pin.require_dispatch("broker.native-policy/1"),pin.require_new_write("broker.native-policy/1"),
                pin.require_recovery("original-owner-status/1",false),pin.check_floor(&floor)] {
                assert_eq!(result,Err("host_custody_changed".into()));
            }
            fs::remove_file(&lock).unwrap();fs::rename(&saved,&lock).unwrap();pin.check().unwrap();drop(pin);
            if selected==CHECKPOINT_COMPATIBILITY {
                let enabled=f.value["requirements"]["domains"]["broker"]["enabled_writes"].as_array_mut().unwrap();
                enabled.retain(|v|v!="broker.checkpoint/1");f.publish();
                let pin=RuntimePin::open_with_activation(&state,"broker",&owner,false,Some(&f.path)).unwrap();
                assert_eq!(pin.require_new_write("broker.native-policy/1"),Err("activation_capability".into()));
                drop(pin);
            }
            f.value["mode"]=json!("recovery_only");
            f.value["requirements"]["domains"]["broker"]["enabled_writes"]=json!([]);f.publish();
            let pin=RuntimePin::open_with_activation(&state,"broker",&owner,false,Some(&f.path)).unwrap();
            pin.require_recovery("original-owner-status/1",false).unwrap();
            assert_eq!(pin.require_new_write("broker.native-policy/1"),Err("recovery_only".into()));
            pin.check_floor(&floor).unwrap();
        }
    }
    #[test]
    fn release_inventory_has_its_own_bound_without_widening_m01() {
        let value = serde_json::json!({"inventory": vec!["a".repeat(256); 5000]});
        let raw = serde_json::to_vec(&value).unwrap();
        assert!(raw.len() > 1_048_576);
        assert!(climax_contracts::canonical::parse(&raw).is_err());
        assert_eq!(release_manifest(&raw).unwrap(), value);
        assert!(release_manifest(br#"{"a":1,"a":1}"#).is_err());
        assert!(release_manifest(br#"{ "a":1}"#).is_err());
        assert!(release_manifest(br#"{"b":1,"a":2}"#).is_err());
        assert!(release_manifest(&vec![b' '; 16 * 1_048_576 + 1]).is_err());
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path=std::env::temp_dir().join(format!("snapshot-test-{}-{}",std::process::id(),
                NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            for name in ["writer.lock","broker.sqlite3"] {
                OpenOptions::new().write(true).create_new(true).mode(0o600).open(path.join(name)).unwrap();
            }
            Self(path)
        }
    }
    impl Drop for Fixture { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }
    #[test]
    fn unsafe_scratch_parent_child() {
        let Some(root) = std::env::var_os("CLIMAX_SNAPSHOT_SOURCE") else { return; };
        assert_eq!(ReadSnapshot::open(Path::new(&root), "broker.sqlite3").err().unwrap(),
            "unsafe_snapshot_source");
    }
    #[test]
    fn native_scratch_targets_and_symlink_aliases_are_rejected_before_mkdir() {
        use std::os::unix::fs::symlink;
        let source = Fixture::new();
        let aliases = Fixture::new();
        let nested = source.0.join("nested");
        fs::DirBuilder::new().mode(0o700).create(&nested).unwrap();
        let direct_alias = aliases.0.join("alias");
        let nested_alias = aliases.0.join("nested-alias");
        symlink(&source.0, &direct_alias).unwrap();
        symlink(&nested, &nested_alias).unwrap();
        let before = FileStamp::of(&fs::symlink_metadata(&source.0).unwrap());
        let nested_before = FileStamp::of(&fs::symlink_metadata(&nested).unwrap());
        let files: Vec<_> = fs::read_dir(&source.0).unwrap().map(|e| e.unwrap().file_name()).collect();
        for scratch in [&source.0, &nested, &direct_alias, &nested_alias] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "production::snapshot_tests::unsafe_scratch_parent_child", "--nocapture"])
                .env("CLIMAX_SNAPSHOT_SOURCE", &source.0).env("TMPDIR", scratch)
                .output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(FileStamp::of(&fs::symlink_metadata(&source.0).unwrap()), before);
            assert_eq!(FileStamp::of(&fs::symlink_metadata(&nested).unwrap()), nested_before);
            assert_eq!(fs::read_dir(&source.0).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>(), files);
            assert_eq!(fs::read_dir(&nested).unwrap().count(), 0);
        }
    }
    #[test]
    fn resource_and_unknown_failures_are_never_reported_as_corruption() {
        for error in ["snapshot_resource_exhausted", "snapshot_inconclusive", "unqualified_sqlite",
            "Too many open files (os error 24)", "unable to open database file", "unknown I/O condition"] {
            assert_eq!(inspection_failure("supervisor", &Value::Null, error)["outcome"], "inconclusive");
            assert!(!proven_store_corruption(error));
        }
        assert_eq!(inspection_failure("supervisor", &Value::Null, "quarantined_history")["outcome"], "corrupt");
        assert_eq!(inspection_failure("supervisor", &Value::Null, "incompatible_reader")["outcome"], "incompatible_reader");
    }
    #[test]
    fn competing_reader_makes_nonatomic_upgrade_fail_without_store_mutation() {
        let f=Fixture::new();
        let first=ReadSnapshot::open(&f.0,"broker.sqlite3").unwrap();
        let second=ReadSnapshot::open(&f.0,"broker.sqlite3").unwrap();
        let before=second.binding();
        assert_eq!(first.into_writer().err().unwrap(),"snapshot_inconclusive");
        second.check().unwrap(); assert_eq!(second.binding(),before);
        assert!(!f.0.join("QUARANTINE").exists());
    }
    #[test]
    fn changed_source_after_shared_read_is_not_promoted() {
        let f=Fixture::new();
        let snapshot=ReadSnapshot::open(&f.0,"broker.sqlite3").unwrap();
        fs::write(f.0.join("broker.sqlite3"),b"out-of-protocol changed bytes").unwrap();
        assert_eq!(snapshot.into_writer().err().unwrap(),"snapshot_inconclusive");
        assert_eq!(fs::read(f.0.join("broker.sqlite3")).unwrap(),b"out-of-protocol changed bytes");
        assert!(!f.0.join("QUARANTINE").exists());
    }
    #[test]
    fn replaced_lock_after_shared_read_is_not_promoted() {
        let f=Fixture::new();
        let snapshot=ReadSnapshot::open(&f.0,"broker.sqlite3").unwrap();
        fs::rename(f.0.join("writer.lock"),f.0.join("old-lock")).unwrap();
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(f.0.join("writer.lock")).unwrap();
        assert_eq!(snapshot.into_writer().err().unwrap(),"snapshot_inconclusive");
        assert!(f.0.join("old-lock").exists()); assert!(!f.0.join("QUARANTINE").exists());
    }
}

#[cfg(test)]
mod snapshot_budget_tests {
    use super::*;
    #[test]
    fn streaming_copy_has_bounded_buffers_and_disk_failure_is_not_corruption() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let bytes=vec![7u8;131_072];let original=bytes.clone();
        assert_eq!(snapshot_stream(&mut bytes.as_slice(),Some(&mut Full),bytes.len() as u64).unwrap_err(),"snapshot_resource_exhausted");
        assert_eq!(bytes,original);
        assert_eq!(snapshot_stream(&mut bytes.as_slice(),None,bytes.len() as u64).unwrap(),raw_digest(&bytes));
        assert_eq!(snapshot_stream(&mut bytes.as_slice(),None,bytes.len() as u64+1).unwrap_err(),"snapshot_inconclusive");
        assert_eq!(snapshot_space(&std::env::temp_dir(),u64::MAX).unwrap_err(),"snapshot_resource_exhausted");
    }
    #[test]
    fn explicit_inventory_bound_is_checked_before_copy_and_on_revalidation() {
        use std::os::unix::fs::DirBuilderExt;
        let root=std::env::temp_dir().join(format!("snapshot-bounds-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("writer.lock")).unwrap();
        let file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("broker.sqlite3")).unwrap();
        let limits=[("writer.lock",0),("broker.sqlite3",64)];
        file.set_len(64).unwrap();
        let snapshot=ReadSnapshot::open_bounded(&root,"broker.sqlite3",&limits,64).unwrap();snapshot.check().unwrap();drop(snapshot);
        assert_eq!(ReadSnapshot::open_bounded(&root,"broker.sqlite3",&limits,63).err().unwrap(),"snapshot_limit");
        file.set_len(65).unwrap();
        assert_eq!(ReadSnapshot::open_bounded(&root,"broker.sqlite3",&limits,128).err().unwrap(),"snapshot_limit");
        // The legacy API retains its previous accepted size behavior.
        drop(ReadSnapshot::open(&root,"broker.sqlite3").unwrap());
        file.set_len(64).unwrap();let snapshot=ReadSnapshot::open_bounded(&root,"broker.sqlite3",&limits,64).unwrap();
        file.set_len(65).unwrap();assert!(snapshot.check().is_err());drop(snapshot);
        fs::remove_dir_all(root).unwrap();
    }
}

#[path = "activation.rs"]
mod activation;
pub use activation::WriterAdmission;

pub fn activation_path(config: &Value) -> Result<Option<&Path>> {
    config.get("activation").map(|value| crate::text(value).map(Path::new)).transpose()
}
pub fn writer_config_keys(config: &Value, expected: &[&str]) -> Result<()> {
    let mut fields = expected.to_vec();
    if config.get("activation").is_some() { fields.push("activation"); }
    crate::keys(config, &fields)
}

#[path = "genesis.rs"]
mod genesis;
pub use genesis::{GenesisJournal, InitializationAdmission};
