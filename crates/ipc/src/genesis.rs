//! Bounded first-genesis custody. This is not a repair or migration interface.
//!
//! The installation publisher must first reserve *all* native roots and floors
//! absent in one protected initializing activation. Only that gate can construct
//! InitializationAdmission. A per-domain journal then records reserved -> bound
//! -> complete. SQLite never receives a writable handle until the original root,
//! database and lease inodes are independently durable in that journal.
//!
//! Missing or partial bytes are resumed only where the same protected intent
//! reserved them. Existing semantic bytes without a complete binding, conflicting
//! pending bytes, replaced inodes and unknown files are never erased or reset.
use super::activation::WriterAdmission;
use crate::{Result, keys, need, private_root, text};
use climax_contracts::canonical::{canonical, parse, raw_digest};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};
const LIMIT: usize = 65_536;

fn io(error: std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOSPC | libc::EDQUOT) => {
            "genesis_resource_exhausted".into()
        }
        _ => "genesis_io_inconclusive".into(),
    }
}
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io(e)),
    }
}
fn parent(path: &Path) -> Result<&Path> {
    path.parent().ok_or_else(|| "genesis_path".into())
}
fn safe_path(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path
                .components()
                .skip(1)
                .all(|c| matches!(c, Component::Normal(_))),
        "genesis_path",
    )?;
    private_root(parent(path)?)
}
fn directory_pin(path: &Path) -> Result<Value> {
    private_root(path)?;
    let m = fs::symlink_metadata(path).map_err(io)?;
    Ok(json!({"dev":m.dev(),"ino":m.ino()}))
}
fn file_pin(path: &Path) -> Result<Value> {
    let m = fs::symlink_metadata(path).map_err(io)?;
    need(
        m.is_file()
            && !m.file_type().is_symlink()
            && m.nlink() == 1
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "genesis_custody",
    )?;
    Ok(json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()}))
}
fn open_file(path: &Path, writable: bool) -> Result<File> {
    let pin = file_pin(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(io)?;
    let m = file.metadata().map_err(io)?;
    need(
        pin == json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})
            && m.nlink() == 1,
        "genesis_changed",
    )?;
    Ok(file)
}
fn bytes(path: &Path) -> Result<Vec<u8>> {
    let mut f = open_file(path, false)?;
    let length = f.metadata().map_err(io)?.len();
    need(length <= LIMIT as u64, "genesis_bounds")?;
    let mut bytes = Vec::new();
    (&mut f)
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    need(bytes.len() as u64 == length, "genesis_changed")?;
    Ok(bytes)
}
fn sync(path: &Path) -> Result<()> {
    File::open(path).map_err(io)?.sync_all().map_err(io)
}
fn digest(value: &Value) -> Result<()> {
    let s = text(value)?;
    need(
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "genesis_digest",
    )
}
fn exact(path: &Path, value: &Value) -> Result<()> {
    need(bytes(path)? == canonical(value)?, "genesis_conflict")
}

/// The only public constructor reopens custody-verified initialization admission.
/// The caller supplies expected bindings, never permission or an activation JSON.
#[derive(Debug)]
pub struct InitializationAdmission {
    gate: WriterAdmission,
    descriptor: Value,
    root: PathBuf,
    floor: PathBuf,
    journal: PathBuf,
    intent: Value,
    custody: crate::host_custody::HostCustody,
}
impl InitializationAdmission {
    pub fn open(
        activation: &Path,
        domain: &str,
        owner: &Value,
        root: &Path,
        floor: &Path,
        context_sha256: Option<&str>,
    ) -> Result<Self> {
        need(["broker", "supervisor"].contains(&domain), "genesis_domain")?;
        let installation = activation.parent().and_then(Path::parent).ok_or("host_custody_root")?;
        let custody = crate::host_custody::HostCustody::open(installation)?;
        let gate = WriterAdmission::open_initializing(activation, domain, owner)?;
        let capability = match (domain, gate.store_format()?) {
            ("broker", "climax.broker-store/1") => "broker.history/1",
            ("broker", "climax.broker-store/2") => "broker.checkpoint/1",
            ("supervisor", "climax.production-physical-receipts/1") => "supervisor.physical-journal/1",
            _ => return Err("genesis_format".into()),
        };
        gate.require_initialization_capability(capability)?;
        need(gate.floor().is_null(), "genesis_existing_floor")?;
        let binding = gate.initialization_binding()?;
        keys(binding, &["enrollment_sha256", "domains"])?;
        digest(&binding["enrollment_sha256"])?;
        let descriptor = binding["domains"]
            .get(domain)
            .ok_or("genesis_domain")?
            .clone();
        keys(
            &descriptor,
            &[
                "root",
                "floor",
                "context_sha256",
                "journal",
                "root_parent",
                "floor_parent",
                "journal_parent",
            ],
        )?;
        need(
            descriptor["root"] == json!(root)
                && descriptor["floor"] == json!(floor)
                && descriptor["context_sha256"] == json!(context_sha256),
            "genesis_binding",
        )?;
        need(
            (domain == "supervisor") == context_sha256.is_some(),
            "genesis_context",
        )?;
        if context_sha256.is_some() {
            digest(&descriptor["context_sha256"])?;
        }
        let journal = PathBuf::from(text(&descriptor["journal"])?);
        need(
            journal == parent(activation)?.join(format!("genesis-{domain}.json")),
            "genesis_journal",
        )?;
        for p in [root, floor, &journal] {
            safe_path(p)?;
        }
        need(
            !floor.starts_with(root) && !journal.starts_with(root) && root != floor,
            "genesis_path",
        )?;
        let reserved = [
            root.to_path_buf(),
            floor.to_path_buf(),
            journal.clone(),
            journal.with_extension("lock"),
            journal.with_extension("pending"),
            floor.with_extension("pending"),
        ];
        need(
            reserved
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == reserved.len(),
            "genesis_path_collision",
        )?;
        let transaction = gate.transaction_id()?;
        need(
            !transaction.is_empty() && transaction.len() <= 128,
            "genesis_transaction",
        )?;
        // WriterAdmission already stream-hashed the exact admitted executable.
        // Reuse that verified identity rather than imposing a second arbitrary
        // image-size ceiling or loading a potentially large image into memory.
        need(owner["build_digest"] == gate.current_image_digest(), "genesis_owner_image")?;
        let intent = json!({"schema":"climax.native-genesis-intent/1", "transaction_id":transaction,
            "activation":gate.activation_path(), "epoch":gate.epoch(),
            "activation_sha256":raw_digest(&crate::read_regular(activation, 16 * 1_048_576)?),
            "domain":gate.domain(), "owner":gate.owner(),
            "enrollment_sha256":binding["enrollment_sha256"], "descriptor":descriptor});
        let out = Self {
            gate,
            descriptor,
            root: root.into(),
            floor: floor.into(),
            journal,
            intent,
            custody,
        };
        out.check()?;
        Ok(out)
    }
    pub fn check(&self) -> Result<()> {
        self.custody.check()?;
        self.gate.check()?;
        for (path, field) in [
            (&self.root, "root_parent"),
            (&self.floor, "floor_parent"),
            (&self.journal, "journal_parent"),
        ] {
            need(
                directory_pin(parent(path)?)? == self.descriptor[field],
                "genesis_parent_changed",
            )?;
        }
        Ok(())
    }
    pub fn require_capability(&self, capability: &str) -> Result<()> {
        self.check()?;
        self.gate.require_initialization_capability(capability)
    }
    pub fn store_format(&self) -> Result<&str> { self.gate.store_format() }
    pub fn require_compatibility(&self, value: &Value) -> Result<()> {
        self.check()?;
        self.gate.require_compiled_compatibility(value)
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn floor_path(&self) -> &Path {
        &self.floor
    }
    pub fn owner(&self) -> &Value {
        self.gate.owner()
    }
    pub fn domain(&self) -> &str {
        self.gate.domain()
    }
    pub fn context_sha256(&self) -> Option<&str> {
        self.descriptor["context_sha256"].as_str()
    }
}

type Hook<'a> = dyn FnMut(&str) -> Result<()> + 'a;
fn no_fault(_: &str) -> Result<()> {
    Ok(())
}

/// One bounded per-domain constructor. This holds both the journal and original
/// native lease until the adapter takes the native lease into its store.
/// It is impossible to construct this using unverified caller input.
pub struct GenesisJournal<'a> {
    admission: &'a InitializationAdmission,
    record: Value,
    journal_lease: File,
    journal_lock: Value,
    native_lease: Option<File>,
    database: &'static str,
}
impl<'a> GenesisJournal<'a> {
    pub fn open(admission: &'a InitializationAdmission) -> Result<Self> {
        Self::open_with(admission, &mut no_fault)
    }
    fn open_with(admission: &'a InitializationAdmission, hook: &mut Hook<'_>) -> Result<Self> {
        admission.check()?;
        let (database, format): (&str, &[u8]) = match (admission.domain(), admission.store_format()?) {
            ("broker", "climax.broker-store/1") => ("broker.sqlite3", b"climax.broker-store/1\n"),
            ("broker", "climax.broker-store/2") => ("broker.sqlite3", b"climax.broker-store/2\n"),
            ("supervisor", "climax.production-physical-receipts/1") =>
                ("physical.sqlite3", b"Climax production physical receipts v1\n"),
            _ => return Err("genesis_format".into()),
        };
        let lock_path = admission.journal.with_extension("lock");
        // The publisher creates this empty lock before publishing permission.
        let journal_lease = open_file(&lock_path, true)?;
        need(
            journal_lease.metadata().map_err(io)?.len() == 0,
            "genesis_lock",
        )?;
        journal_lease.try_lock().map_err(|_| "genesis_busy")?;
        let journal_lock = file_pin(&lock_path)?;
        let reserved = json!({"schema":"climax.native-genesis/1", "intent":admission.intent,
            "state":"reserved", "native":null, "floor":null, "journal_lock":journal_lock});
        let mut out = Self {
            admission,
            record: reserved.clone(),
            journal_lease,
            journal_lock,
            native_lease: None,
            database,
        };
        out.check_lock()?;
        if exists(&admission.journal)? {
            let raw = bytes(&admission.journal)?;
            let record = parse(&raw)?;
            need(canonical(&record)? == raw, "genesis_journal")?;
            keys(
                &record,
                &[
                    "schema",
                    "intent",
                    "state",
                    "native",
                    "floor",
                    "journal_lock",
                ],
            )?;
            need(
                record["schema"] == reserved["schema"] && record["intent"] == reserved["intent"],
                "genesis_intent_changed",
            )?;
            need(
                record["journal_lock"] == reserved["journal_lock"],
                "genesis_lock_changed",
            )?;
            match text(&record["state"])? {
                "reserved" => need(
                    record["native"].is_null() && record["floor"].is_null(),
                    "genesis_journal",
                )?,
                "bound" => need(
                    record["native"].is_object() && record["floor"].is_null(),
                    "genesis_journal",
                )?,
                "complete" => need(
                    record["native"].is_object() && record["floor"].is_object(),
                    "genesis_journal",
                )?,
                _ => return Err("genesis_journal".into()),
            }
            out.record = record;
        } else {
            // If no durable reservation exists, partial native state is unknown.
            need(
                !exists(&admission.root)?
                    && !exists(&admission.floor)?
                    && !exists(&admission.floor.with_extension("pending"))?,
                "genesis_unowned_state",
            )?;
            out.publish_record(&reserved, true, "reserved", hook)?;
        }
        if out.record["state"] == "reserved" {
            need(
                !exists(&admission.floor)? && !exists(&admission.floor.with_extension("pending"))?,
                "genesis_unowned_floor",
            )?;
            if !exists(&admission.root)? {
                out.check_lock()?;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&admission.root)
                    .map_err(io)?;
                hook("root_created")?;
                sync(parent(&admission.root)?)?;
                hook("root_synced")?;
            }
            private_root(&admission.root)?;
            // An interrupted pre-binding creation can contain only the two empty
            // files. FORMAT, SQLite pages, sidecars or any other content reject.
            for e in fs::read_dir(&admission.root).map_err(io)? {
                let e = e.map_err(io)?;
                need(
                    e.file_name() == database || e.file_name() == "writer.lock",
                    "genesis_unowned_state",
                )?;
                let f = open_file(&e.path(), false)?;
                need(
                    f.metadata().map_err(io)?.len() == 0,
                    "genesis_unowned_state",
                )?;
            }
            for (name, created, synced) in [
                (database, "database_created", "database_synced"),
                ("writer.lock", "lease_created", "lease_synced"),
            ] {
                let p = admission.root.join(name);
                if !exists(&p)? {
                    out.check_lock()?;
                    let f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .open(&p)
                        .map_err(io)?;
                    hook(created)?;
                    f.sync_all().map_err(io)?;
                    hook(synced)?;
                }
            }
            sync(&admission.root)?;
            hook("empty_files_synced")?;
            let mut bound = out.record.clone();
            bound["state"] = json!("bound");
            bound["native"] = out.native_pins()?;
            out.publish_record(&bound, false, "bound", hook)?;
        }
        out.check()?;
        let lease = open_file(&admission.root.join("writer.lock"), true)?;
        need(lease.metadata().map_err(io)?.len() == 0, "genesis_lock")?;
        lease.try_lock().map_err(|_| "genesis_busy")?;
        out.native_lease = Some(lease);
        out.check()?;
        if out.record["state"] == "complete" {
            need(
                !exists(&admission.journal.with_extension("pending"))?,
                "genesis_conflict",
            )?;
            need(
                bytes(&admission.root.join("FORMAT"))? == format,
                "genesis_format",
            )?;
        } else {
            out.write_prefix(&admission.root.join("FORMAT"), format, "format", hook)?;
            sync(&admission.root)?;
            hook("format_directory_synced")?;
        }
        out.check()?;
        Ok(out)
    }
    fn check_lock(&self) -> Result<()> {
        self.admission.check()?;
        let path = self.admission.journal.with_extension("lock");
        need(file_pin(&path)? == self.journal_lock, "genesis_changed")?;
        let m = self.journal_lease.metadata().map_err(io)?;
        need(
            m.dev() == self.journal_lock["dev"].as_u64().ok_or("genesis_lock")?
                && m.ino() == self.journal_lock["ino"].as_u64().ok_or("genesis_lock")?
                && m.nlink() == 1
                && m.len() == 0,
            "genesis_changed",
        )
    }
    fn native_pins(&self) -> Result<Value> {
        Ok(json!({"root":directory_pin(&self.admission.root)?,
            "database":file_pin(&self.admission.root.join(self.database))?,
            "lease":file_pin(&self.admission.root.join("writer.lock"))?}))
    }
    pub fn check(&self) -> Result<()> {
        self.check_lock()?;
        exact(&self.admission.journal, &self.record)?;
        if self.record["state"] != "reserved" {
            need(
                self.native_pins()? == self.record["native"],
                "genesis_inode_changed",
            )?;
            let database = self.database;
            for e in fs::read_dir(&self.admission.root).map_err(io)? {
                let e = e.map_err(io)?;
                let name = e.file_name();
                need(
                    [
                        "FORMAT".to_owned(),
                        "writer.lock".to_owned(),
                        database.to_owned(),
                        format!("{database}-wal"),
                        format!("{database}-shm"),
                        format!("{database}-journal"),
                    ]
                    .iter()
                    .any(|allowed| name == allowed.as_str()),
                    "genesis_unknown_file",
                )?;
                file_pin(&e.path())?;
            }
            if let Some(lease) = &self.native_lease {
                let m = lease.metadata().map_err(io)?;
                need(
                    m.dev()
                        == self.record["native"]["lease"]["dev"]
                            .as_u64()
                            .ok_or("genesis_lock")?
                        && m.ino()
                            == self.record["native"]["lease"]["ino"]
                                .as_u64()
                                .ok_or("genesis_lock")?
                        && m.nlink() == 1
                        && m.len() == 0,
                    "genesis_inode_changed",
                )?;
            }
        }
        Ok(())
    }
    fn write_prefix(
        &self,
        path: &Path,
        wanted: &[u8],
        label: &str,
        hook: &mut Hook<'_>,
    ) -> Result<()> {
        self.check_lock()?;
        need(wanted.len() <= LIMIT, "genesis_bounds")?;
        let mut f = if exists(path)? {
            open_file(path, true)?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(io)?
        };
        let metadata = f.metadata().map_err(io)?;
        let opened = json!({"dev":metadata.dev(),"ino":metadata.ino(),"uid":metadata.uid(),
            "gid":metadata.gid(),"mode":metadata.mode()});
        need(file_pin(path)? == opened, "genesis_changed")?;
        hook(&format!("{label}_created"))?;
        let length =
            usize::try_from(f.metadata().map_err(io)?.len()).map_err(|_| "genesis_bounds")?;
        need(length <= wanted.len(), "genesis_conflict")?;
        let mut existing = Vec::with_capacity(length);
        (&mut f)
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut existing)
            .map_err(io)?;
        need(existing.as_slice() == &wanted[..length], "genesis_conflict")?;
        f.seek(SeekFrom::End(0)).map_err(io)?;
        // Two bounded writes expose real torn-write recovery to process fixtures.
        let middle = length + (wanted.len() - length) / 2;
        f.write_all(&wanted[length..middle]).map_err(io)?;
        hook(&format!("{label}_partial"))?;
        f.write_all(&wanted[middle..]).map_err(io)?;
        hook(&format!("{label}_written"))?;
        f.sync_all().map_err(io)?;
        hook(&format!("{label}_synced"))?;
        need(
            file_pin(path)? == opened && f.metadata().map_err(io)?.nlink() == 1,
            "genesis_changed",
        )?;
        Ok(())
    }
    fn publish_record(
        &mut self,
        value: &Value,
        first: bool,
        label: &str,
        hook: &mut Hook<'_>,
    ) -> Result<()> {
        self.check_lock()?;
        if !first {
            exact(&self.admission.journal, &self.record)?;
        }
        let pending = self.admission.journal.with_extension("pending");
        self.write_prefix(&pending, &canonical(value)?, label, hook)?;
        self.check_lock()?;
        exact(&pending, value)?;
        if first {
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &pending,
                rustix::fs::CWD,
                &self.admission.journal,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|e| io(e.into()))?;
        } else {
            exact(&self.admission.journal, &self.record)?;
            fs::rename(&pending, &self.admission.journal).map_err(io)?;
        }
        hook(&format!("{label}_renamed"))?;
        sync(parent(&self.admission.journal)?)?;
        hook(&format!("{label}_directory_synced"))?;
        self.record = value.clone();
        Ok(())
    }
    pub fn complete(&self, genesis_floor: &Value) -> Result<bool> {
        self.check()?;
        if self.record["state"] != "complete" {
            let mut wanted = self.record.clone();
            wanted["state"] = json!("complete");
            wanted["floor"] = genesis_floor.clone();
            for (path, value) in [
                (self.admission.journal.with_extension("pending"), wanted),
                (
                    self.admission.floor.with_extension("pending"),
                    genesis_floor.clone(),
                ),
            ] {
                if exists(&path)? {
                    let actual = bytes(&path)?;
                    need(canonical(&value)?.starts_with(&actual), "genesis_conflict")?;
                }
            }
            if exists(&self.admission.floor)? {
                exact(&self.admission.floor, genesis_floor)?;
            }
            return Ok(false);
        }
        need(
            &self.record["floor"] == genesis_floor,
            "genesis_floor_changed",
        )?;
        // Never infer/recreate a missing independent floor from the journal.
        need(exists(&self.admission.floor)?, "genesis_floor_missing")?;
        Ok(true)
    }
    pub fn publish_floor(&mut self, floor: &Value) -> Result<()> {
        self.publish_floor_with(floor, &mut no_fault)
    }
    fn publish_floor_with(&mut self, floor: &Value, hook: &mut Hook<'_>) -> Result<()> {
        self.check()?;
        need(self.record["state"] == "bound", "genesis_already_complete")?;
        let path = &self.admission.floor;
        let pending = path.with_extension("pending");
        if exists(path)? {
            exact(path, floor)?;
            need(!exists(&pending)?, "genesis_conflict")?;
        } else {
            self.write_prefix(&pending, &canonical(floor)?, "floor", hook)?;
            self.check()?;
            exact(&pending, floor)?;
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &pending,
                rustix::fs::CWD,
                path,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|e| io(e.into()))?;
            hook("floor_renamed")?;
        }
        sync(parent(path)?)?;
        hook("floor_directory_synced")?;
        exact(path, floor)?;
        let mut complete = self.record.clone();
        complete["state"] = json!("complete");
        complete["floor"] = floor.clone();
        self.publish_record(&complete, false, "complete", hook)?;
        self.check()
    }
    pub fn into_lease(mut self) -> Result<File> {
        self.check()?;
        need(self.record["state"] == "complete", "genesis_incomplete")?;
        self.native_lease
            .take()
            .ok_or_else(|| "genesis_lock".into())
    }
}

#[cfg(test)]
#[path = "../tests/support/genesis_fixture.rs"]
mod fixture;
#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    fn setup() -> fixture::ActivationFixture {
        let owner = json!({"build_digest":fixture::image(),"store_uuid":"unchanged","store_generation":"1"});
        let mut f = fixture::ActivationFixture::new(
            "broker",
            owner,
            Value::Null,
            &["broker.history/1"],
            &["broker.history/1"],
            &[],
        );
        fixture::mkdir(&f.root.join("state"));
        let root = f.root.join("state/broker");
        let floor = f.root.join("state/broker-floor.json");
        fixture::initialize(&mut f, "broker", &root, &floor, None);
        f
    }
    fn admission(path: &Path) -> InitializationAdmission {
        let v = super::super::load(path).unwrap();
        let d = &v["initialization"]["domains"]["broker"];
        InitializationAdmission::open(
            path,
            "broker",
            &v["domains"]["broker"]["owner"],
            Path::new(d["root"].as_str().unwrap()),
            Path::new(d["floor"].as_str().unwrap()),
            None,
        )
        .unwrap()
    }
    fn floor() -> Value {
        json!({"revision":0,"sequence":0,"claims":0,"attempts":0,"digest":"0".repeat(64)})
    }
    #[test]
    fn genesis_filesystem_crash_child() {
        let Some(path) = std::env::var_os("CLIMAX_GENESIS_CHILD") else {
            return;
        };
        let stage = std::env::var("CLIMAX_GENESIS_STAGE").unwrap();
        let mut hook = |name: &str| -> Result<()> {
            if name == stage {
                std::process::exit(87);
            }
            Ok(())
        };
        let a = admission(Path::new(&path));
        let mut j = GenesisJournal::open_with(&a, &mut hook).unwrap();
        j.publish_floor_with(&floor(), &mut hook).unwrap();
        panic!("unreached crash boundary {stage}");
    }
    #[test]
    fn genesis_every_filesystem_boundary_resumes_the_same_intent() {
        let mut stages = vec![
            "root_created".to_string(),
            "root_synced".to_string(),
            "database_created".into(),
            "database_synced".into(),
            "lease_created".into(),
            "lease_synced".into(),
            "empty_files_synced".into(),
            "format_directory_synced".into(),
        ];
        for label in ["reserved", "bound", "complete"] {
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
        for label in ["format", "floor"] {
            for suffix in ["created", "partial", "written", "synced"] {
                stages.push(format!("{label}_{suffix}"));
            }
        }
        stages.extend(["floor_renamed".into(), "floor_directory_synced".into()]);
        for stage in stages {
            let f = setup();
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "production::genesis::tests::genesis_filesystem_crash_child",
                    "--nocapture",
                ])
                .env("CLIMAX_GENESIS_CHILD", &f.path)
                .env("CLIMAX_GENESIS_STAGE", &stage)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(87), "{stage}");
            let a = admission(&f.path);
            let mut j = GenesisJournal::open(&a).unwrap_or_else(|e| panic!("{stage}: {e}"));
            if !j.complete(&floor()).unwrap() {
                j.publish_floor(&floor()).unwrap();
            }
            let pins = j.record["native"].clone();
            drop(j);
            let j = GenesisJournal::open(&a).unwrap();
            assert!(j.complete(&floor()).unwrap());
            assert_eq!(j.record["native"], pins);
            assert_eq!(super::super::load(a.floor_path()).unwrap(), floor());
        }
    }
    #[test]
    fn genesis_unknown_state_and_wrong_binding_remain_untouched() {
        let f = setup();
        let a = admission(&f.path);
        fixture::mkdir(a.root());
        let before = directory_pin(a.root()).unwrap();
        assert_eq!(
            GenesisJournal::open(&a).err().unwrap(),
            "genesis_unowned_state"
        );
        assert_eq!(directory_pin(a.root()).unwrap(), before);
        assert!(!exists(&a.journal).unwrap());
        assert!(
            InitializationAdmission::open(
                &f.path,
                "broker",
                a.owner(),
                a.root(),
                &a.floor.with_extension("other"),
                None
            )
            .is_err()
        );
    }
    #[test]
    fn genesis_replaced_inode_missing_floor_and_conflicting_pending_fail_closed() {
        let f = setup();
        let a = admission(&f.path);
        let mut j = GenesisJournal::open(&a).unwrap();
        j.publish_floor(&floor()).unwrap();
        drop(j);
        fs::rename(
            a.root().join("broker.sqlite3"),
            a.root().join("retained-original"),
        )
        .unwrap();
        fs::write(a.root().join("broker.sqlite3"), b"").unwrap();
        fs::set_permissions(
            a.root().join("broker.sqlite3"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            GenesisJournal::open(&a).err().unwrap(),
            "genesis_inode_changed"
        );
        assert!(a.root().join("retained-original").exists());
        let f = setup();
        let a = admission(&f.path);
        let mut j = GenesisJournal::open(&a).unwrap();
        j.publish_floor(&floor()).unwrap();
        drop(j);
        fs::remove_file(a.floor_path()).unwrap();
        let j = GenesisJournal::open(&a).unwrap();
        assert_eq!(j.complete(&floor()).unwrap_err(), "genesis_floor_missing");
        assert!(!a.floor_path().exists());
        let f = setup();
        let a = admission(&f.path);
        let j = GenesisJournal::open(&a).unwrap();
        let path = a.journal.with_extension("pending");
        fixture::write(&path, &json!({"foreign":true}));
        assert_eq!(j.complete(&floor()).unwrap_err(), "genesis_conflict");
        assert_eq!(bytes(&path).unwrap(), b"{\"foreign\":true}");
    }
    #[test]
    fn genesis_resource_failure_and_contention_do_not_quarantine_or_cleanup() {
        let f = setup();
        let a = admission(&f.path);
        let error = GenesisJournal::open_with(&a, &mut |stage| {
            if stage == "bound_directory_synced" {
                Err(io(std::io::Error::from_raw_os_error(libc::ENOSPC)))
            } else {
                Ok(())
            }
        })
        .err()
        .unwrap();
        assert_eq!(error, "genesis_resource_exhausted");
        let mut j = GenesisJournal::open(&a).unwrap();
        assert_eq!(GenesisJournal::open(&a).err().unwrap(), "genesis_busy");
        j.publish_floor(&floor()).unwrap();
        assert!(!a.root().join("QUARANTINE").exists());
    }
    #[test]
    fn genesis_active_mode_wrong_owner_context_and_capability_are_not_admission() {
        let mut f = setup();
        let owner = f.value["domains"]["broker"]["owner"].clone();
        let root = f.root.join("state/broker");
        let floor = f.root.join("state/broker-floor.json");
        assert!(
            InitializationAdmission::open(
                &f.path,
                "broker",
                &json!({"build_digest":"0".repeat(64)}),
                &root,
                &floor,
                None
            )
            .is_err()
        );
        assert!(
            InitializationAdmission::open(
                &f.path,
                "broker",
                &owner,
                &root,
                &floor,
                Some(&"0".repeat(64))
            )
            .is_err()
        );
        f.value["requirements"]["domains"]["broker"]["enabled_writes"] = json!([]);
        f.publish();
        assert!(
            InitializationAdmission::open(&f.path, "broker", &owner, &root, &floor, None).is_err()
        );
        f.value["mode"] = json!("active");
        f.value["initialization"] = Value::Null;
        f.publish();
        assert!(
            InitializationAdmission::open(&f.path, "broker", &owner, &root, &floor, None).is_err()
        );
        assert!(!root.exists());
    }
    #[test]
    fn genesis_file_descriptor_resource_child() {
        let Some(path) = std::env::var_os("CLIMAX_GENESIS_RESOURCE_CHILD") else {
            return;
        };
        let a = admission(Path::new(&path));
        let old = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(32),
                maximum: old.maximum,
            },
        )
        .unwrap();
        let mut held = Vec::new();
        let result = GenesisJournal::open_with(&a, &mut |stage| {
            if stage == "bound_directory_synced" {
                loop {
                    match File::open("/dev/null") {
                        Ok(file) => held.push(file),
                        Err(error) => {
                            assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                            break;
                        }
                    }
                }
            }
            Ok(())
        });
        let error = result
            .err()
            .expect("actual EMFILE must stop initialization");
        drop(held);
        rustix::process::setrlimit(rustix::process::Resource::Nofile, old).unwrap();
        assert!(!error.contains("quarantin"), "{error}");
        assert!(
            error.contains("Too many open files") || error == "genesis_resource_exhausted",
            "{error}"
        );
        assert!(!a.floor_path().exists());
        assert!(!a.root().join("QUARANTINE").exists());
        let mut journal = GenesisJournal::open(&a).unwrap();
        journal.publish_floor(&floor()).unwrap();
    }
    #[test]
    fn genesis_actual_descriptor_exhaustion_resumes_without_false_corruption() {
        let f = setup();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "production::genesis::tests::genesis_file_descriptor_resource_child",
                "--nocapture",
            ])
            .env("CLIMAX_GENESIS_RESOURCE_CHILD", &f.path)
            .status()
            .unwrap();
        assert!(status.success());
        let a = admission(&f.path);
        let journal = GenesisJournal::open(&a).unwrap();
        assert!(journal.complete(&floor()).unwrap());
    }
    #[test]
    fn genesis_changed_transaction_or_parent_cannot_adopt_partial_native_state() {
        let mut f = setup();
        let a = admission(&f.path);
        let journal = GenesisJournal::open(&a).unwrap();
        drop(journal);
        drop(a);
        f.value["transaction_id"] = json!("another-initialization");
        f.publish();
        let a = admission(&f.path);
        let original = file_pin(&a.root().join("broker.sqlite3")).unwrap();
        assert_eq!(
            GenesisJournal::open(&a).err().unwrap(),
            "genesis_intent_changed"
        );
        assert_eq!(
            file_pin(&a.root().join("broker.sqlite3")).unwrap(),
            original
        );
        assert!(!a.floor_path().exists());
        let f = setup();
        let a = admission(&f.path);
        let state = a.root().parent().unwrap();
        let moved = state.with_extension("original");
        fs::rename(state, &moved).unwrap();
        fixture::mkdir(state);
        assert_eq!(a.check().unwrap_err(), "genesis_parent_changed");
        assert!(moved.exists());
        assert!(!a.root().exists());
    }
    #[test]
    fn genesis_replaced_journal_lock_cannot_resume_original_reservation() {
        let f = setup();
        let a = admission(&f.path);
        let journal = GenesisJournal::open(&a).unwrap();
        drop(journal);
        let lock = a.journal.with_extension("lock");
        fs::rename(&lock, a.journal.with_extension("retained-lock")).unwrap();
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let native = file_pin(&a.root().join("writer.lock")).unwrap();
        assert_eq!(
            GenesisJournal::open(&a).err().unwrap(),
            "genesis_lock_changed"
        );
        assert_eq!(file_pin(&a.root().join("writer.lock")).unwrap(), native);
        assert!(!a.floor_path().exists());
    }
}
