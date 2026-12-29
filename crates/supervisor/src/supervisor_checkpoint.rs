//! Stopped-installer checkpoint admission. The immutable request authenticates
//! a release-sourced maintenance image separately from the still-selected
//! release. It never grants normal runtime admission or changes activation.
use super::*;
use climax_contracts::canonical::parse;
use ipc::{host_custody::HostCustody, migration::ProtectedRootRecord};
use std::{fs::{self, File}, os::unix::fs::MetadataExt, path::PathBuf};

const SCHEMA: &str = "climax.supervisor-checkpoint/1";
const LIFECYCLE_FD: &str = "CLIMAX_LIFECYCLE_WRITER_FD";
const RUNTIME: &str = "/etc/climax/completion-runtime.json";
const COMPLETION_GUARD: &str = "/etc/climax-completion-install-in-progress.json";

fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err("checkpoint_existing_transaction_required".into()),
        Err(error) => Err(err(error)),
    }
}
fn digest(value: &Value) -> Result<&str> {
    climax_contracts::schema::validate(value, "digest")?;
    text(value)
}
fn identity(meta: &fs::Metadata) -> Value {
    json!({"dev":meta.dev(),"ino":meta.ino(),"uid":meta.uid(),"gid":meta.gid(),
        "mode":meta.mode(),"links":meta.nlink(),"bytes":meta.len()})
}
fn stamp(meta: &fs::Metadata) -> (Value, i64, i64, i64, i64) {
    (identity(meta),meta.mtime(),meta.mtime_nsec(),meta.ctime(),meta.ctime_nsec())
}
fn canonical_path(path: &Path) -> Result<()> {
    need(path.is_absolute() && fs::canonicalize(path).map_err(err)? == path, "checkpoint_custody")
}

struct Lease { file: File, path: PathBuf, identity: Value }
impl Lease {
    fn inherited(name: &str, expected: &Value, path: &Path, owner: u32) -> Result<Self> {
        keys(expected, &["path", "identity"])?;
        need(expected["path"] == path.to_str().ok_or("checkpoint_lease")?, "checkpoint_lease")?;
        canonical_path(path)?;
        let raw = std::env::var(name).map_err(|_| "checkpoint_inherited_lease_required")?;
        need(!raw.is_empty() && raw.bytes().all(|b|b.is_ascii_digit()), "checkpoint_lease")?;
        let file = ipc::host_custody::duplicate_fd(raw.parse().map_err(|_| "checkpoint_lease")?)?;
        let meta = file.metadata().map_err(err)?;
        need(meta.is_file() && meta.uid() == owner && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1 && meta.len() == 0 && identity(&meta) == expected["identity"],
            "checkpoint_lease")?;
        // Idempotent only for the inherited open description. An independently
        // opened or stolen lock cannot acquire an already held owner lease.
        file.try_lock().map_err(|_| "checkpoint_lease_busy")?;
        let lease = Self { file, path: path.into(), identity: identity(&meta) };
        lease.check()?;
        Ok(lease)
    }
    fn check(&self) -> Result<()> {
        canonical_path(&self.path)?;
        need(identity(&self.file.metadata().map_err(err)?) == self.identity
            && identity(&fs::symlink_metadata(&self.path).map_err(err)?) == self.identity,
            "checkpoint_lease_changed")
    }
}

/// Package files are pinned through root-only immutable ancestry. A pathname
/// supplied by an ordinary host user cannot become a trusted helper image.
struct Artifact { path: PathBuf, stamp: (Value, i64, i64, i64, i64), parents: Vec<(PathBuf, Value)> }
impl Artifact {
    fn open(path: &Path, expected: &str, maximum: usize, executable: bool) -> Result<(Self, Vec<u8>)> {
        canonical_path(path)?;
        let mut parents = Vec::new();
        for parent in path.parent().ok_or("checkpoint_tool_custody")?.ancestors() {
            let meta = fs::symlink_metadata(parent).map_err(err)?;
            need(meta.is_dir() && !meta.file_type().is_symlink() && meta.uid() == 0
                && meta.mode() & 0o022 == 0, "checkpoint_tool_custody")?;
            parents.push((parent.into(),json!([meta.dev(),meta.ino(),meta.uid(),meta.gid(),meta.mode()])));
        }
        let meta = fs::symlink_metadata(path).map_err(err)?;
        need(meta.is_file() && !meta.file_type().is_symlink() && meta.uid() == 0 && meta.nlink() == 1
            && (if executable {[0o500,0o555]} else {[0o400,0o444]}).contains(&(meta.mode() & 0o7777)),
            "checkpoint_tool_custody")?;
        let raw = ipc::read_regular(path, maximum)?;
        need(raw_digest(&raw) == expected, "checkpoint_tool_changed")?;
        let artifact = Self { path: path.into(), stamp: stamp(&meta), parents };
        artifact.check()?;
        Ok((artifact, raw))
    }
    fn check(&self) -> Result<()> {
        need(stamp(&fs::symlink_metadata(&self.path).map_err(err)?) == self.stamp,
            "checkpoint_tool_changed")?;
        for (path, original) in &self.parents {
            let meta = fs::symlink_metadata(path).map_err(err)?;
            need(json!([meta.dev(),meta.ino(),meta.uid(),meta.gid(),meta.mode()]) == *original,
                "checkpoint_tool_changed")?;
        }
        Ok(())
    }
}

struct Admission {
    request: ProtectedRootRecord,
    request_digest: String,
    root: PathBuf,
    context: SyntheticContext,
    custody: HostCustody,
    installer: Lease,
    lifecycle: Lease,
    artifacts: Vec<Artifact>,
    records: Vec<(PathBuf, String)>,
    before: Floor,
    after: Floor,
}
impl Admission {
    fn open(cfg: &Value) -> Result<Self> {
        keys(cfg, &["record", "context", "compatibility"])?;
        keys(&cfg["record"], &["path", "sha256"])?;
        let request_digest = digest(&cfg["record"]["sha256"])?.to_owned();
        let request = ProtectedRootRecord::open_owned(Path::new(text(&cfg["record"]["path"])?),
            &request_digest, 0, SCHEMA)?;
        let v = request.value();
        keys(v, &["schema","transaction_id","host_root","installation_sha256","activation_sha256",
            "enrollment_sha256","tool","context_sha256","floor_before","floor_after","leases"])?;
        let transaction = text(&v["transaction_id"])?;
        need(!transaction.is_empty() && transaction.len() <= 64
            && transaction.as_bytes()[0].is_ascii_alphanumeric()
            && transaction.bytes().all(|b|b.is_ascii_alphanumeric() || b"_-".contains(&b)),
            "checkpoint_transaction")?;
        need(!rustix::process::geteuid().is_root()
            && rustix::process::getuid() == rustix::process::geteuid(), "nonprivileged_only")?;
        let root = PathBuf::from(text(&v["host_root"])?);
        canonical_path(&root)?;
        for directory in [root.clone(),root.join("state"),root.join("config"),root.join("lifecycle")] {
            ipc::private_root(&directory)?;
        }
        // This command must inherit custody; direct invocation cannot create a
        // launcher lock or silently become its own lifecycle transaction.
        need(ipc::host_custody::inherited_descriptor()?.is_some(), "checkpoint_inherited_lease_required")?;
        let custody = HostCustody::open(&root)?;
        keys(&v["leases"], &["installer","lifecycle"])?;
        let installer_path = Path::new(text(&v["leases"]["installer"]["path"])?);
        // The outer root installer also holds its private /run lease. Native
        // owner processes inherit the existing searchable maintenance lease;
        // they must never relax the private installer's directory permissions.
        need(installer_path == Path::new(ipc::migration::INSTALLER_LEASE_PATH), "checkpoint_installer_lease")?;
        let installer = Lease::inherited(ipc::migration::INSTALLER_DESCRIPTOR_ENV,
            &v["leases"]["installer"], installer_path, 0)?;
        let lifecycle = Lease::inherited(LIFECYCLE_FD, &v["leases"]["lifecycle"],
            &root.join("lifecycle/writer.lock"), rustix::process::geteuid().as_raw())?;
        let context = super::context(&canonical(&cfg["context"])?, true)?;
        need(raw_digest(&canonical(&cfg["context"])?) == digest(&v["context_sha256"])?,
            "checkpoint_context_changed")?;
        need(Path::new(context.root()) == root.join("workspace"), "checkpoint_context_changed")?;
        disk::compiled_compatibility(&cfg["compatibility"])?;
        let before = Floor::decode(&v["floor_before"])?;
        let after = Floor::decode(&v["floor_after"])?;
        need(after.sequence >= before.sequence, "checkpoint_floor_changed")?;

        let mut records = Vec::new();
        let binding = load_bound(&root.join("installation.json"), digest(&v["installation_sha256"])?, &mut records)?;
        let activation = load_bound(&root.join("lifecycle/activation.json"), digest(&v["activation_sha256"])?, &mut records)?;
        let _enrollment = load_bound(&root.join("config/enrollment.json"), digest(&v["enrollment_sha256"])?, &mut records)?;
        let activation_floor = disk::load(&root.join("lifecycle/floor.json"))?;
        keys(&activation_floor, &["schema","epoch","activation_digest"])?;
        records.push((root.join("lifecycle/floor.json"),raw_digest(&canonical(&activation_floor)?)));
        need(binding["schema"] == "climax.installation/3"
            && activation["schema"] == "climax.production-activation/1"
            && activation["root"] == v["host_root"]
            && binding["activation_digest"] == v["activation_sha256"]
            && binding["activation_epoch"] == activation["epoch"]
            && binding["release"] == activation["current"]
            && binding["release_store"] == activation["release_store"]
            && activation_floor["schema"] == "climax.activation-floor/1"
            && activation_floor["epoch"] == activation["epoch"]
            && activation_floor["activation_digest"] == v["activation_sha256"]
            && activation["domains"]["supervisor"]["owner"] == *context.writer()
            && ["active","recovery_only"].iter().any(|mode|activation["mode"] == *mode),
            "checkpoint_activation_changed")?;
        disk::hostname(&binding["hostname"])?;
        need(activation["requirements"]["domains"]["supervisor"]["store_format"]
            == "climax.production-physical-receipts/1", "checkpoint_store_format")?;
        let activated = Floor::decode(&activation["domains"]["supervisor"]["floor"])?;
        need(before.sequence >= activated.sequence && (before.sequence != activated.sequence || before == activated),
            "checkpoint_activation_floor")?;
        // Authenticate the activation's older physical floor too. The protected
        // current floor may be ahead after a committed interrupted operation.
        // Neither caller-provided arithmetic nor matching owner labels prove
        // that those two floors belong to the same native history.
        let activated_store = ReceiptStore::inspect(&Path::new(context.root()).join("receipts"),
            &context, &activated)?;
        need(activated_store.floor() == after, "checkpoint_activation_floor")?;
        activated_store.check()?;
        drop(activated_store);
        let bootstrap = load_bound(&root.join("state/bootstrap.json"), digest(&binding["bootstrap_sha256"])?, &mut records)?;
        keys(&bootstrap, &["schema","genesis_hex"])?;
        need(bootstrap["schema"] == "climax.bootstrap/2", "runtime_bootstrap")?;
        let genesis = parse(&unhex(text(&bootstrap["genesis_hex"])?)?)?;
        need(genesis["components"]["supervisor"] == *context.writer()
            && genesis["components"]["broker"] == *context.peer()
            && genesis["identity"] == context.value()["identity"]
            && genesis["workspace"] == context.value()["root"], "durable_owner_binding")?;

        keys(&v["tool"], &["manifest","image_sha256","compatibility_sha256"])?;
        keys(&v["tool"]["manifest"], &["path","sha256"])?;
        let tool_path = Path::new(text(&v["tool"]["manifest"]["path"])?);
        need(tool_path.file_name().is_some_and(|name|name == "manifest.json"), "checkpoint_tool_manifest")?;
        let release = tool_path.parent().ok_or("checkpoint_tool_manifest")?;
        need(release.parent() == Some(Path::new(text(&binding["release_store"])?))
            && release.file_name().and_then(|name|name.to_str()) == Some(digest(&v["tool"]["manifest"]["sha256"])?),
            "checkpoint_tool_manifest")?;
        let (manifest_pin, raw) = Artifact::open(tool_path, digest(&v["tool"]["manifest"]["sha256"])?,
            16 * 1_048_576, false)?;
        // Package inventories have their own 16 MiB ceiling. The unchanged M01
        // parser still applies to the small request, floor and context records.
        let manifest: Value = serde_json::from_slice(&raw).map_err(err)?;
        need(serde_json::to_vec(&manifest).map_err(err)? == raw
            && manifest["schema"] == "climax.linux-release/1"
            && manifest["code_layout"] == "root-owned-readable/1", "checkpoint_tool_manifest")?;
        let executable = std::env::current_exe().map_err(err)?;
        need(executable == release.join("bin/climax-supervisor-service"), "checkpoint_running_image")?;
        for (name, expected) in [("bin/climax-supervisor-service", &v["tool"]["image_sha256"]),
            ("compatibility.json", &v["tool"]["compatibility_sha256"])] {
            let found = manifest["files"].as_array().ok_or("checkpoint_tool_manifest")?.iter()
                .filter(|row|row["path"] == name).collect::<Vec<_>>();
            need(found.len() == 1 && found[0]["sha256"] == *expected, "checkpoint_tool_manifest")?;
        }
        need(raw_digest(disk::compiled_compatibility(&cfg["compatibility"])?)
            == digest(&v["tool"]["compatibility_sha256"])?, "checkpoint_tool_compatibility")?;
        let (image_pin, _) = Artifact::open(&executable, digest(&v["tool"]["image_sha256"])?, 134_217_728, true)?;
        need(stamp(&File::open("/proc/self/exe").map_err(err)?.metadata().map_err(err)?) == image_pin.stamp,
            "checkpoint_running_image")?;
        let (compatibility_pin, _) = Artifact::open(&release.join("compatibility.json"),
            digest(&v["tool"]["compatibility_sha256"])?,1_048_576,false)?;
        let admission = Self { request, request_digest, root, context, custody, installer, lifecycle,
            artifacts:vec![manifest_pin,image_pin,compatibility_pin],records,before,after };
        admission.check()?;
        Ok(admission)
    }
    fn check(&self) -> Result<()> {
        self.request.check()?;
        self.custody.check()?;
        self.installer.check()?;
        self.lifecycle.check()?;
        for artifact in &self.artifacts { artifact.check()?; }
        for (path, digest) in &self.records {
            need(raw_digest(&canonical(&disk::load(path)?)?) == *digest, "checkpoint_selection_changed")?;
        }
        // Funded stores must retain their existing transfer/reservation owner.
        // This narrowly admitted path only bridges the missing first policy.
        for path in [Path::new(RUNTIME),Path::new(COMPLETION_GUARD),Path::new(ipc::migration::ROOT_GUARD),
            &self.root.join("lifecycle/transition.json")] { absent(path)?; }
        Ok(())
    }
}
fn load_bound(path: &Path, expected: &str, records: &mut Vec<(PathBuf,String)>) -> Result<Value> {
    let value = disk::load(path)?;
    need(raw_digest(&canonical(&value)?) == expected, "checkpoint_selection_changed")?;
    records.push((path.into(),expected.into()));
    Ok(value)
}

pub(super) async fn run() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read()).await
        .map_err(|_| "bootstrap_timeout")??)?;
    let admission = Admission::open(&cfg)?;
    let recovered = crate::storage::checkpoint::recover(&Path::new(admission.context.root()).join("receipts"),
        admission.context.clone(), &admission.root.join("state/supervisor-floor.json"),
        &admission.before, &admission.after, &admission.request_digest,
        text(&admission.request.value()["transaction_id"])?, &mut ||admission.check())?;
    admission.check()?;
    output.write(recovered.report()).await?;
    while let Ok(raw) = input.read().await {
        need(ipc::decode(&raw)? == json!({"action":"check"}), "arguments")?;
        admission.check()?;
        recovered.check()?;
        output.write(&json!({"unchanged":true})).await?;
    }
    admission.check()?;
    recovered.check()
}
