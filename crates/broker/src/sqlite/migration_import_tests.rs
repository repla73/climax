//! Explicit isolated root/native integration. Never selected by ordinary tests.
use super::*;
use std::{fs::{self,File,OpenOptions},io::Write,path::{Path,PathBuf},
    os::{fd::AsRawFd,unix::fs::{MetadataExt,PermissionsExt,DirBuilderExt,OpenOptionsExt}}};
use climax_contracts::canonical::canonical;
use climax_ipc::migration::*;
fn pin(p:&Path)->Value {let m=fs::symlink_metadata(p).unwrap();json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode(),"links":m.nlink(),"bytes":m.len()})}
fn identity(p:&Path)->Value {let mut v=pin(p);v.as_object_mut().unwrap().remove("links");v.as_object_mut().unwrap().remove("bytes");v}
fn sealed_directory(p:&Path)->Value {let mut v=identity(p);v["uid"]=json!(0);v["gid"]=json!(0);v["mode"]=json!(0o40755);v}
fn dir_pin(p:&Path)->Value {let m=fs::metadata(p).unwrap();json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode()])}
fn file_record(p:&Path)->Value {json!({"identity":pin(p),"sha256":hash(&fs::read(p).unwrap())})}
fn mount(p:&Path)->Value {climax_ipc::completion_capacity::allocation_identity(p).unwrap()}
fn file(p:&Path,raw:&[u8],uid:u32,gid:u32,mode:u32) {
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap();
    f.write_all(raw).unwrap();std::os::unix::fs::chown(p,Some(uid),Some(gid)).unwrap();
    fs::set_permissions(p,fs::Permissions::from_mode(mode)).unwrap();f.sync_all().unwrap();
    File::open(p.parent().unwrap()).unwrap().sync_all().unwrap();
}
fn directory(p:&Path,uid:u32,gid:u32,mode:u32) {
    fs::DirBuilder::new().mode(mode).create(p).unwrap();std::os::unix::fs::chown(p,Some(uid),Some(gid)).unwrap();
}
// Build eligibility only from an already admitted original population. This
// helper never creates, allocates, admits, settles or retires an original.
// The native child must still run production eligibility through mediated Book.
pub(crate) fn retained_owner_eligibility(
    state:&DomainState, book:&climax_ipc::completion_capacity::Book,
)->(Value,u64) {
    let mut owners=serde_json::Map::new();
    let mut completed=codec::encode(state).unwrap().len() as u64;
    for id in crate::output_collection::completion_obligations(state).unwrap() {
        let op=state.operations().get(&id).unwrap();
        let binding=crate::production::capacity::original(op);
        let retained=book.lookup(&binding).unwrap();
        assert_eq!(retained["original"],binding);
        assert_eq!(retained["state"],"admitted");
        let receipt=book.admission_receipt(&binding).unwrap();
        let profile=book.profile(&binding).unwrap();
        let remaining=profile["image_growth_bytes"].as_u64().unwrap()
            .checked_sub(retained["image_consumed"].as_u64().unwrap()).unwrap();
        completed=completed.checked_add(remaining).unwrap();
        assert!(completed<=codec::MAX_IMAGE as u64);
        assert!(owners.insert(id,json!({"original":binding,
            "admission_sha256":hash(&canonical(&receipt).unwrap())})).is_none());
    }
    (Value::Object(owners),completed)
}
struct Fixture(PathBuf);
impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
fn child(root:&Path,uid:u32,gid:u32,action:&str,leases:&[(&str,&File)])->std::process::Output {
    let mut c=std::process::Command::new("/usr/bin/setpriv");
    c.args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),"--clear-groups","--"])
        ;
    if action=="python-adapter" {
        c.arg(std::env::var_os("CLIMAX_ROOT_PYTHON").unwrap()).args(["-I","-B"])
            .arg(root.join("adapter_fixture.py")).arg(root);
    } else {
        c.arg(std::env::current_exe().unwrap()).args(["sqlite::migration_import::tests::native_import_child","--exact","--ignored","--nocapture","--test-threads=1"]);
    }
    c
        .env_clear().env("PATH","/usr/bin:/bin").env("LANG","C")
        .env("CLIMAX_MIGRATION_TEST_ROOT",root).env("CLIMAX_MIGRATION_TEST_ACTION",action).current_dir(root.join("host"));
    if let Some(stage)=action.strip_prefix("crash:").or_else(||action.strip_prefix("archive-crash:")).or_else(||action.strip_prefix("selection-crash:")).or_else(||action.strip_prefix("paths-crash:")).or_else(||action.strip_prefix("allocate-crash:")) {
        c.env("CLIMAX_SQLITE_CRASH",stage).env("CLIMAX_CHECKPOINT_ARM",root.join("host/import-arm"));
        c.env("CLIMAX_SQLITE_FAILURE",std::env::var("CLIMAX_ROOT_FAILURE_MODE").unwrap_or_else(|_|"exit".into()));
    }
    if let Some(site)=action.strip_prefix("paths-call:").or_else(||action.strip_prefix("selection-call:")) {
        c.env("CLIMAX_MIGRATION_CALL_FAILURE",site)
            .env("CLIMAX_MIGRATION_CALL_ERRNO",std::env::var("CLIMAX_ROOT_CALL_ERRNO").unwrap());
    }
    for (name,f) in leases {
        rustix::io::fcntl_setfd(f,rustix::io::FdFlags::empty()).unwrap();c.env(name,f.as_raw_fd().to_string());
    }
    let mut process=c.spawn().unwrap();
    for (_,f) in leases {rustix::io::fcntl_setfd(f,rustix::io::FdFlags::CLOEXEC).unwrap();}
    // Inherit fixture log streams; wait_with_output still supplies the status.
    let status=process.wait().unwrap();
    // Reuse Output to keep assertions uniform without retaining unbounded child data.
    std::process::Output{status,stdout:vec![],stderr:vec![]}
}
fn stage_root_publication(root:&Path) {
    for (name,bytes) in [
        ("archive_seal_fixture.py",include_bytes!("../../../../tools/climax/production/test_broker_migration_seal_root.py").as_slice()),
        ("broker_migration_publication.py",include_bytes!("../../../../tools/climax/production/broker_migration_publication.py").as_slice()),
        ("broker_migration_activation.py",include_bytes!("../../../../tools/climax/production/broker_migration_activation.py").as_slice()),
        ("host.py",include_bytes!("../../../../tools/climax/production/host.py").as_slice()),
        ("install.py",include_bytes!("../../../../tools/climax/production/install.py").as_slice()),
        ("release_closure.py",include_bytes!("../../../../tools/climax/production/release_closure.py").as_slice()),
        ("release_compatibility.py",include_bytes!("../../../../tools/climax/production/release_compatibility.py").as_slice()),
        ("platform_contract.py",include_bytes!("../../../../tools/climax/production/platform_contract.py").as_slice()),
        ("linux-targets.json",include_bytes!("../../../../schemas/climax/v1/linux-targets.json").as_slice()),
        ("installer_state_adapter.py",include_bytes!("../../../../tools/climax/production/installer_state_adapter.py").as_slice()),
    ] {file(&root.join(name),bytes,0,0,0o444);}
}
fn s0_recovery(root: &Path, action: &str) -> Option<String> {
    let digest = std::env::var("CLIMAX_ROOT_S0_RECOVERY_SHA256").ok()?;
    assert!(matches!(action, "s0-status" | "s0-setup" | "s0-capacity"));
    assert_eq!(std::env::var("CLIMAX_ROOT_BOUNDARY").as_deref(), Ok("private-systemd-observation/1"));
    let path = root.join("s0-recovery.json");
    let info = fs::symlink_metadata(&path).unwrap();
    assert!(info.is_file() && info.uid() == 0 && info.nlink() == 1 && info.mode() & 0o777 == 0o444
        && info.len() > 0 && info.len() <= 16_384);
    assert_eq!(hash(&fs::read(path).unwrap()), digest);
    Some(digest)
}

fn root_publication(root:&Path,leases:&[(&str,&File)],action:&str,point:&str)->std::process::Output {
    let recovery = s0_recovery(root, action);
    let script = if recovery.is_some() { "recovery-s0.py" } else { "archive_seal_fixture.py" };
    let mut c=std::process::Command::new(std::env::var_os("CLIMAX_ROOT_PYTHON").unwrap());
    c.args(["-I","-B"]).arg(root.join(script)).arg(root).arg(action)
        .env_clear().env("PATH","/usr/bin:/bin").env("LANG","C")
        .env("CLIMAX_ROOT_SEAL_POINT",point)
        .env("CLIMAX_ROOT_FAILURE_MODE",std::env::var("CLIMAX_ROOT_FAILURE_MODE").unwrap_or_else(|_|"exit".into()));
    if let Ok(boundary)=std::env::var("CLIMAX_ROOT_BOUNDARY") {
        let guest=controller_boundary_guest(Some(&boundary));
        c.env("CLIMAX_ROOT_BOUNDARY",boundary);
        if guest {c.env("CLIMAX_ROOT_GUEST_EVIDENCE_SHA256",
              std::env::var("CLIMAX_ROOT_GUEST_EVIDENCE_SHA256").unwrap());}
    }
    if let Some(digest) = recovery {
        c.env("CLIMAX_ROOT_S0_RECOVERY_SHA256", digest);
    }
    for (name,f) in leases {
        rustix::io::fcntl_setfd(f,rustix::io::FdFlags::empty()).unwrap();c.env(name,f.as_raw_fd().to_string());
    }
    let mut process=c.spawn().unwrap();
    for (_,f) in leases {rustix::io::fcntl_setfd(f,rustix::io::FdFlags::CLOEXEC).unwrap();}
    std::process::Output{status:process.wait().unwrap(),stdout:vec![],stderr:vec![]}
}
fn interrupted(result:std::process::Output) {
    use std::os::unix::process::ExitStatusExt;
    match std::env::var("CLIMAX_ROOT_FAILURE_MODE").as_deref() {
        Ok("SIGKILL")=>assert_eq!(result.status.signal(),Some(9)),
        Ok("EIO"|"ENOSPC"|"EDQUOT")=>assert_eq!(result.status.code(),Some(101)),
        _=>assert_eq!(result.status.code(),Some(86)),
    }
}
fn lease(p:&Path)->File {let f=File::from(rustix::fs::open(p,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty()).unwrap());f.try_lock().unwrap();f}


fn controller_boundary_guest(boundary:Option<&str>)->bool {
    match boundary {
        None|Some("private-systemd-current/1")|Some("private-systemd-observation/1")=>false,
        Some("incus-guest-native/1")=>true,
        _=>panic!("unknown controller boundary"),
    }
}

#[test]
fn controller_boundary_versions_remain_distinct() {
    assert!(!controller_boundary_guest(None));
    assert!(!controller_boundary_guest(Some("private-systemd-current/1")));
    assert!(!controller_boundary_guest(Some("private-systemd-observation/1")));
    assert!(controller_boundary_guest(Some("incus-guest-native/1")));
    for invalid in ["", "private-systemd-current/2", "private-systemd-observation/2", "incus-guest-native/2"] {
        assert!(std::panic::catch_unwind(||controller_boundary_guest(Some(invalid))).is_err());
    }
}

fn stage_native_controller_fixture()->PathBuf {
    assert!(rustix::process::geteuid().is_root());
    let parent=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").unwrap());
    let boundary=std::env::var("CLIMAX_ROOT_BOUNDARY").ok();
    let guest=controller_boundary_guest(boundary.as_deref());
    if guest {
        assert_eq!(parent.parent(),Some(Path::new("/var/lib/climax-qualification")));
        assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("controller-"));
        let witness=fs::read(parent.join("controller/guest-boundary.json")).unwrap();
        assert_eq!(hash(&witness),std::env::var("CLIMAX_ROOT_GUEST_EVIDENCE_SHA256").unwrap());
        let record:Value=serde_json::from_slice(&witness).unwrap();
        assert_eq!(record["schema"],"climax.incus-guest-boundary/1");
        assert_eq!(record["root"],parent.to_str().unwrap());
        assert_eq!(record["original_installation_absent"],true);
        assert_eq!(fs::read_to_string("/proc/1/comm").unwrap().trim(),"systemd");
    } else {
        assert!(boundary.is_none() || matches!(boundary.as_deref(),Some("private-systemd-current/1"|"private-systemd-observation/1")));
        assert_eq!(parent.parent(),Some(Path::new("/tmp")));
        assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    }
    for path in parent.ancestors() {
        let m=fs::symlink_metadata(path).unwrap();
        let private_guest=guest && (path==parent ||
            path==Path::new("/var/lib/climax-qualification"));
        assert!(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0
            && m.mode()&0o022==0
            && (if private_guest {m.mode()&0o777==0o700} else {m.mode()&0o001!=0}));
    }
    // Check every fixed write/service surface before staging or executing code.
    // The ordinary direct-import fixture's private /etc alone is insufficient.
    if guest {
        let disk=fs::metadata("/").unwrap().dev();
        for path in ["/etc","/opt","/var/lib","/usr/local","/usr/libexec"] {
            if Path::new(path).exists() {assert_eq!(fs::metadata(path).unwrap().dev(),disk);}
        }
        assert_eq!(fs::metadata(&parent).unwrap().dev(),disk);
    } else {
        for (live,backing) in [("/etc","etc"),("/opt/climax","opt-climax"),
            ("/var/lib/climax","var-lib-climax"),("/run","run"),
            ("/usr/local/bin","usr-local-bin"),("/usr/libexec/climax","usr-libexec-climax")] {
            let a=fs::metadata(live).unwrap();let b=fs::metadata(parent.join(backing)).unwrap();
            assert_eq!((a.dev(),a.ino()),(b.dev(),b.ino()),"private controller binding required: {live}");
        }
    }
    let root=parent.join("controller");let m=fs::symlink_metadata(&root).unwrap();
    assert!(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0 && m.mode()&0o777==0o700);
    // S0 selectors produce real /1 history and selected installer state in
    // this separate fixture; the full controller requires that sealed proof.
    // Never settle/rewrite the pending-original refusal fixture or invent M6.
    let stage=|name:&str,raw:&[u8]| {
        let path=root.join(name);
        if path.exists() {
            let m=fs::symlink_metadata(&path).unwrap();
            assert!(m.is_file() && !m.file_type().is_symlink() && m.uid()==0 && m.nlink()==1 && m.mode()&0o777==0o444);
            assert_eq!(fs::read(path).unwrap(),raw);
        } else {file(&path,raw,0,0,0o444);}
    };
    let action = std::env::var("CLIMAX_ROOT_S0_ACTION").unwrap_or_default();
    let recovery = s0_recovery(&root, &action).is_some();
    let script = if recovery { "recovery-s0.py" } else { "archive_seal_fixture.py" };
    stage(script,include_bytes!("../../../../tools/climax/production/test_broker_migration_seal_root.py"));
    if boundary.as_deref()==Some("private-systemd-observation/1") {
        stage("controller_native_observation.py",include_bytes!("../../../../tools/climax/production/controller_native_observation.py"));
        stage("controller_observation_assembly.py",include_bytes!("../../../../tools/climax/production/controller_observation_assembly.py"));
        let descriptor = if recovery { "recovery-descriptor.py" } else { "controller_observation_descriptor.py" };
        stage(descriptor,include_bytes!("../../../../tools/climax/production/controller_observation_descriptor.py"));
        stage("controller_observation_realizer.py",include_bytes!("../../../../tools/climax/production/controller_observation_realizer.py"));
    }
    let code:serde_json::Map<String,Value>=[
        ("install.py",include_bytes!("../../../../tools/climax/production/install.py").as_slice()),
        ("setup.py",include_bytes!("../../../../tools/climax/production/setup.py").as_slice()),
        ("completion_storage.py",include_bytes!("../../../../tools/climax/production/completion_storage.py").as_slice()),
        ("installer_storage_migration.py",include_bytes!("../../../../tools/climax/production/installer_storage_migration.py").as_slice()),
        ("broker_migration_controller.py",include_bytes!("../../../../tools/climax/production/broker_migration_controller.py").as_slice()),
        ("broker_migration_publication.py",include_bytes!("../../../../tools/climax/production/broker_migration_publication.py").as_slice()),
        ("broker_migration_activation.py",include_bytes!("../../../../tools/climax/production/broker_migration_activation.py").as_slice()),
        ("installer_state_adapter.py",include_bytes!("../../../../tools/climax/production/installer_state_adapter.py").as_slice()),
        ("installer_storage.py",include_bytes!("../../../../tools/climax/production/installer_storage.py").as_slice()),
        ("installer_capacity.py",include_bytes!("../../../../tools/climax/production/installer_capacity.py").as_slice()),
        ("activation.py",include_bytes!("../../../../tools/climax/production/activation.py").as_slice()),
        ("broker_history.py",include_bytes!("../../../../tools/climax/production/broker_history.py").as_slice()),
        ("host.py",include_bytes!("../../../../tools/climax/production/host.py").as_slice()),
        ("release_closure.py",include_bytes!("../../../../tools/climax/production/release_closure.py").as_slice()),
    ].into_iter().map(|(name,raw)|(name.to_owned(),json!(hash(raw)))).collect();
    stage("controller-code.json",&canonical(&Value::Object(code)).unwrap());
    root
}

#[test]
#[ignore="requires the existing isolated native-controller fixture launcher and real selected installer state"]
fn root_native_controller_m0_m6_recovery() {
    let root=stage_native_controller_fixture();
    let point=std::env::var("CLIMAX_ROOT_CONTROLLER_POINT").unwrap_or_default();
    // No Fixture Drop: every original and recovery input remains retained.
    assert!(root_publication(&root,&[],"controller",&point).status.success());
}

#[test]
#[ignore="requires separately authorized private systemd/cgroup isolation and reviewed S0 inputs"]
fn root_native_controller_s0_producer() {
    let root=stage_native_controller_fixture();
    let action=std::env::var("CLIMAX_ROOT_S0_ACTION").unwrap();
    assert!(["s0-status","s0-setup","s0-capacity","s0-native","s0-stop","s0-seal"].contains(&action.as_str()));
    // Existing host launcher supplies isolation/staging. No namespace, session,
    // live-store reset, synthetic terminal event or cleanup owner is created.
    assert!(root_publication(&root,&[],&action,"").status.success());
}

#[test]
#[ignore="requires the explicit private-mount root/native fixture runner"]
fn root_native_import_preserves_original_and_capacity_binding() {
    root_native_import_fixture(false)
}
#[test]
#[ignore="requires the explicit private-mount root/native fixture runner"]
fn root_native_migration_preserves_broker_floor_domain() {
    root_native_import_fixture(true)
}
fn original_store_matches(path:&Path,original:&Value)->bool {
    fs::symlink_metadata(path).map(|m| m.is_dir() && !m.file_type().is_symlink()
        && original["dev"]==m.dev() && original["ino"]==m.ino()
        && original["uid"]==m.uid() && original["gid"]==m.gid()
        && original["mode"]==m.mode()).unwrap_or(false)
}
#[test]
fn original_broker_mapping_rejects_selected_candidate() {
    let root=std::env::temp_dir().join(format!("climax-original-map-{}",std::process::id()));
    fs::create_dir(&root).unwrap();let source=root.join("broker");let candidate=root.join("candidate");
    fs::create_dir(&source).unwrap();fs::create_dir(&candidate).unwrap();let original=identity(&source);
    let retained=root.join("retained");fs::rename(&source,&retained).unwrap();fs::rename(&candidate,&source).unwrap();
    assert!(original_store_matches(&retained,&original));
    assert!(!original_store_matches(&source,&original));
    let alias=root.join("alias");std::os::unix::fs::symlink(&retained,&alias).unwrap();
    assert!(!original_store_matches(&alias,&original));fs::remove_dir_all(root).unwrap();
}
fn root_native_import_fixture(broker_floor_domain:bool) {
    assert!(rustix::process::geteuid().is_root());
    let parent=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").unwrap());
    assert_eq!(parent.parent(),Some(Path::new("/tmp")));
    assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    // The actual host /etc is never a test target. Runner privately binds only
    // this newly owned fixture directory; compare kernel identities first.
    assert_eq!((fs::metadata("/etc").unwrap().dev(),fs::metadata("/etc").unwrap().ino()),
        (fs::metadata(parent.join("etc")).unwrap().dev(),fs::metadata(parent.join("etc")).unwrap().ino()));
    // The real helper checks every ancestor, including /tmp. A sticky writable
    // /tmp is not protected custody. The existing private-mount runner must use
    // its own non-writable /tmp mount; this fixture
    // must never chmod a shared host ancestor or weaken the production check.
    for path in parent.ancestors() {
        let m=fs::symlink_metadata(path).unwrap();
        assert!(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0
            && m.mode()&0o022==0 && m.mode()&0o001!=0,
            "root migration fixture requires protected traversable ancestry: {}",path.display());
    }
    assert!(!Path::new(ROOT_GUARD).exists());
    let uid:u32=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse().unwrap();
    let gid:u32=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse().unwrap();assert!(uid>=1000 && gid>=1000);
    let f=Fixture(parent.join("import"));directory(&f.0,0,0,0o700);
    stage_root_publication(&f.0);
    file(&parent.join("access-parent-intent.json"),&canonical(&json!({"schema":"climax.broker-history-access/1",
        "path":f.0,"identity":identity(&f.0),"native_uid":uid})).unwrap(),0,0,0o444);
    let access_crash=std::env::var("CLIMAX_ROOT_IMPORT_CRASH").unwrap_or_default();
    if access_crash.starts_with("access_") {
        let result=root_publication(&f.0,&[],"access",&access_crash);
        if matches!(std::env::var("CLIMAX_ROOT_FAILURE_MODE").as_deref(),Ok("EIO"|"ENOSPC"|"EDQUOT")) {
            assert_eq!(result.status.code(),Some(87));
        } else {interrupted(result);}
    }
    assert!(root_publication(&f.0,&[],"access","").status.success());
    let mediated=std::env::var_os("CLIMAX_ROOT_MIGRATION_HELPER").is_some();
    let host=f.0.join("host");directory(&host,uid,gid,0o700);
    if mediated {
        for name in ["ledger","broker-reserve","supervisor-reserve","candidate-reserve","archive-reserve","inspection-reserve"] {
            directory(&f.0.join(name),0,0,0o700);
        }
        file(&f.0.join("ledger/writer.lock"),b"",0,0,0o600);
    }
    let reservations=if mediated {f.0.clone()}else{host.clone()};
    for n in ["state","run","lifecycle","ledger","broker-reserve","supervisor-reserve","supervisor-data","candidate-reserve","archive-reserve","inspection-reserve"] {directory(&host.join(n),uid,gid,0o700);}
    for n in ["run/launcher.lock","lifecycle/writer.lock","ledger/writer.lock"] {file(&host.join(n),b"",uid,gid,0o600);}
    let state=host.join("state");let source=state.join("broker");let archive=f.0.join("archive");
    let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let broker=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
    let mut store=SqliteStore::create_format(&source,broker.clone(),vec![checkpoint::tests::profile_claim(0)],true,PRODUCTION).unwrap();
    store.transaction(0,checkpoint::tests::reserve).unwrap();store.transaction(1,checkpoint::tests::issue).unwrap();
    store.transaction(2,|s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())}).unwrap();
    let expected=store.snapshot().unwrap();let old=store.floor().unwrap();let proof=store.legacy_history_proof(&old).unwrap();
    drop(store);directory(&archive,uid,gid,0o700);
    for e in fs::read_dir(&source).unwrap() {std::os::unix::fs::chown(e.unwrap().path(),Some(uid),Some(gid)).unwrap();}
    std::os::unix::fs::chown(&source,Some(uid),Some(gid)).unwrap();
    file(&state.join("broker-floor.json"),&canonical(&floor_value(&old)).unwrap(),uid,gid,0o600);
    directory(&archive.join("original"),uid,gid,0o700);let mut original_files=serde_json::Map::new();
    for e in fs::read_dir(&source).unwrap() {
        let p=e.unwrap().path();let n=p.file_name().unwrap().to_str().unwrap().to_owned();
        original_files.insert(n.clone(),file_record(&p));file(&archive.join("original").join(n),b"",uid,gid,0o600);
    }
    file(&archive.join("FORMAT"),archive_access::FORMAT,uid,gid,0o600);
    file(&archive.join("writer.lock"),b"",uid,gid,0o600);file(&archive.join("broker.sqlite3"),b"",uid,gid,0o600);file(&archive.join("broker.sqlite3-journal"),b"",uid,gid,0o600);
    let mut archive_files=serde_json::Map::new();
    for e in fs::read_dir(&archive).unwrap() {
        let p=e.unwrap().path();if p.is_file() {
            archive_files.insert(p.file_name().unwrap().to_str().unwrap().into(),file_record(&p));
        }
    }
    for n in original_files.keys(){archive_files.insert(format!("original/{n}"),file_record(&archive.join("original").join(n)));}
    File::open(&archive).unwrap().sync_all().unwrap();
    let source_binding=json!({"path":source,"root":pin(&source),"files":original_files,"floor":floor_value(&old),"floor_file":file_record(&state.join("broker-floor.json"))});
    let tx="migration-original";let candidate=state.join(format!(".broker-migration-{tx}"));directory(&candidate,uid,gid,0o700);
    for (n,b) in [("FORMAT",b"climax.broker-store/2\n".as_slice()),("writer.lock",b""),("broker.sqlite3",b"")] {file(&candidate.join(n),b,uid,gid,0o600);}
    let mut candidate_files=serde_json::Map::new();for n in ["FORMAT","writer.lock","broker.sqlite3"]{candidate_files.insert(n.into(),pin(&candidate.join(n)));}
    let manifest_path=f.0.join("manifest.json");assert!(!manifest_path.exists());
    let native_protocol=std::env::var_os("CLIMAX_ROOT_NATIVE_BROKER").map(PathBuf::from);
    let image=native_protocol.clone().unwrap_or_else(||std::env::current_exe().unwrap());
    let mut reader=json!({"release_sha256":"a".repeat(64),"broker_image_sha256":hash(&fs::read(&image).unwrap()),
        "capabilities":["broker.checkpoint/1","broker.migrated-history/1"]});
    let mut mediation_release=Value::Null;
    if mediated {
        assert_eq!(image,parent.join("bin/climax-broker-service"));
        let launcher=PathBuf::from(std::env::var_os("CLIMAX_ROOT_MIGRATION_HELPER").unwrap());
        // The reader is this authenticated test executable, not the separate
        // native-protocol/source-only branch. The helper has a transaction-owned
        // privileged path; its immutable package asset is a distinct inode.
        assert_eq!(launcher,Path::new("/usr/libexec/climax/migration").join(tx).join("climax-workload-launcher"));
        let asset=parent.join("bin/climax-workload-launcher");
        let held_launcher=climax_helper::workload::protected_path(&launcher,0,false,false).unwrap();
        let held_asset=climax_helper::workload::protected_path(&asset,0,false,false).unwrap();
        assert_eq!(held_launcher.metadata().unwrap().mode()&0o7777,0o4755);
        assert_eq!(held_asset.metadata().unwrap().mode()&0o7777,0o555);
        let held_hash=|f:&File| {
            let size=usize::try_from(f.metadata().unwrap().len()).unwrap();assert!(size<=134_217_728);
            let mut raw=vec![0;size];std::os::unix::fs::FileExt::read_exact_at(f,&mut raw,0).unwrap();hash(&raw)
        };
        let launcher_sha=held_hash(&held_launcher);assert_eq!(launcher_sha,held_hash(&held_asset));
        let dependency_path=fs::canonicalize("/usr/bin/true").unwrap();
        if fs::symlink_metadata("/usr/bin/true").unwrap().file_type().is_symlink() {
            assert!(climax_helper::workload::protected_host_runtime_path(Path::new("/usr/bin/true")).is_err());
        }
        let dependency=climax_helper::workload::protected_host_runtime_path(&dependency_path).unwrap();
        let deps=json!([{"path":dependency_path,"sha256":held_hash(&dependency)}]);
        let manifest=json!({"schema":"climax.fixture-migration-code/1","host_dependencies":deps,
            "files":[{"path":"bin/climax-broker-service","sha256":reader["broker_image_sha256"]},
            {"path":"bin/climax-workload-launcher","sha256":launcher_sha}]});
        let raw=canonical(&manifest).unwrap();
        file(&parent.join("manifest.json"),&raw,0,0,0o444);
        reader["release_sha256"]=json!(hash(&raw));
        mediation_release=json!({"release_manifest":{"path":parent.join("manifest.json"),"sha256":reader["release_sha256"]},
            "launcher":{"path":launcher,"sha256":launcher_sha},"host_runtime":deps});
    }
    let pending=original(&expected.operations["operation-a"],&json!(1));
    let migration=json!({"host":pending["host"],"broker":broker.value(),"operation_id":tx,
        "request_digest":hash(&canonical(&json!({"transaction_id":tx,"source":source_binding,"reader":reader,"conversion":1})).unwrap()),
        "retry_digest":hash(b"fixture migration original"),"route":"migration","generation":1,"native_owner":broker.value()});
    let limits=json!({"events":100,"attempts":100,"exchanges":100});let mut stores=Vec::new();let mut usage=json!({});
    for (name,data,names) in [
        ("broker",source.clone(),vec!["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","broker.sqlite3-journal"]),
        ("supervisor",host.join("supervisor-data"),vec!["native.db"]),
        ("candidate",candidate.clone(),vec!["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","broker.sqlite3-journal","MIGRATION","MIGRATION.pending"]),
        ("inspection",state.clone(),vec!["broker-floor.json","broker-floor.pending"])] {
        let reserve=reservations.join(format!("{name}-reserve"));
        stores.push(json!({"name":name,"directory":reserve,"identity":identity(&reserve),"mount":mount(&reserve),"data":data,"data_identity":identity(&data),
            "files":names,"limits":limits,"protected":{"bytes":4096,"inodes":1}}));
        if name=="broker" || name=="candidate" {
            stores.last_mut().unwrap()["data_alternatives"]=json!([{"path":source,"identity":identity(&candidate)}]);
        }
        if name=="broker" {
            // Broker capacity belongs to the original inode, regardless of floor ownership.
            stores.last_mut().unwrap()["data_alternatives"]=json!([{
                "path":state.join(".broker-retained-original"),"identity":identity(&source)}]);
            if broker_floor_domain {
                stores.last_mut().unwrap()["auxiliary_files"]=json!(["broker-floor.json","broker-floor.pending"]
                    .iter().map(|name|json!({"path":state.join(name),"parent_identity":identity(&state),
                        "uid":uid,"gid":gid,"mode":0o100600})).collect::<Vec<_>>());
            }
        }
        if name=="inspection" && broker_floor_domain {
            stores.last_mut().unwrap()["files"]=json!([]);
            stores.last_mut().unwrap()["directory_only"]=json!(true);
        }
        usage[name]=json!({"used":{"events":if name=="broker"{old.revision+1}else{0},"attempts":if name=="broker"{old.attempts}else{0},"exchanges":0},
            "limits":limits,"floor_sha256":hash(&canonical(&floor_value(&old)).unwrap())});
    }
    let reserve=reservations.join("archive-reserve");
    stores.push(json!({"name":"archive","directory":reserve,"identity":identity(&reserve),"mount":mount(&reserve),
        "data":archive,"data_identity":identity(&archive),"data_alternatives":[{"path":archive,"identity":sealed_directory(&archive)}],"files":archive_files.keys().collect::<Vec<_>>(),
        "limits":limits,"protected":{"bytes":4096,"inodes":1}}));
    usage["archive"]=json!({"used":{"events":0,"attempts":0,"exchanges":0},"limits":limits,"floor_sha256":hash(&canonical(&floor_value(&old)).unwrap())});
    let ledger=reservations.join("ledger");let gate=ledger.join("writer.lock");
    let part=|name:&str,bytes:u64,inodes:u64|json!({"store":name,"bytes":bytes,"inodes":inodes,"slots":{"events":1,"attempts":1,"exchanges":1}});
    if mediated {for store in &mut stores {store["allocation_owner"]=json!({"uid":uid,"gid":gid});}}
    let mut migration_parts=vec![part("candidate",256*1024*1024,8),part("archive",4*1024*1024,1),part("inspection",262144,2)];
    if broker_floor_domain {migration_parts.push(part("broker",262144,2));}
    let policy=json!({"schema":"climax.completion-capacity/1","host":pending["host"],"broker":broker.value(),
        "ledger":{"path":ledger,"identity":identity(&ledger),"mount":mount(&ledger),"protected":{"bytes":4096,"inodes":1}},"gate":{"path":gate,"identity":identity(&gate)},
        "stores":stores,"profiles":[{"name":"ordinary-fixture","route":"ordinary","image_growth_bytes":4096,"derivation_sha256":"b".repeat(64),"parts":[part("broker",65536,2),part("supervisor",65536,2)]},
            {"name":"migration-fixture","route":"migration","image_growth_bytes":0,"derivation_sha256":"b".repeat(64),"parts":migration_parts}],
        "qualification":{"source_sha256":"b".repeat(64),"release_sha256":reader["release_sha256"],"measurement_sha256":"c".repeat(64)},"max_owners":16});
    let policy_path=f.0.join("policy.json");file(&policy_path,&canonical(&policy).unwrap(),0,0,0o444);
    let job=json!({"policy":policy_path,"policy_sha256":hash(&canonical(&policy).unwrap()),"pending":pending,"migration":migration,"usage":usage,
        "manifest":manifest_path,"broker":broker.value(),"expected":hash(&codec::encode(&expected).unwrap()),
        "broker_floor_domain":broker_floor_domain});
    file(&f.0.join("job.json"),&canonical(&job).unwrap(),0,0,0o444);
    if mediated {
        let book=climax_ipc::completion_capacity::Book::open(&policy_path,&job["policy_sha256"].as_str().unwrap()).unwrap();
        book.begin(&pending,"ordinary-fixture",&usage).unwrap();
        for name in ["broker","supervisor"] {book.allocate_part(&pending,name).unwrap();}
        book.admit(&pending,&usage).unwrap();
        file(&host.join("receipts.json"),&canonical(&json!({"policy":book.policy_reference().unwrap(),
            "pending":hash(&canonical(&book.admission_receipt(&pending).unwrap()).unwrap()),"migration":null})).unwrap(),uid,gid,0o600);
    } else {assert!(child(&f.0,uid,gid,"reserve",&[]).status.success());}
    let receipts:Value=serde_json::from_slice(&fs::read(host.join("receipts.json")).unwrap()).unwrap();
    // Open the original policy, not a replacement ledger; preserve all existing
    // admission bytes while deriving the protected intent's owner references.
    let (eligibility_owners,max_completed_image)=if mediated {
        let book=climax_ipc::completion_capacity::Book::open(
            &policy_path,job["policy_sha256"].as_str().unwrap()).unwrap();
        let result=retained_owner_eligibility(&expected,&book);
        assert_eq!(result.0["operation-a"]["admission_sha256"],receipts["pending"]);
        result
    } else {
        // Preserve the old unprivileged primitive fixture. It is not the
        // shared-policy mediated coordinator and supplies no proof of it.
        (json!({"operation-a":{"original":pending,"admission_sha256":receipts["pending"]}}),
            codec::encode(&expected).unwrap().len() as u64+4096)
    };
    directory(Path::new("/etc/climax"),0,0,0o755);
    let installer=PathBuf::from(INSTALLER_LEASE_PATH);file(&installer,b"",0,0,0o600);
    let installer_lease=lease(&installer);let host_lease=lease(&host.join("run/launcher.lock"));
    let lifecycle=lease(&host.join("lifecycle/writer.lock"));let source_lease=lease(&source.join("writer.lock"));let candidate_lease=lease(&candidate.join("writer.lock"));
    let intent_path=f.0.join("intent.json");
    let guard=json!({"schema":GUARD_SCHEMA,"transaction_id":tx,"state":state,"intent":intent_path,"installer_lease":pin(&installer)});
    let guard_raw=canonical(&guard).unwrap();let guard_sha=hash(&guard_raw);
    let fence=json!({"schema":"climax.broker-migration-fence/1","transaction_id":tx,"intent":intent_path,"guard_sha256":guard_sha});
    file(&host.join("lifecycle/transition.json"),&canonical(&fence).unwrap(),uid,gid,0o600);
    let mut intent=json!({"schema":INTENT,"transaction_id":tx,"hostname":fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim(),"state":state,"owner":broker.value(),
        "source":source_binding, "archive":{"path":archive,"root":sealed_directory(&archive),"preparation_root":identity(&archive),"manifest_path":manifest_path,
            "original_root":sealed_directory(&archive.join("original")),"original_preparation_root":identity(&archive.join("original")),
            "prepared_files":archive_files.keys().map(|name|(name.clone(),identity(&archive.join(name)))).collect::<serde_json::Map<_,_>>()},
        "candidate":{"path":candidate,"root":pin(&candidate),"files":candidate_files},"retained_source":state.join(".broker-retained-original"),
        "reader":reader,"eligibility":{"schema":"climax.broker-migration-qualification/1","measurement_sha256":"c".repeat(64),
            "max_source_bytes":original_files.values().map(|r|r["identity"]["bytes"].as_u64().unwrap()).sum::<u64>(),
            "max_history_rows":proof["history"]["row_count"],"max_history_payload_bytes":proof["history"]["payload_bytes"],
            "max_current_image_bytes":codec::encode(&expected).unwrap().len(),"max_completed_image_bytes":max_completed_image,
            "owners":eligibility_owners},
        "capacity":{"policy":receipts["policy"],"original":migration,"admission_sha256":receipts["migration"]},"guard_sha256":guard_sha,
        "installer_lease":pin(&installer),"lifecycle":{"writer":pin(&host.join("lifecycle/writer.lock")),"parents":[dir_pin(&host),dir_pin(&host.join("lifecycle"))],
            "fence_sha256":hash(&canonical(&fence).unwrap())},"conversion":1});
    file(Path::new(ROOT_GUARD),&guard_raw,0,0,0o444);
    let leases=[(INSTALLER_DESCRIPTOR_ENV,&installer_lease),(climax_ipc::host_custody::DESCRIPTOR_ENV,&host_lease),
        (WRITER_DESCRIPTOR_ENV,&lifecycle),(SOURCE_DESCRIPTOR_ENV,&source_lease),(CANDIDATE_DESCRIPTOR_ENV,&candidate_lease)];
    let mut preflight=intent.clone();preflight["schema"]=json!(climax_ipc::migration::PREFLIGHT);
    preflight["capacity"].as_object_mut().unwrap().remove("admission_sha256");
    preflight["capacity"]["profile"]=json!("migration-fixture");
    file(&intent_path.with_extension("preflight.json"),&canonical(&preflight).unwrap(),0,0,0o444);
    assert!(!intent_path.exists());
    if mediated {
        let mut value=mediation_release.clone();
        value["schema"]=json!(climax_ipc::migration::MEDIATION_SCHEMA);
        value["transaction_id"]=intent["transaction_id"].clone();value["guard_sha256"]=intent["guard_sha256"].clone();
        value["intent"]=json!(intent_path);value["reader"]=reader.clone();
        file(&intent_path.with_extension("capacity.json"),&canonical(&value).unwrap(),0,0,0o444);
        assert!(child(&f.0,uid,gid,"mediation-refusals",&leases).status.success());
    }
    if native_protocol.is_some() {
        assert_eq!(image,parent.join("bin/climax-broker-service"));
        assert!(root_publication(&f.0,&leases,"native-source","").status.success());
        fs::remove_file(parent.join("access-parent-intent.json")).unwrap();
        fs::remove_file(ROOT_GUARD).unwrap();fs::remove_file(&installer).unwrap();fs::remove_dir("/etc/climax").unwrap();
        File::open("/etc").unwrap().sync_all().unwrap();
        return;
    }
    assert!(child(&f.0,uid,gid,"source-inspect",&leases).status.success());
    if !mediated {assert!(child(&f.0,uid,gid,"allocation-refusals",&leases).status.success());}
    let all_crash=std::env::var("CLIMAX_ROOT_IMPORT_CRASH").unwrap_or_default();
    if all_crash.starts_with("allocation_") {
        interrupted(child(&f.0,uid,gid,&format!("allocate-crash:{all_crash}"),&leases));
        if mediated {
            let book=climax_ipc::completion_capacity::Book::open(&policy_path,job["policy_sha256"].as_str().unwrap()).unwrap();
            assert_eq!(book.lookup(&pending).unwrap()["state"],"admitted");
            if let Ok(row)=book.lookup(&migration) {
                assert!(["intent","allocated","admitted"].contains(&row["state"].as_str().unwrap()));
            }
        } else {assert!(child(&f.0,uid,gid,"allocation-held",&[]).status.success());}
    }
    assert!(child(&f.0,uid,gid,"allocate",&leases).status.success());
    assert!(child(&f.0,uid,gid,"allocate",&leases).status.success(),"lost allocation acknowledgement reuses the original receipt");
    let allocated:Value=serde_json::from_slice(&fs::read(host.join("allocation-report.json")).unwrap()).unwrap();
    assert_eq!(allocated["source_history"],proof);assert_eq!(allocated["original"],migration);
    assert_eq!(allocated["policy"],receipts["policy"]);
    assert_eq!(allocated["admission_sha256"],hash(&canonical(&allocated["admission"]).unwrap()));
    intent["capacity"]["admission_sha256"]=allocated["admission_sha256"].clone();
    if all_crash.starts_with("admission_") {
        let result=root_publication(&f.0,&leases,"admission",&all_crash);
        if matches!(std::env::var("CLIMAX_ROOT_FAILURE_MODE").as_deref(),Ok("EIO"|"ENOSPC"|"EDQUOT")) {
            assert_eq!(result.status.code(),Some(87));
        } else {interrupted(result);}
    }
    assert!(root_publication(&f.0,&leases,"admission","").status.success());
    assert_eq!(fs::read(&intent_path).unwrap(),canonical(&intent).unwrap());
    assert!(child(&f.0,uid,gid,"allocation-closed",&leases).status.success());

    let archive_lease=lease(&archive.join("writer.lock"));
    let archive_leases=leases.iter().copied().chain([(ARCHIVE_DESCRIPTOR_ENV,&archive_lease)]).collect::<Vec<_>>();
    if all_crash.starts_with("archive_") {
        assert!(["archive_original_copy","archive_before_backup","archive_backup_complete","archive_profile_restored","archive_identity_complete","archive_durable"].contains(&all_crash.as_str()));
        interrupted(child(&f.0,uid,gid,&format!("archive-crash:{all_crash}"),&archive_leases));
        if mediated {
            let book=climax_ipc::completion_capacity::Book::open(&policy_path,job["policy_sha256"].as_str().unwrap()).unwrap();
            assert!(["consuming","recovery_held"].contains(&book.lookup(&migration).unwrap()["state"].as_str().unwrap()));
            assert_eq!(book.lookup(&pending).unwrap()["state"],"admitted");
        } else {assert!(child(&f.0,uid,gid,"pending",&[]).status.success());}
    }
    assert!(child(&f.0,uid,gid,"archive",&archive_leases).status.success());
    assert!(child(&f.0,uid,gid,"archive",&archive_leases).status.success(),"same original unsealed archive is verified without copying again");
    let draft_raw=fs::read(host.join("archive-draft.json")).unwrap();
    let manifest:Value=serde_json::from_slice(&draft_raw).unwrap();
    assert_eq!(canonical(&manifest).unwrap(),draft_raw);
    assert_eq!(manifest["schema"],ARCHIVE_MANIFEST);assert_eq!(manifest["source"],source_binding);assert_eq!(manifest["history"],proof);
    assert_eq!(manifest["files"].as_object().unwrap().len(),archive_files.len());
    for (name,record) in manifest["files"].as_object().unwrap() {
        let path=archive.join(name);assert_eq!(identity(&path),intent["archive"]["prepared_files"][name]);
        assert_eq!(hash(&fs::read(&path).unwrap()),record["sha256"]);
    }
    // Execute actual root installer publication; only fixture path ancestry is
    // substituted. The native report, fsyncs and root custody transitions are real.

    if all_crash.starts_with("seal_") {
        let result=root_publication(&f.0,&leases,"archive",&all_crash);
        if matches!(std::env::var("CLIMAX_ROOT_FAILURE_MODE").as_deref(),Ok("EIO"|"ENOSPC"|"EDQUOT")) {
            assert_eq!(result.status.code(),Some(87));
        } else {interrupted(result);}
    }
    assert!(root_publication(&f.0,&leases,"archive","").status.success());
    assert_eq!(fs::read(&manifest_path).unwrap(),canonical(&manifest).unwrap());
    for (name,record) in manifest["files"].as_object().unwrap() {assert_eq!(file_record(&archive.join(name)),*record);}
    drop(archive_leases);drop(archive_lease);
    let crash=if all_crash.starts_with("import_"){all_crash.clone()}else{String::new()};
    if !crash.is_empty() {
        assert!(["import_opened","import_activated","import_identity","import_head","import_committed","import_checkpointed","import_closed"].contains(&crash.as_str()));
        interrupted(child(&f.0,uid,gid,&format!("crash:{crash}"),&leases));
        if mediated {
            let book=climax_ipc::completion_capacity::Book::open(&policy_path,job["policy_sha256"].as_str().unwrap()).unwrap();
            assert!(["consuming","recovery_held"].contains(&book.lookup(&migration).unwrap()["state"].as_str().unwrap()));
            assert_eq!(book.lookup(&pending).unwrap()["state"],"admitted");
        } else {assert!(child(&f.0,uid,gid,"pending",&[]).status.success());}
    }
    assert!(child(&f.0,uid,gid,"import",&leases).status.success());
    assert!(child(&f.0,uid,gid,"import",&leases).status.success(),"exact original M3 retry must be read-only");
    let report:Value=serde_json::from_slice(&fs::read(host.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["old_floor"],floor_value(&old));assert_eq!(report["target"]["floor"]["revision"],old.revision);
    assert_ne!(report["target"]["floor"]["digest"],old.digest);
    assert_eq!(report["target"]["path"],source.to_str().unwrap());
    assert_eq!(report["target"]["root"],identity(&candidate));
    for (n,record) in original_files {assert_eq!(file_record(&source.join(n)),record);}
    // Root keeps all original OFDs after child closes; unrelated descriptions
    // remain excluded, including when the child returned a successful report.
    for p in [&installer,&host.join("run/launcher.lock"),&host.join("lifecycle/writer.lock"),&source.join("writer.lock"),&candidate.join("writer.lock")] {
        assert!(File::open(p).unwrap().try_lock().is_err());
    }
    // Actual root publication binds the native equivalence report, protected
    // archive/floor and held candidate inodes before native M4/M5 can proceed.
    if all_crash.starts_with("bridge_") {
        let result=root_publication(&f.0,&leases,"bridge",&all_crash);
        if matches!(std::env::var("CLIMAX_ROOT_FAILURE_MODE").as_deref(),Ok("EIO"|"ENOSPC"|"EDQUOT")) {
            assert_eq!(result.status.code(),Some(87));
        } else {interrupted(result);}
    }
    assert!(root_publication(&f.0,&leases,"bridge","").status.success());
    let bridge_path=f.0.join("intent.bridge.json");
    assert_eq!(fs::read(&bridge_path).unwrap(),canonical(&report).unwrap());
    let bridge=ProtectedBridge::open(&bridge_path,&hash(&canonical(&report).unwrap())).unwrap();
    file(&host.join("bridge-reference.json"),&canonical(&bridge.reference()).unwrap(),uid,gid,0o600);
    assert!(child(&f.0,uid,gid,"verify",&leases).status.success());
    assert!(child(&f.0,uid,gid,"paths-conflict",&leases).status.success());
    if all_crash.starts_with("paths_") {
        interrupted(child(&f.0,uid,gid,&format!("paths-crash:{all_crash}"),&leases));
        if mediated {
            let book=climax_ipc::completion_capacity::Book::open(&policy_path,job["policy_sha256"].as_str().unwrap()).unwrap();
            assert!(["consuming","recovery_held"].contains(&book.lookup(&migration).unwrap()["state"].as_str().unwrap()));
            assert_eq!(book.lookup(&pending).unwrap()["state"],"admitted");
        } else {assert!(child(&f.0,uid,gid,"pending",&[]).status.success());}
    }
    let call_failure=std::env::var("CLIMAX_ROOT_CALL_FAILURE").unwrap_or_default();
    if !call_failure.is_empty() {
        assert!(all_crash.is_empty(),"post-operation and call-failure selectors cannot mix");
        assert!(super::super::migration_io_fault::SITES.contains(&call_failure.as_str()));
    }
    let evidence=if call_failure.is_empty(){None}else{
        let path=PathBuf::from(std::env::var_os("CLIMAX_ROOT_CALL_EVIDENCE").expect("explicit external evidence required"));
        Some(super::super::migration_io_fault::Evidence::open(&path,&parent).unwrap())
    };
    let mut hit_sha:Option<String>=None;
    let context=if evidence.is_some() {
        let exe=std::env::current_exe().unwrap();
        let held=climax_helper::workload::protected_path(&exe,0,false,false).unwrap();
        let n=usize::try_from(held.metadata().unwrap().len()).unwrap();assert!(n<=134_217_728);
        let mut bytes=vec![0;n];std::os::unix::fs::FileExt::read_exact_at(&held,&mut bytes,0).unwrap();
        json!({"driver_sha256":hash(&bytes),"source_package_provenance":"runner-attested",
            "transaction":tx,"site":call_failure,"errno":std::env::var("CLIMAX_ROOT_CALL_ERRNO").unwrap(),
            "source_binding_sha256":hash(&canonical(&source_binding).unwrap()),
            "source_root":source_binding["root"],"candidate_root":intent["candidate"]["root"],
            "source_floor_sha256":hash(&canonical(&floor_value(&old)).unwrap()),
            "original_revision":expected.revision(),"original_operations":expected.operations().len(),
            "report_sha256":hash(&canonical(&report).unwrap())})
    }else{Value::Null};
    let export_hit=|| {
        let hit=super::super::migration_io_fault::verify_hit(&f.0,&call_failure,
            &std::env::var("CLIMAX_ROOT_CALL_ERRNO").unwrap()).unwrap();
        evidence.as_ref().unwrap().save("hit",&json!({"schema":"climax.migration-call-evidence/1",
            "outcome":"hit_observed/recovery_pending","simulated_pre_call_failure":true,
            "context":context,"validated_hit":hit,"prestate_assertions_passed":true})).unwrap()
    };
    let root_identity=|v:&Value| {let mut v=v.clone();v.as_object_mut().unwrap().remove("links");v.as_object_mut().unwrap().remove("bytes");v};
    if call_failure.starts_with("paths_") {
        let failed=child(&f.0,uid,gid,&format!("paths-call:{call_failure}"),&leases);
        assert_eq!(failed.status.code(),Some(101));
        super::super::migration_io_fault::verify_hit(&f.0,&call_failure,&std::env::var("CLIMAX_ROOT_CALL_ERRNO").unwrap()).unwrap();
        let retained=state.join(".broker-retained-original");
        if call_failure=="paths_retention_rename" {
            assert_eq!(identity(&source),root_identity(&source_binding["root"]));
            assert!(!retained.exists());assert_eq!(identity(&candidate),root_identity(&intent["candidate"]["root"]));
        } else {
            assert_eq!(identity(&retained),root_identity(&source_binding["root"]));
            if call_failure=="paths_candidate_sync" {assert!(!candidate.exists());assert_eq!(identity(&source),root_identity(&intent["candidate"]["root"]));}
            else {assert!(!source.exists());assert_eq!(identity(&candidate),root_identity(&intent["candidate"]["root"]));}
        }
        assert_eq!(fs::read(state.join("broker-floor.json")).unwrap(),canonical(&floor_value(&old)).unwrap());
        hit_sha=Some(export_hit());
        fs::remove_file(host.join("call-failure-arm")).unwrap();
    }
    assert!(child(&f.0,uid,gid,"paths",&leases).status.success());
    assert!(child(&f.0,uid,gid,"paths",&leases).status.success(),"same M4 retry preserves original paths and credit");
    assert!(child(&f.0,uid,gid,"verify",&leases).status.success());
    if all_crash.starts_with("selection_") {
        interrupted(child(&f.0,uid,gid,&format!("selection-crash:{all_crash}"),&leases));
        if mediated {
            let book=climax_ipc::completion_capacity::Book::open(&policy_path,job["policy_sha256"].as_str().unwrap()).unwrap();
            assert!(["consuming","recovery_held"].contains(&book.lookup(&migration).unwrap()["state"].as_str().unwrap()));
            assert_eq!(book.lookup(&pending).unwrap()["state"],"admitted");
        } else {assert!(child(&f.0,uid,gid,"pending",&[]).status.success());}
    }
    if call_failure.starts_with("selection_") {
        let failed=child(&f.0,uid,gid,&format!("selection-call:{call_failure}"),&leases);
        assert_eq!(failed.status.code(),Some(101));
        super::super::migration_io_fault::verify_hit(&f.0,&call_failure,&std::env::var("CLIMAX_ROOT_CALL_ERRNO").unwrap()).unwrap();
        let marker=call_failure.starts_with("selection_marker_");
        let path=if marker {source.join("MIGRATION")}else{state.join("broker-floor.json")};
        let value=if marker {json!({"schema":super::super::migration_binding::SELECTION,"bridge":bridge.reference()})}
            else {let mut v=report["target"]["floor"].clone();v["schema"]=json!("climax.broker-floor/2");
                v["format"]=json!("climax.broker-store/2");v["migration"]=bridge.reference();v};
        let raw=canonical(&value).unwrap();let pending=path.with_extension("pending");
        if call_failure.ends_with("prefix_write") {
            assert_eq!(fs::read(&pending).unwrap(),b"");
        } else if call_failure.ends_with("remainder_write") {
            assert_eq!(fs::read(&pending).unwrap(),raw[..raw.len()/2]);
        } else if call_failure.ends_with("_rename") || call_failure.ends_with("_file_sync") && !call_failure.contains("_selected_") {
            assert_eq!(fs::read(&pending).unwrap(),raw);
        } else {
            assert!(!pending.exists());assert_eq!(fs::read(&path).unwrap(),raw);
        }
        if pending.exists() {
            if marker {assert!(!path.exists());}
            else {assert_eq!(fs::read(&path).unwrap(),canonical(&floor_value(&old)).unwrap());}
        }
        assert_eq!(identity(&state.join(".broker-retained-original")),root_identity(&source_binding["root"]));
        assert_eq!(identity(&source),root_identity(&intent["candidate"]["root"]));
        hit_sha=Some(export_hit());
        fs::remove_file(host.join("call-failure-arm")).unwrap();
    }
    assert!(child(&f.0,uid,gid,"select",&leases).status.success());
    assert!(child(&f.0,uid,gid,"select",&leases).status.success(),"exact M5 retry must not rewrite selected bytes");
    assert!(child(&f.0,uid,gid,"verify-selected",&leases).status.success());
    assert!(child(&f.0,uid,gid,"inspect-selected",&leases).status.success());

    // Root-authorized completion inspection follows the existing activation
    // record shapes across restart. These are owned protocol fixtures only;
    // this does not execute the full installer or authorize this pending owner.
    let mut intent_identity=pin(&intent_path);
    intent_identity.as_object_mut().unwrap().remove("bytes");
    let request=json!({"schema":"climax.activation-request/1","transaction_id":tx,
        "expected_binding":"e".repeat(64),"expected_activation":"f".repeat(64),
        "candidate":reader["release_sha256"],"fallback":null,"current":reader["release_sha256"],
        "mode":"active","retained":[reader["release_sha256"]],"enabled_writes":{"broker":["broker.checkpoint/1","broker.migrated-history/1"]},
        "required_recovery":{"broker":["original-owner-status/1"]},"authority":null,
        "qualification":{"path":f.0.join("qualification.json"),"sha256":"c".repeat(64)}});
    let activation=json!({"schema":"climax.broker-migration-activation/1",
        "intent":{"custody":"climax.root-custody-record/1","path":intent_path,
            "sha256":hash(&canonical(&intent).unwrap()),"identity":intent_identity},
        "bridge":bridge.reference(),"original_fence":file_record(&host.join("lifecycle/transition.json")),"request":request});
    file(&intent_path.with_extension("activation.json"),&canonical(&activation).unwrap(),0,0,0o444);
    file(&f.0.join("migration_adapter.py"),include_bytes!("../../../../tools/climax/production/broker_migration_activation.py"),0,0,0o444);
    file(&f.0.join("adapter_fixture.py"),include_bytes!("../../../../tools/climax/production/test_broker_migration_activation_root.py"),0,0,0o444);
    assert!(child(&f.0,uid,gid,"python-adapter",&leases).status.success());
    assert!(child(&f.0,uid,gid,"inspect-activation",&leases).status.success());
    if let Some(e)=&evidence {
        e.save("recovery",&json!({"schema":"climax.migration-call-evidence/1",
            "outcome":"same_original_recovery_passed","simulated_pre_call_failure":true,
            "context":context,"hit_sha256":hit_sha.as_ref().unwrap(),
            "selected_root":pin(&source),"retained_original_root":pin(&state.join(".broker-retained-original")),
            "selected_floor":file_record(&state.join("broker-floor.json")),
            "selected_marker":file_record(&source.join("MIGRATION")),
            "bridge":bridge.reference(),"history_and_same_original_assertions_passed":true})).unwrap();
    }

    fs::remove_file(parent.join("access-parent-intent.json")).unwrap();
    fs::remove_file(ROOT_GUARD).unwrap();fs::remove_file(&installer).unwrap();fs::remove_dir("/etc/climax").unwrap();
    File::open("/etc").unwrap().sync_all().unwrap();
    if mediated {
        fs::remove_file(parent.join("manifest.json")).unwrap();
        println!("MIGRATION_ROOT_BOOK M1_M5_mediated=true complete_original_history_preserved=true allocation_quota_owner=native immutable_original_receipts=true installed_stores_untouched=true");
    }
    println!("ROOT_NATIVE_M3 real_root_policy=true inherited_leases=5 original_revision={} original_operations={} retry_claims={} original_migration_transactions=1 exact_readonly_retry=1 source_unchanged=true qualification=bounded_fixture_only M1_native_allocation=true M2_native_preparation=true M4_M5_primitive_checks=true M0_M6_controller_exercised=false crash_stage={all_crash}",
        expected.revision(),expected.operations().len(),expected.claims.len());
}

#[test]
#[ignore="child of the explicit private-mount root/native fixture only"]
fn native_import_child() {
    assert!(!rustix::process::geteuid().is_root());
    let root=PathBuf::from(std::env::var_os("CLIMAX_MIGRATION_TEST_ROOT").unwrap());
    let job:Value=serde_json::from_slice(&fs::read(root.join("job.json")).unwrap()).unwrap();
    let action=std::env::var("CLIMAX_MIGRATION_TEST_ACTION").unwrap();let host=root.join("host");
    if action=="reserve" {
        let book=climax_ipc::completion_capacity::Book::open(Path::new(job["policy"].as_str().unwrap()),job["policy_sha256"].as_str().unwrap()).unwrap();
        for (binding,profile,parts) in [(&job["pending"],"ordinary-fixture",vec!["broker","supervisor"])] {
            book.begin(binding,profile,&job["usage"]).unwrap();for p in parts{book.allocate_part(binding,p).unwrap();}
            book.admit(binding,&job["usage"]).unwrap();
        }
        let receipts=json!({"policy":book.policy_reference().unwrap(),"pending":hash(&canonical(&book.admission_receipt(&job["pending"]).unwrap()).unwrap()),
            "migration":null});
        climax_ipc::production::save(&host.join("receipts.json"),&receipts,true).unwrap();

    } else if action=="mediation-refusals" {
        assert!(climax_ipc::completion_capacity::Book::open(Path::new(job["policy"].as_str().unwrap()),job["policy_sha256"].as_str().unwrap()).is_err());
        let admission=MigrationAdmission::open_allocation(&root.join("intent.json"),&job["broker"]).unwrap();
        assert!(MigrationAdmission::open_mediated(&root.join("intent.json"),&job["broker"],"allocation",&std::env::current_exe().unwrap()).is_err());
        let book=climax_helper::capacity::MigrationBook::open(&admission).unwrap();
        let original=book.lookup(&job["pending"]).unwrap();
        assert_eq!(original["state"],"admitted");
        let mut other=job["migration"].clone();other["operation_id"]=json!("foreign-original");
        assert!(book.begin(&other,"migration-fixture",&job["usage"]).is_err());
        assert!(book.write_bound(&job["migration"],"candidate",1,1,Some(&"a".repeat(64)),||Ok(())).is_err());
        assert_eq!(book.lookup(&job["pending"]).unwrap(),original);
        assert!(book.lookup(&other).is_err());
        drop(book);
        let book=climax_helper::capacity::MigrationBook::open(&admission).unwrap();
        assert_eq!(book.lookup(&job["pending"]).unwrap(),original);
        println!("MIGRATION_ROOT_BOOK native_private_ledger_refused=true saved_uid_spoof_refused=true foreign_original_refused=true allocation_cannot_write=true");
    } else if action=="source-inspect" {
        let admission=MigrationAdmission::open_allocation(&root.join("intent.json"),&job["broker"]).unwrap();
        let mut directories=vec![admission.source().to_path_buf(),host.join("ledger"),
            host.join("candidate-reserve"),host.join("archive-reserve"),host.join("inspection-reserve")];
        if root.join("intent.capacity.json").exists() {directories.truncate(1);}
        let inventory=||directories.iter().map(|directory| {
            let rows=fs::read_dir(directory).unwrap().map(|e|{let p=e.unwrap().path();(p.clone(),file_record(&p))})
                .collect::<std::collections::BTreeMap<_,_>>();
            (directory.clone(),rows)
        }).collect::<std::collections::BTreeMap<_,_>>();
        let before=inventory();
        let report=SqliteStore::inspect_migration_source(&admission).unwrap();
        assert_eq!(report["schema"],"climax.broker-migration-source-inspection/1");
        assert_eq!(report["source"],admission.value()["source"]);
        assert_eq!(report["source_history"]["old_independent_floor"],admission.value()["source"]["floor"]);
        assert_eq!(report["completion_obligations"],json!(["operation-a"]));
        assert_eq!(report["activation_quiescent"],false);
        assert_eq!(report["safe_to_convert"],false);
        assert_eq!(SqliteStore::inspect_migration_source(&admission).unwrap(),report);
        assert_eq!(inventory(),before,"source-only observation must not allocate or change evidence");
        println!("M1_SOURCE_OBSERVATION authenticated_history=true pending_original_refuses_conversion=true no_allocation=true source_unchanged=true");
    } else if action=="allocation-refusals" {
        let admission=MigrationAdmission::open_allocation(&root.join("intent.json"),&job["broker"]).unwrap();
        let sidecar=admission.candidate().join("broker.sqlite3-wal");
        file(&sidecar,b"",rustix::process::geteuid().as_raw(),rustix::process::getegid().as_raw(),0o600);
        assert_eq!(SqliteStore::reserve_migration_capacity(&admission).unwrap_err(),"migration_candidate_not_empty");
        fs::remove_file(&sidecar).unwrap();
        let original=admission.archive().join("original");let held=host.join("held-original-directory");
        fs::rename(&original,&held).unwrap();fs::DirBuilder::new().mode(0o700).create(&original).unwrap();
        assert_eq!(SqliteStore::reserve_migration_capacity(&admission).unwrap_err(),"migration_archive_preparation_changed");
        fs::remove_dir(&original).unwrap();fs::rename(&held,&original).unwrap();
        let extra=admission.archive().join("unexpected");
        file(&extra,b"retained fixture evidence",rustix::process::geteuid().as_raw(),rustix::process::getegid().as_raw(),0o600);
        assert_eq!(SqliteStore::reserve_migration_capacity(&admission).unwrap_err(),"migration_archive_preparation_changed");
        assert_eq!(fs::read(&extra).unwrap(),b"retained fixture evidence");fs::remove_file(&extra).unwrap();
        let floor=host.join("state/broker-floor.json");let held=host.join("held-independent-floor");
        let raw=fs::read(&floor).unwrap();fs::rename(&floor,&held).unwrap();
        file(&floor,&raw,rustix::process::geteuid().as_raw(),rustix::process::getegid().as_raw(),0o600);
        assert_eq!(SqliteStore::reserve_migration_capacity(&admission).unwrap_err(),"migration_source_changed");
        fs::remove_file(&floor).unwrap();fs::rename(&held,&floor).unwrap();
        admission.check_legacy_source().unwrap();
        assert_eq!(fs::read_dir(host.join("ledger")).unwrap().count(),2,"only the original pending owner and gate exist");
        for name in ["candidate-reserve","archive-reserve","inspection-reserve"] {
            assert_eq!(fs::read_dir(host.join(name)).unwrap().count(),0,"no rejected input allocates a migration extent");
        }
        println!("M1_PREFLIGHT_REFUSALS cases=4 no_new_credit=true original_floor_inode_preserved=true");
    } else if action=="allocation-held" {
        let book=climax_ipc::completion_capacity::Book::open(Path::new(job["policy"].as_str().unwrap()),job["policy_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(book.lookup(&job["pending"]).unwrap()["state"],"admitted");
        if let Ok(row)=book.lookup(&job["migration"]) {
            assert!(["intent","allocated","admitted"].contains(&row["state"].as_str().unwrap()));
            assert!(row["transfer"].is_null());
        }
        assert!(!root.join("intent.json").exists());
        assert!(Path::new(ROOT_GUARD).is_file());
        assert!(climax_ipc::migration::require_unfenced(&host.join("state")).is_err());
    } else if action=="allocate" || action.starts_with("allocate-crash:") {
        let admission=MigrationAdmission::open_allocation(&root.join("intent.json"),&job["broker"]).unwrap();
        assert_eq!(admission.check_for_write().unwrap_err(),"migration_read_only_admission");
        assert_eq!(admission.capacity().err().unwrap(),"migration_allocation_only");
        assert!(SqliteStore::prepare_migration_archive(&admission).is_err());
        if action.starts_with("allocate-crash:"){fs::write(host.join("import-arm"),b"armed").unwrap();}
        let report=SqliteStore::reserve_migration_capacity(&admission).unwrap();
        let path=host.join("allocation-report.json");
        if path.exists(){assert_eq!(climax_ipc::production::load(&path).unwrap(),report);}
        else{climax_ipc::production::save(&path,&report,true).unwrap();}
        let mut receipts=climax_ipc::production::load(&host.join("receipts.json")).unwrap();
        receipts["migration"]=report["admission_sha256"].clone();
        climax_ipc::production::save(&host.join("receipts.json"),&receipts,false).unwrap();
    } else if action=="allocation-closed" {
        assert_eq!(MigrationAdmission::open_allocation(&root.join("intent.json"),&job["broker"]).unwrap_err(),
            "migration_final_intent_already_published");
    } else if action=="archive" || action.starts_with("archive-crash:") {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        if action.starts_with("archive-crash:"){fs::write(host.join("import-arm"),b"armed").unwrap();}
        let report=SqliteStore::prepare_migration_archive(&admission).unwrap();
        let path=host.join("archive-draft.json");
        if path.exists(){assert_eq!(climax_ipc::production::load(&path).unwrap(),report);}
        else{climax_ipc::production::save(&path,&report,true).unwrap();}
    } else if action=="pending" {
        let book=climax_ipc::completion_capacity::Book::open(Path::new(job["policy"].as_str().unwrap()),job["policy_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(book.lookup(&job["migration"]).unwrap()["state"],"consuming");
        let mut other=job["migration"].clone();other["operation_id"]=json!("new-migration-refused");
        assert!(book.begin(&other,"migration-fixture",&job["usage"]).is_err());
        let receipts=climax_ipc::production::load(&host.join("receipts.json")).unwrap();
        assert_eq!(hash(&canonical(&book.admission_receipt(&job["migration"]).unwrap()).unwrap()),receipts["migration"]);
        assert_eq!(book.lookup(&job["pending"]).unwrap()["state"],"admitted");
    } else if action=="paths-conflict" {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        let reference=climax_ipc::production::load(&host.join("bridge-reference.json")).unwrap();
        let bridge=ProtectedBridge::open(Path::new(reference["path"].as_str().unwrap()),reference["sha256"].as_str().unwrap()).unwrap();
        let original={
            let book=super::super::migration_capacity::MigrationBook::open(&admission,false).unwrap();book.lookup(&job["migration"]).unwrap()
        };
        let path=admission.retained_source();
        let raw=b"owned unrelated fixture; publication may not replace this";
        file(path,raw,rustix::process::geteuid().as_raw(),rustix::process::getegid().as_raw(),0o600);
        assert_eq!(SqliteStore::publish_migration_paths(&admission,bridge).unwrap_err(),"migration_path_publication_conflict");
        assert_eq!(fs::read(path).unwrap(),raw);
        let book=super::super::migration_capacity::MigrationBook::open(&admission,false).unwrap();assert_eq!(book.lookup(&job["migration"]).unwrap(),original);
        assert_eq!(admission.source_location().unwrap(),admission.source());
        drop(book);fs::remove_file(path).unwrap();File::open(admission.state()).unwrap().sync_all().unwrap();
    } else if action=="paths" || action.starts_with("paths-crash:") || action.starts_with("paths-call:") {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        let reference=climax_ipc::production::load(&host.join("bridge-reference.json")).unwrap();
        let bridge=ProtectedBridge::open(Path::new(reference["path"].as_str().unwrap()),reference["sha256"].as_str().unwrap()).unwrap();
        if action.starts_with("paths-crash:"){fs::write(host.join("import-arm"),b"armed").unwrap();}
        if let Some(site)=action.strip_prefix("paths-call:") {
            let path=super::super::migration_io_fault::target(&root,site).unwrap();
            super::super::migration_io_fault::arm(&root,site,&path,&std::env::var("CLIMAX_MIGRATION_CALL_ERRNO").unwrap()).unwrap();
        }
        let report=SqliteStore::publish_migration_paths(&admission,bridge).unwrap();
        assert_eq!(report["phase"],"M4");assert_eq!(report["floor_selected"],false);
        assert_eq!(report["activation_complete"],false);
        assert!(crate::production::Durable::open(&host.join("state"),&Record::from_value(job["broker"].clone(),"component").unwrap(),false).is_err());
    } else if action=="select" || action.starts_with("selection-crash:") || action.starts_with("selection-call:") {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        let reference=climax_ipc::production::load(&host.join("bridge-reference.json")).unwrap();
        let bridge=ProtectedBridge::open(Path::new(reference["path"].as_str().unwrap()),reference["sha256"].as_str().unwrap()).unwrap();
        if action.starts_with("selection-crash:"){fs::write(host.join("import-arm"),b"armed").unwrap();}
        if let Some(site)=action.strip_prefix("selection-call:") {
            let path=super::super::migration_io_fault::target(&root,site).unwrap();
            super::super::migration_io_fault::arm(&root,site,&path,&std::env::var("CLIMAX_MIGRATION_CALL_ERRNO").unwrap()).unwrap();
        }
        let report=SqliteStore::select_migration_candidate(&admission,bridge).unwrap();
        assert_eq!(report["phase"],"M5");assert_eq!(report["activation_complete"],false);
        assert!(crate::production::Durable::open(&host.join("state"),&Record::from_value(job["broker"].clone(),"component").unwrap(),false).is_err());

    } else if action=="inspect-selected" {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        let reference=climax_ipc::production::load(&host.join("bridge-reference.json")).unwrap();
        let bridge=||ProtectedBridge::open(Path::new(reference["path"].as_str().unwrap()),reference["sha256"].as_str().unwrap()).unwrap();
        let paths=||{
            let mut p=fs::read_dir(admission.source()).unwrap().map(|e|e.unwrap().path()).collect::<Vec<_>>();
            p.push(admission.state().join("broker-floor.json"));p.sort();p
        };
        let before=paths().into_iter().map(|p|(p.clone(),file_record(&p))).collect::<Vec<_>>();
        let inspection=SqliteStore::inspect_migration_selected(&admission,bridge()).unwrap();
        assert_eq!(inspection.report()["proof"]["quiescent"],false,"the original issued operation is unfinished");
        assert_eq!(inspection.report()["proof"]["operations"],1);
        assert_eq!(inspection.report()["proof"]["claims"],2,"one local and one retained foreign retry claim");
        assert_eq!(inspection.report()["proof"]["pi_floor"],Value::Null);
        assert_eq!(inspection.report()["migration"]["activation_complete"],false);
        assert_eq!(inspection.report()["floor"],climax_ipc::production::load(&admission.state().join("broker-floor.json")).unwrap());
        inspection.check().unwrap();inspection.check().unwrap();
        assert_eq!(paths(),before.iter().map(|(p,_)|p.clone()).collect::<Vec<_>>());
        for (p,record) in &before {assert_eq!(file_record(p),*record);}
        let changed=admission.source().join("inspection-fixture-unexpected");
        fs::write(&changed,b"owned fixture").unwrap();
        assert!(inspection.check().is_err(),"added files invalidate a held inspection");
        fs::remove_file(changed).unwrap();drop(inspection);
        let inspection=SqliteStore::inspect_migration_selected(&admission,bridge()).unwrap();
        let path=admission.source().join("broker.sqlite3");let original=fs::read(&path).unwrap();
        use std::os::unix::fs::FileExt;
        let writer=OpenOptions::new().write(true).open(&path).unwrap();
        writer.write_all_at(&99u32.to_be_bytes(),60).unwrap();writer.sync_all().unwrap();
        assert!(inspection.check().is_err(),"a changed actual selected DB invalidates the snapshot");
        assert!(SqliteStore::inspect_migration_selected(&admission,bridge()).is_err(),"bridge image cannot replace actual SQL replay");
        writer.write_all_at(&original,0).unwrap();writer.sync_all().unwrap();drop(writer);drop(inspection);
        let inspection=SqliteStore::inspect_migration_selected(&admission,bridge()).unwrap();
        assert_eq!(inspection.report()["proof"]["quiescent"],false);inspection.check().unwrap();
        for (p,record) in &before {assert_eq!(file_record(p),*record);}
        assert!(crate::production::Durable::open(&host.join("state"),&Record::from_value(job["broker"].clone(),"component").unwrap(),false).is_err(),
            "read-only proof cannot remove activation fencing");

    } else if action=="inspect-activation" {
        let admission=MigrationAdmission::open_inspection(&root.join("intent.json"),&job["broker"]).unwrap();
        let reference=climax_ipc::production::load(&host.join("bridge-reference.json")).unwrap();
        let bridge=||ProtectedBridge::open(Path::new(reference["path"].as_str().unwrap()),reference["sha256"].as_str().unwrap()).unwrap();
        let inspection=SqliteStore::inspect_migration_selected(&admission,bridge()).unwrap();
        assert_eq!(admission.check_for_write().unwrap_err(),"migration_read_only_admission");
        assert_eq!(SqliteStore::select_migration_candidate(&admission,bridge()).unwrap_err(),"migration_read_only_admission");
        assert_eq!(SqliteStore::publish_migration_paths(&admission,bridge()).unwrap_err(),"migration_read_only_admission");
        assert_eq!(inspection.report()["proof"]["quiescent"],false);
        let sealed:Value=serde_json::from_slice(&fs::read(root.join("intent.activation.json")).unwrap()).unwrap();
        let request=&sealed["request"];
        let active=json!({"schema":"climax.production-activation/1","root":host,"epoch":2,
            "transaction_id":request["transaction_id"],"current":request["current"],"candidate":request["candidate"],
            "fallback":request["fallback"],"mode":request["mode"]});
        let digest=hash(&canonical(&active).unwrap());
        let installed=json!({"schema":"climax.installation/3","release":request["current"],
            "durable_release":request["current"],"activation_epoch":2,"activation_digest":digest});
        let transition=json!({"schema":"climax.activation-transition/1","request":request,
            "old":{},"new":installed,"previous":{},"activation":active,"inputs":{},"proofs":{}});
        let path=host.join("lifecycle/transition.json");
        let mut foreign=transition.clone();foreign["request"]["transaction_id"]=json!("not-the-original");
        climax_ipc::production::save(&path,&foreign,false).unwrap();
        assert!(inspection.check().is_err(),"a different activation transaction cannot borrow the fence");
        climax_ipc::production::save(&path,&transition,false).unwrap();inspection.check().unwrap();
        assert!(MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).is_err(),"mutable M1-M5 stays strict");
        {
            let reopened=MigrationAdmission::open_inspection(&root.join("intent.json"),&job["broker"]).unwrap();
            let held=SqliteStore::inspect_migration_selected(&reopened,bridge()).unwrap();
            assert_eq!(held.report()["proof"]["quiescent"],false);held.check().unwrap();
        }
        fs::remove_file(&path).unwrap();File::open(path.parent().unwrap()).unwrap().sync_all().unwrap();
        assert!(inspection.check().is_err(),"missing transition is never itself a completion proof");
        for (relative,value) in [("lifecycle/activation.json",active),("installation.json",installed.clone()),
            ("lifecycle/floor.json",json!({"schema":"climax.activation-floor/1","epoch":2,"activation_digest":digest}))] {
            climax_ipc::production::save(&host.join(relative),&value,true).unwrap();
        }
        let transactions=host.join("lifecycle/transactions");
        fs::DirBuilder::new().mode(0o700).create(&transactions).unwrap();
        let receipt=json!({"request":request,"result":{"schema":"climax.activation-result/1",
            "transaction_id":request["transaction_id"],"epoch":2,"activation_digest":digest,
            "release":request["current"],"mode":request["mode"],"durable_release":installed["durable_release"]}});
        let receipt_path=transactions.join(format!("{}.json",request["transaction_id"].as_str().unwrap()));
        climax_ipc::production::save(&receipt_path,&receipt,true).unwrap();inspection.check().unwrap();
        let mut other=receipt.clone();other["result"]["activation_digest"]=json!("0".repeat(64));
        climax_ipc::production::save(&receipt_path,&other,false).unwrap();
        assert!(inspection.check().is_err(),"a receipt must match the actual activation, installation and floor");
        climax_ipc::production::save(&receipt_path,&receipt,false).unwrap();inspection.check().unwrap();
        let reopened=MigrationAdmission::open_inspection(&root.join("intent.json"),&job["broker"]).unwrap();
        let held=SqliteStore::inspect_migration_selected(&reopened,bridge()).unwrap();
        assert_eq!(held.report()["proof"]["quiescent"],false);held.check().unwrap();
        assert_eq!(reopened.check_for_write().unwrap_err(),"migration_read_only_admission");
        assert!(crate::production::Durable::open(&host.join("state"),&Record::from_value(job["broker"].clone(),"component").unwrap(),false).is_err());
    } else if ["verify","gap","verify-selected"].contains(&action.as_str()) {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        let manifest=||ProtectedArchiveManifest::open(Path::new(job["manifest"].as_str().unwrap()),&hash(&fs::read(Path::new(job["manifest"].as_str().unwrap())).unwrap())).unwrap();
        let broker=Record::from_value(job["broker"].clone(),"component").unwrap();
        assert!(crate::production::Durable::open(&host.join("state"),&broker,false).is_err(),"ordinary startup remains fenced");
        if action=="gap" {
            assert!(SqliteStore::verify_migration_candidate(&admission,manifest()).is_err());
            assert!(SqliteStore::import_migration_candidate(&admission,manifest()).is_err());
            return;
        }
        let report=SqliteStore::verify_migration_candidate(&admission,manifest()).unwrap();
        assert_eq!(climax_ipc::production::load(&host.join("report.json")).unwrap(),report);
        if admission.candidate_location().unwrap()==admission.source() {
            assert!(SqliteStore::import_migration_candidate(&admission,manifest()).is_err(),"selected target is forward-only");
            let book=super::super::migration_capacity::MigrationBook::open(&admission,false).unwrap();
            let original_data=admission.source_location().unwrap();
            assert_ne!(original_data,admission.source());
            let mut original_pin=admission.value()["source"]["root"].clone();
            original_pin.as_object_mut().unwrap().remove("links");
            original_pin.as_object_mut().unwrap().remove("bytes");
            assert!(original_store_matches(&original_data,&original_pin));
            assert!(!original_store_matches(admission.source(),&original_pin),"candidate cannot satisfy original broker identity");
            book.verify_native_store(&job["pending"],"broker",&original_data,broker.value()).unwrap();
            let receipts=climax_ipc::production::load(&host.join("receipts.json")).unwrap();
            assert_eq!(hash(&canonical(&book.admission_receipt(&job["pending"]).unwrap()).unwrap()),receipts["pending"]);
        }
        if action=="verify-selected" {
            let selected=climax_ipc::production::load(&host.join("state/broker-floor.json")).unwrap();
            let binding=migration_binding::Selection::open(&host.join("state"),&broker,&selected).unwrap().unwrap();binding.check().unwrap();
            assert_eq!(binding.reference(),selected["migration"]);
        }
    } else if action=="import" || action.starts_with("crash:") {
        let admission=MigrationAdmission::open(&root.join("intent.json"),&job["broker"]).unwrap();
        let manifest=ProtectedArchiveManifest::open(Path::new(job["manifest"].as_str().unwrap()),&hash(&fs::read(Path::new(job["manifest"].as_str().unwrap())).unwrap())).unwrap();
        if action.starts_with("crash:") {fs::write(host.join("import-arm"),b"armed").unwrap();}
        let report=SqliteStore::import_migration_candidate(&admission,manifest).unwrap();
        let expected_file=host.join("report.json");
        if expected_file.exists(){assert_eq!(climax_ipc::production::load(&expected_file).unwrap(),report);}
        else {climax_ipc::production::save(&expected_file,&report,true).unwrap();}
        assert_eq!(report["target"]["logical_head"]["sha256"],job["expected"]);
    } else {panic!("unknown explicit fixture action");}
}

#[test]
fn migration_activation_eligibility_preserves_t0_and_issued_originals() {
    let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let broker=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
    let mut state=crate::store::MemoryStore::new(broker,vec![checkpoint::tests::profile_claim(0)],true).unwrap().snapshot().unwrap();
    assert!(activation_quiescent(&state));
    checkpoint::tests::reserve(&mut state).unwrap();
    assert!(!activation_quiescent(&state),"unissued T0 still needs original completion");
    checkpoint::tests::issue(&mut state).unwrap();
    assert!(!activation_quiescent(&state));
    checkpoint::tests::settle_measured_original(&mut state).unwrap();
    assert!(activation_quiescent(&state));
    let preserved=state.clone();
    assert!(activation_quiescent(&state));
    assert_eq!(state,preserved,"eligibility does not manufacture or alter a terminal fact");
}

// Shared-policy bridge: original source/ledger were produced by the real broker.
// Only a fresh protected preflight/fence is created; no original is re-admitted.
pub(crate) fn verify_shared_fixture(base:&Path,state:&Path,policy_path:&Path,policy_sha:&str,
    broker:&Record,expected:&DomainState,history:&Value,release_manifest:&Path,uid:u32,gid:u32)->Value {
    assert!(rustix::process::geteuid().is_root());assert!(uid>=1000 && gid>=1000);
    assert_eq!(base,Path::new("/mnt/capacity"));assert_eq!(state,base.join("host/state"));
    let host=state.parent().unwrap();
    for p in [host,host.join("run").as_path(),host.join("lifecycle").as_path(),state] {
        let m=fs::symlink_metadata(p).unwrap();assert!(m.is_dir() && !m.file_type().is_symlink());
        assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(uid,gid,0o700));
    }
    let tx="mixed-eligibility";let source=state.join("broker");
    let candidate=state.join(format!(".broker-migration-{tx}"));let archive=base.join("archive");
    let records=base.join("migration-eligibility");directory(&records,0,0,0o755);
    let intent_path=records.join("intent.json");assert!(!Path::new(ROOT_GUARD).exists());
    let raw=fs::read(policy_path).unwrap();assert_eq!(hash(&raw),policy_sha);
    let policy:Value=serde_json::from_slice(&raw).unwrap();assert_eq!(policy["ledger"]["path"],json!(base.join("ledger")));
    let ledger_snapshot=||fs::read_dir(base.join("ledger")).unwrap().map(|e| {
        let p=e.unwrap().path();assert!(fs::symlink_metadata(&p).unwrap().is_file());
        (p.file_name().unwrap().to_str().unwrap().to_owned(),file_record(&p))
    }).collect::<std::collections::BTreeMap<_,_>>();
    let before_ledger=ledger_snapshot();
    let (owners,completed,policy_reference,retained)= {
        let book=climax_ipc::completion_capacity::Book::open(policy_path,policy_sha).unwrap();
        let (owners,completed)=retained_owner_eligibility(expected,&book);
        let retained=owners.as_object().unwrap().iter().map(|(id,row)|(id.clone(),
            json!({"original":row["original"],"admission_sha256":row["admission_sha256"],
                "retained_sha256":hash(&canonical(&book.lookup(&row["original"]).unwrap()).unwrap())})))
            .collect::<serde_json::Map<_,_>>();
        (owners,completed,book.policy_reference().unwrap(),Value::Object(retained))
    };
    assert_eq!(before_ledger,ledger_snapshot());assert!(!owners.as_object().unwrap().is_empty());
    let manifest_raw=fs::read(release_manifest).unwrap();let manifest:Value=serde_json::from_slice(&manifest_raw).unwrap();
    let release=release_manifest.parent().unwrap();let image=release.join("bin/climax-broker-service");
    let asset=release.join("bin/climax-workload-launcher");
    let launcher=Path::new("/usr/libexec/climax/migration").join(tx).join("climax-workload-launcher");
    let held_hash=|p:&Path,mode:u32| {
        let f=climax_helper::workload::protected_path(p,0,false,false).unwrap();let m=f.metadata().unwrap();
        assert_eq!(m.mode()&0o7777,mode);assert!(m.len()<=268435456);
        let mut raw=vec![0;m.len() as usize];std::os::unix::fs::FileExt::read_exact_at(&f,&mut raw,0).unwrap();hash(&raw)
    };
    let image_sha=held_hash(&image,0o555);assert_eq!(image_sha,hash(&fs::read(std::env::current_exe().unwrap()).unwrap()));
    let helper_sha=held_hash(&asset,0o555);assert_eq!(helper_sha,held_hash(&launcher,0o4755));
    for (name,digest) in [("bin/climax-broker-service",&image_sha),("bin/climax-workload-launcher",&helper_sha)] {
        let rows=manifest["files"].as_array().unwrap().iter().filter(|r|r["path"]==name).collect::<Vec<_>>();
        assert_eq!(rows.len(),1);assert_eq!(rows[0]["sha256"],*digest);
    }
    let reader=json!({"release_sha256":hash(&manifest_raw),"broker_image_sha256":image_sha,
        "capabilities":["broker.checkpoint/1","broker.migrated-history/1"]});
    let installer=Path::new(INSTALLER_LEASE_PATH);assert!(!installer.exists());file(installer,b"",0,0,0o600);
    let installer_lease=lease(installer);let host_lease=lease(&host.join("run/launcher.lock"));
    let lifecycle=lease(&host.join("lifecycle/writer.lock"));let source_lease=lease(&source.join("writer.lock"));
    let candidate_lease=lease(&candidate.join("writer.lock"));
    let original_files=fs::read_dir(&source).unwrap().map(|e|{let p=e.unwrap().path();
        (p.file_name().unwrap().to_str().unwrap().to_owned(),file_record(&p))}).collect::<serde_json::Map<_,_>>();
    let floor:Value=serde_json::from_slice(&fs::read(state.join("broker-floor.json")).unwrap()).unwrap();
    let source_binding=json!({"path":source,"root":pin(&source),"files":original_files,"floor":floor,
        "floor_file":file_record(&state.join("broker-floor.json"))});
    let guard=json!({"schema":GUARD_SCHEMA,"transaction_id":tx,"state":state,"intent":intent_path,"installer_lease":pin(installer)});
    let guard_raw=canonical(&guard).unwrap();let guard_sha=hash(&guard_raw);
    let fence=json!({"schema":"climax.broker-migration-fence/1","transaction_id":tx,"intent":intent_path,"guard_sha256":guard_sha});
    let fence_path=host.join("lifecycle/transition.json");file(&fence_path,&canonical(&fence).unwrap(),uid,gid,0o600);
    let first=owners.as_object().unwrap().values().next().unwrap()["original"].clone();
    let migration=json!({"host":first["host"],"broker":broker.value(),"operation_id":tx,
        "request_digest":hash(&canonical(&json!({"transaction_id":tx,"source":source_binding,"reader":reader,"conversion":1})).unwrap()),
        "retry_digest":hash(b"shared eligible migration admission only"),"route":"migration","generation":1,"native_owner":broker.value()});
    let mut prepared=serde_json::Map::new();
    for name in ["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-journal"] {
        prepared.insert(name.to_owned(),identity(&archive.join(name)));
    }
    for name in original_files.keys(){prepared.insert(format!("original/{name}"),identity(&archive.join("original").join(name)));}
    let candidate_files=["FORMAT","writer.lock","broker.sqlite3"].into_iter()
        .map(|n|(n.to_owned(),pin(&candidate.join(n)))).collect::<serde_json::Map<_,_>>();
    let preflight=json!({"schema":PREFLIGHT,"transaction_id":tx,
        "hostname":fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim(),"state":state,"owner":broker.value(),
        "source":source_binding,"archive":{"path":archive,"root":sealed_directory(&archive),"preparation_root":identity(&archive),
            "manifest_path":records.join("archive-manifest.json"),"original_root":sealed_directory(&archive.join("original")),
            "original_preparation_root":identity(&archive.join("original")),"prepared_files":prepared},
        "candidate":{"path":candidate,"root":pin(&candidate),"files":candidate_files},"retained_source":state.join(".broker-retained-original"),
        "reader":reader,"eligibility":{"schema":"climax.broker-migration-qualification/1",
            "measurement_sha256":policy["qualification"]["measurement_sha256"],
            "max_source_bytes":original_files.values().map(|r|r["identity"]["bytes"].as_u64().unwrap()).sum::<u64>(),
            "max_history_rows":history["history"]["row_count"],"max_history_payload_bytes":history["history"]["payload_bytes"],
            "max_current_image_bytes":codec::encode(expected).unwrap().len(),"max_completed_image_bytes":completed,"owners":owners},
        "capacity":{"policy":policy_reference,"original":migration,"profile":"migration-fixture"},"guard_sha256":guard_sha,
        "installer_lease":pin(installer),"lifecycle":{"writer":pin(&host.join("lifecycle/writer.lock")),
            "parents":[dir_pin(host),dir_pin(&host.join("lifecycle"))],"fence_sha256":hash(&canonical(&fence).unwrap())},"conversion":1});
    file(&intent_path.with_extension("preflight.json"),&canonical(&preflight).unwrap(),0,0,0o444);
    file(&intent_path.with_extension("capacity.json"),&canonical(&json!({"schema":MEDIATION_SCHEMA,"transaction_id":tx,
        "guard_sha256":guard_sha,"intent":intent_path,"reader":reader,
        "release_manifest":{"path":release_manifest,"sha256":hash(&manifest_raw)},
        "launcher":{"path":launcher,"sha256":helper_sha},"host_runtime":manifest["host_dependencies"]})).unwrap(),0,0,0o444);
    file(Path::new(ROOT_GUARD),&guard_raw,0,0,0o444);
    let cleanup_pins=[(Path::new(ROOT_GUARD).to_path_buf(),file_record(Path::new(ROOT_GUARD))),
        (fence_path.clone(),file_record(&fence_path)),(installer.to_path_buf(),file_record(installer))];
    let job=json!({"intent":intent_path,"broker":broker.value(),"state":state,"report":host.join("shared-eligibility.json")});
    let job_path=records.join("job.json");file(&job_path,&canonical(&job).unwrap(),0,0,0o444);
    let leases=[(INSTALLER_DESCRIPTOR_ENV,&installer_lease),(climax_ipc::host_custody::DESCRIPTOR_ENV,&host_lease),
        (WRITER_DESCRIPTOR_ENV,&lifecycle),(SOURCE_DESCRIPTOR_ENV,&source_lease),(CANDIDATE_DESCRIPTOR_ENV,&candidate_lease)];
    let mut command=std::process::Command::new("/usr/bin/setpriv");
    command.args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),"--clear-groups","--"])
        .arg(&image).args(["sqlite::migration_import::tests::shared_eligibility_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_SHARED_ELIGIBILITY_JOB",&job_path);
    for (name,f) in &leases {rustix::io::fcntl_setfd(*f,rustix::io::FdFlags::empty()).unwrap();command.env(name,f.as_raw_fd().to_string());}
    let mut process=command.spawn().unwrap();
    for (_,f) in &leases {rustix::io::fcntl_setfd(*f,rustix::io::FdFlags::CLOEXEC).unwrap();}
    assert!(process.wait().unwrap().success());
    let report:Value=serde_json::from_slice(&fs::read(host.join("shared-eligibility.json")).unwrap()).unwrap();
    assert_eq!(report["state_sha256"],hash(&codec::encode(expected).unwrap()));assert_eq!(report["source_history"],*history);
    assert_eq!(report["owners"],retained);assert_eq!(report["policy"],policy_reference);
    assert_eq!(report["activation_quiescent"],migration_import::activation_quiescent(expected));
    assert_eq!(before_ledger,ledger_snapshot());
    for (name,row) in &original_files {assert_eq!(file_record(&source.join(name)),*row);}
    assert_eq!(file_record(&state.join("broker-floor.json")),source_binding["floor_file"]);
    // Never unlink a substituted path, even if its bytes are identical.
    for (path,record) in &cleanup_pins {assert_eq!(file_record(path),*record);}
    for (path,record) in &cleanup_pins {
        assert_eq!(file_record(path),*record);fs::remove_file(path).unwrap();
        File::open(path.parent().unwrap()).unwrap().sync_all().unwrap();
    }
    report
}
#[test]
#[ignore="child only; requires authenticated shared fixture and inherited original leases"]
fn shared_eligibility_child() {
    assert!(!rustix::process::geteuid().is_root());
    let job:Value=serde_json::from_slice(&fs::read(std::env::var_os("CLIMAX_SHARED_ELIGIBILITY_JOB").unwrap()).unwrap()).unwrap();
    let admission=MigrationAdmission::open_allocation(Path::new(job["intent"].as_str().unwrap()),&job["broker"]).unwrap();
    let report=SqliteStore::verify_retained_migration_eligibility(&admission).unwrap();
    climax_ipc::production::save(Path::new(job["report"].as_str().unwrap()),&report,true).unwrap();
}

#[test]
#[ignore="requires explicitly isolated root shared-capacity fixture; outer runner owns cleanup"]
fn root_shared_mixed_admission_retains_mediated_eligibility() {
    let context=super::super::capacity_runtime_tests::prepare_mixed_shared_root();
    let broker=Record::from_value(context["broker"].clone(),"component").unwrap();
    let encoded=context["expected_hex"].as_str().unwrap();
    assert_eq!(encoded.len()%2,0);assert!(encoded.len()<=codec::MAX_IMAGE*2);
    let bytes=(0..encoded.len()).step_by(2).map(|i|u8::from_str_radix(&encoded[i..i+2],16).unwrap()).collect::<Vec<_>>();
    let expected=codec::decode(&bytes).unwrap();
    let report=verify_shared_fixture(Path::new(context["base"].as_str().unwrap()),
        Path::new(context["state"].as_str().unwrap()),Path::new(context["policy_path"].as_str().unwrap()),
        context["policy_sha256"].as_str().unwrap(),&broker,&expected,&context["history"],
        Path::new(context["release_manifest"].as_str().unwrap()),
        context["uid"].as_u64().unwrap().try_into().unwrap(),context["gid"].as_u64().unwrap().try_into().unwrap());
    assert_eq!(report["mediated"],true);assert_eq!(report["eligibility"],true);
    assert_eq!(report["allocated"],false);assert_eq!(report["converted"],false);
    assert_eq!(report["activation_quiescent"],false,"pending originals are not activation readiness");
    println!("SHARED_MIXED_ELIGIBILITY {}",json!({"admission":context["proof"],"eligibility":report}));
    // No recursive cleanup here: outer runner waits for all descendants and
    // unmounts before deleting only its verified owned fixture/backing roots.
}
