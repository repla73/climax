use super::*;
use std::os::unix::fs::{DirBuilderExt,PermissionsExt};
struct Fixture {root:PathBuf,spec:Value}
impl Fixture {
    fn new()->Self {
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let root=std::env::temp_dir().join(format!("completion-book-snapshot-{}-{}",std::process::id(),
            NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let source=root.join("source");let slot=root.join("scratch");
        for path in [&source,&slot] {fs::DirBuilder::new().mode(0o700).create(path).unwrap();
            OpenOptions::new().create_new(true).write(true).mode(0o600).open(path.join("writer.lock")).unwrap();}
        for (name,size) in [("broker.sqlite3",8192),("broker.sqlite3-wal",16384)] {
            let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(source.join(name)).unwrap();
            f.write_all(&vec![7;size]).unwrap();f.sync_all().unwrap();
        }
        let pin=|p:&Path|serde_json::json!({"path":p,"identity":Identity::of(&fs::metadata(p).unwrap()).value()});
        let spec=serde_json::json!({"source":pin(&source),"directory":pin(&slot),"gate":pin(&slot.join("writer.lock")),
            "database":"broker.sqlite3","filesystem":allocation_identity(&source).unwrap(),
            "source_files":{"writer.lock":0,"broker.sqlite3":32768,"broker.sqlite3-wal":32768},"source_total_bytes":65536,
            "files":{"broker.sqlite3":32768,"broker.sqlite3-wal":32768,"broker.sqlite3-shm":1048576}});
        Self{root,spec}
    }
    fn slot(&self)->PathBuf{self.root.join("scratch")}
    fn snapshot(&self)->Result<ReadSnapshot> {
        let slot=Reserved::open(self.spec.clone(),None)?;
        ReadSnapshot::open_inner(&slot.source()?,&slot.database()?,Some(slot.limits()?),Some(slot))
    }
}
impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.root).unwrap();}}

#[test]
fn reserved_snapshot_crash_copies_remain_bound_and_recovery_preserves_source() {
    let f=Fixture::new();let source=f.root.join("source");let original=fs::read(source.join("broker.sqlite3")).unwrap();
    let identity=Identity::of(&fs::metadata(&source).unwrap()).value();
    let snapshot=f.snapshot().unwrap();
    assert_eq!(snapshot.database(),f.slot().join("broker.sqlite3"));
    assert!(matches!(f.snapshot(),Err(e) if e=="snapshot_reserved_busy"));
    // An actual partial/captured SHM is disposable, never adopted as a floor.
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(f.slot().join("broker.sqlite3-shm"))
        .unwrap().write_all(b"partial SQLite index").unwrap();
    snapshot.check().unwrap();drop(snapshot);
    assert_eq!(fs::read_dir(f.slot()).unwrap().count(),4);
    let snapshot=f.snapshot().unwrap();
    assert_eq!(fs::read(snapshot.database()).unwrap(),original);
    assert!(!f.slot().join("broker.sqlite3-shm").exists());
    let writer=snapshot.into_writer().unwrap();
    assert_eq!(fs::read_dir(f.slot()).unwrap().count(),1);
    assert_eq!(Identity::of(&fs::metadata(source).unwrap()).value(),identity);
    assert_eq!(fs::read(f.root.join("source/broker.sqlite3")).unwrap(),original);
    drop(writer);
    f.snapshot().unwrap().finish().unwrap();
    assert_eq!(fs::read_dir(f.slot()).unwrap().count(),1);
}
#[test]
fn reserved_snapshot_rejects_unknown_alias_or_excess_before_retiring_copies() {
    for case in ["unknown","symlink","hardlink","too_large","wrong_mode","changed_root","source_overlap"] {
        let mut f=Fixture::new();drop(f.snapshot().unwrap());
        let path=f.slot().join("broker.sqlite3-shm");
        match case {
            "unknown"=>fs::write(f.slot().join("original-evidence"),b"retain").unwrap(),
            "symlink"=>std::os::unix::fs::symlink(f.root.join("source/broker.sqlite3"),&path).unwrap(),
            "hardlink"=>fs::hard_link(f.root.join("source/broker.sqlite3"),&path).unwrap(),
            "too_large"=>{OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).unwrap().set_len(1048577).unwrap();},
            "wrong_mode"=>{fs::set_permissions(f.slot().join("broker.sqlite3"),fs::Permissions::from_mode(0o644)).unwrap();},
            "changed_root"=>f.spec["directory"]["identity"]["ino"]=serde_json::json!(0),
            "source_overlap"=>f.spec["directory"]=f.spec["source"].clone(),
            _=>unreachable!(),
        }
        let original=fs::read(f.root.join("source/broker.sqlite3")).unwrap();
        let copies=fs::read(f.slot().join("broker.sqlite3")).unwrap();
        assert!(f.snapshot().is_err(),"{case}");
        assert_eq!(fs::read(f.root.join("source/broker.sqlite3")).unwrap(),original);
        assert_eq!(fs::read(f.slot().join("broker.sqlite3")).unwrap(),copies);
    }
}

#[test]
#[ignore="child of the bounded reserved snapshot fault runner"]
fn reserved_snapshot_boundary_child() {
    let root=PathBuf::from(std::env::var_os("CLIMAX_CAPACITY_FAULT_ROOT").unwrap());
    let spec:Value=serde_json::from_slice(&fs::read(root.join("snapshot-job.json")).unwrap()).unwrap();
    let result=(||->Result<()> {
        let slot=Reserved::open(spec,None)?;
        let snapshot=ReadSnapshot::open_inner(&slot.source()?,&slot.database()?,Some(slot.limits()?),Some(slot))?;
        let writer=snapshot.into_writer()?;
        drop(writer);Ok(())
    })();
    if let Err(e)=result {eprintln!("bounded snapshot interruption: {e}");std::process::exit(75);}
}
fn child(f:&Fixture,index:usize,mode:&str)->std::process::Output {
    let path=f.root.join("snapshot-job.json");
    let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(path).unwrap();
    file.write_all(&canonical(&f.spec).unwrap()).unwrap();file.sync_all().unwrap();
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","production::reserved::tests::reserved_snapshot_boundary_child","--ignored","--nocapture","--test-threads=1"])
        .env("CLIMAX_CAPACITY_FAULT_ROOT",&f.root).env("CLIMAX_CAPACITY_FAULT_INDEX",index.to_string())
        .env("CLIMAX_CAPACITY_FAULT_MODE",mode).output().unwrap()
}
#[test]
fn reserved_snapshot_every_copy_and_retirement_boundary_preserves_original() {
    use std::os::unix::process::ExitStatusExt;
    let baseline=Fixture::new();drop(baseline.snapshot().unwrap());
    assert!(child(&baseline,0,"trace").status.success());
    let count=fs::read_to_string(baseline.root.join("edges.jsonl")).unwrap().lines().count();
    assert!(count>=8);let mut tested=0;
    for mode in ["kill","eio","enospc","edquot"] {
        for index in 1..=count {
            let f=Fixture::new();drop(f.snapshot().unwrap());
            let files=["broker.sqlite3","broker.sqlite3-wal","writer.lock"];
            let before=files.iter().map(|n| {
                let p=f.root.join("source").join(n);
                (FileStamp::of(&fs::metadata(&p).unwrap()),fs::read(p).unwrap())
            }).collect::<Vec<_>>();
            let result=child(&f,index,mode);
            if mode=="kill" {assert_eq!(result.status.signal(),Some(9));}
            else {assert_eq!(result.status.code(),Some(75),"{mode}/{index}: {}",String::from_utf8_lossy(&result.stderr));}
            assert_eq!(fs::read_to_string(f.root.join("edges.jsonl")).unwrap().lines().count(),index);
            f.snapshot().unwrap().finish().unwrap();
            assert_eq!(fs::read_dir(f.slot()).unwrap().count(),1);
            for (name,(stamp,bytes)) in files.iter().zip(before) {
                let p=f.root.join("source").join(name);
                assert_eq!(FileStamp::of(&fs::metadata(&p).unwrap()),stamp);
                assert_eq!(fs::read(p).unwrap(),bytes);
            }
            tested+=1;
        }
    }
    println!("RESERVED_SNAPSHOT_FAULTS boundaries={count} cases={tested} original_files_identical=true bounded_copy=true no_native_writer_commit=true");
}

#[test]
fn migrated_marker_requires_explicit_bound_without_expanding_copy_or_total_limits() {
    let mut f=Fixture::new();let marker=f.root.join("source/MIGRATION");
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(&marker).unwrap()
        .write_all(b"authenticated marker fixture").unwrap();
    assert!(matches!(f.snapshot(),Err(e) if e=="snapshot_limit"));
    f.spec["source_files"]["MIGRATION"]=serde_json::json!(16384);
    f.snapshot().unwrap().finish().unwrap();
    assert!(!f.slot().join("MIGRATION").exists());
    assert_eq!(f.spec["source_total_bytes"],65536);
    let pending=f.root.join("source/MIGRATION.pending");
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(&pending).unwrap();
    assert!(matches!(f.snapshot(),Err(e) if e=="snapshot_limit"));
    fs::remove_file(pending).unwrap();
    OpenOptions::new().write(true).open(&marker).unwrap().set_len(16385).unwrap();
    assert!(matches!(f.snapshot(),Err(e) if e=="snapshot_limit"));
    OpenOptions::new().write(true).open(&marker).unwrap().set_len(16384).unwrap();
    f.spec["source_total_bytes"]=serde_json::json!(24576);
    assert!(matches!(f.snapshot(),Err(e) if e=="snapshot_limit"));
}
