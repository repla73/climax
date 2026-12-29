//! Focused owner-preserving checkpoint checks. Reuse the existing real SQLite
//! commit/crash fixture; no installed path, root policy or service is touched.
use super::*;
use std::{collections::BTreeMap, os::unix::fs::DirBuilderExt};

struct Crashed {
    scratch: PathBuf,
    root: PathBuf,
    context: SyntheticContext,
    before: Floor,
    after: Floor,
    floor: PathBuf,
}
impl Crashed {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let scratch = std::env::temp_dir().join(format!("checkpoint-{}-{}", std::process::id(),
            NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        let output = scratch.join("crash.json");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","recovery_tests::inspection_crash_child","--nocapture"])
            .env("CLIMAX_INSPECTION_CRASH_OUTPUT",&output).status().unwrap();
        assert_eq!(status.code(),Some(86));
        let value: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
        let context = SyntheticContext::decode_online(&canonical(&value["context"]).unwrap()).unwrap();
        let root = PathBuf::from(context.root()).join("receipts");
        let before = Floor { sequence:0, digest:raw_digest(&canonical(&identity(&root,&context).unwrap()).unwrap()) };
        let after = Floor::decode(&value["floor"]).unwrap();
        assert!(after.sequence > before.sequence);
        assert!(fs::metadata(root.join("physical.sqlite3-wal")).unwrap().len() > 32);
        let floor = scratch.join("supervisor-floor.json");
        disk::save(&floor,&before.value(),true).unwrap();
        Self {scratch,root,context,before,after,floor}
    }
    fn hashes(&self) -> BTreeMap<String,String> {
        let mut out = BTreeMap::new();
        for name in ["FORMAT","writer.lock","physical.sqlite3","physical.sqlite3-wal"] {
            out.insert(name.into(),raw_digest(&fs::read(self.root.join(name)).unwrap()));
        }
        out.insert("floor".into(),raw_digest(&fs::read(&self.floor).unwrap()));
        out
    }
    fn recover(&self) -> Result<Checkpointed> {
        recover(&self.root,self.context.clone(),&self.floor,&self.before,&self.after,
            &"a".repeat(64),"repair-original",&mut ||Ok(()))
    }
}
impl Drop for Crashed {
    fn drop(&mut self) {
        fs::remove_dir_all(self.root.parent().unwrap()).unwrap();
        fs::remove_dir_all(&self.scratch).unwrap();
    }
}

#[test]
fn real_committed_wal_checkpoint_retains_owner_history_and_retries_same_request() {
    let fixture = Crashed::new();
    let inspected = ReceiptStore::inspect(&fixture.root,&fixture.context,&fixture.before).unwrap();
    let prior = inspected.report();
    let original_identity = identity(&fixture.root,&fixture.context).unwrap();
    drop(inspected);
    let checkpoint = fixture.recover().unwrap();
    checkpoint.check().unwrap();
    assert_eq!(checkpoint.report()["floor"],fixture.after.value());
    assert_eq!(checkpoint.report()["owner"],prior["owner"]);
    assert_eq!(checkpoint.report()["completion_observation"],prior["completion_observation"]);
    assert_eq!(checkpoint.report()["completion_bounds"],prior["completion_bounds"]);
    assert_eq!(checkpoint.report()["required_capabilities"],prior["required_capabilities"]);
    assert!(checkpoint.report()["checkpoint"]["wal_before_bytes"].as_u64().unwrap() > 32);
    assert_eq!(checkpoint.report()["checkpoint"]["wal_after_bytes"],0);
    assert_eq!(checkpoint.report()["checkpoint"]["native_effects_replayed"],false);
    assert_eq!(identity(&fixture.root,&fixture.context).unwrap(),original_identity);
    assert_eq!(disk::load(&fixture.floor).unwrap(),fixture.after.value());
    assert!(!fixture.root.join("QUARANTINE").exists());
    drop(checkpoint);
    let resumed = fixture.recover().unwrap();
    assert_eq!(resumed.report()["completion_observation"],prior["completion_observation"]);
    assert_eq!(resumed.report()["completion_bounds"],prior["completion_bounds"]);
    assert_eq!(identity(&fixture.root,&fixture.context).unwrap(),original_identity);
    resumed.check().unwrap();
}

#[test]
fn reservation_failure_precedes_any_original_bytes_or_floor_mutation() {
    let fixture = Crashed::new();
    let before = fixture.hashes();
    let mut reserved = false;
    let result = recover_with(&fixture.root,fixture.context.clone(),&fixture.floor,
        &fixture.before,&fixture.after,&"b".repeat(64),"repair-original",&mut ||Ok(()),
        &mut |_,_,_| {reserved = true;Err("checkpoint_capacity_unavailable".into())},&mut |_|Ok(()));
    assert!(reserved);
    assert_eq!(result.err().unwrap(),"checkpoint_capacity_unavailable");
    assert_eq!(fixture.hashes(),before);
    assert!(!fixture.root.join("QUARANTINE").exists());
}

#[test]
fn foreign_owner_or_changed_final_history_is_refused_without_quarantine() {
    let fixture = Crashed::new();
    let before = fixture.hashes();
    let mut foreign = fixture.context.clone();
    foreign.value["writer"]["build_digest"] = json!("f".repeat(64));
    assert!(recover(&fixture.root,foreign,&fixture.floor,&fixture.before,&fixture.after,
        &"c".repeat(64),"repair-original",&mut ||Ok(())).is_err());
    let mut after = fixture.after.clone();after.digest = "0".repeat(64);
    assert_eq!(recover(&fixture.root,fixture.context.clone(),&fixture.floor,&fixture.before,&after,
        &"c".repeat(64),"repair-original",&mut ||Ok(())).err().unwrap(),"checkpoint_history_changed");
    assert_eq!(fixture.hashes(),before);
    assert!(!fixture.root.join("QUARANTINE").exists());
}

#[test]
fn failed_selection_check_never_enters_native_writer() {
    let fixture = Crashed::new();
    let before = fixture.hashes();
    assert_eq!(recover(&fixture.root,fixture.context.clone(),&fixture.floor,&fixture.before,&fixture.after,
        &"d".repeat(64),"repair-original",&mut ||Err("checkpoint_selection_changed".into()))
        .err().unwrap(),"checkpoint_selection_changed");
    assert_eq!(fixture.hashes(),before);
}

#[test]
fn interrupted_allocation_checkpoint_and_floor_publication_resume_without_new_events() {
    for cut in ["reserved","floor_staged","checkpointed","floor_published"] {
        let fixture = Crashed::new();
        let original_identity = identity(&fixture.root,&fixture.context).unwrap();
        let result = recover_with(&fixture.root,fixture.context.clone(),&fixture.floor,
            &fixture.before,&fixture.after,&"e".repeat(64),"repair-original",&mut ||Ok(()),
            &mut reserve_database,&mut |edge|if edge == cut {Err("fixture_interruption".into())}else{Ok(())});
        assert_eq!(result.err().unwrap(),"fixture_interruption");
        let resumed = recover(&fixture.root,fixture.context.clone(),&fixture.floor,
            &fixture.before,&fixture.after,&"e".repeat(64),"repair-original",&mut ||Ok(())).unwrap();
        assert_eq!(resumed.report()["floor"],fixture.after.value());
        assert_eq!(identity(&fixture.root,&fixture.context).unwrap(),original_identity);
        resumed.check().unwrap();
    }
}

#[test]
fn interrupted_floor_prefix_is_completed_only_for_original_expected_value() {
    let fixture = Crashed::new();
    let request = "7".repeat(64);
    let staging = fixture.floor.with_extension("pending");
    let bytes = canonical(&fixture.after.value()).unwrap();
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&staging).unwrap();
    file.write_all(&bytes[..bytes.len()/2]).unwrap();file.sync_all().unwrap();drop(file);
    prepare_floor(&fixture.floor,&fixture.before,&fixture.after,&request,&mut ||Ok(()),true).unwrap();
    assert_eq!(disk::load(&fixture.floor).unwrap(),fixture.after.value());
    assert!(!staging.exists());
    let foreign = "8".repeat(64);
    let staging = fixture.floor.with_extension("pending");
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&staging).unwrap();
    file.write_all(b"unrelated evidence").unwrap();file.sync_all().unwrap();drop(file);
    assert_eq!(prepare_floor(&fixture.floor,&fixture.before,&fixture.after,&foreign,&mut ||Ok(()),true).unwrap_err(),
        "checkpoint_floor_staging");
    assert_eq!(fs::read(staging).unwrap(),b"unrelated evidence");
    assert_eq!(disk::load(&fixture.floor).unwrap(),fixture.after.value());
}

#[test]
fn sqlite_projection_rejects_negative_and_oversized_page_metadata() {
    assert_eq!(projected_bytes(4096, 1), Ok(4096));
    assert_eq!(projected_bytes(4096, (MAX_FILE / 4096) as i64), Ok(MAX_FILE));
    for (size, pages) in [
        (-1, 1),
        (4096, -1),
        (0, 1),
        (4096, 0),
        (8192, 1),
        (4096, (MAX_FILE / 4096 + 1) as i64),
        (4096, i64::MAX),
    ] {
        assert_eq!(projected_bytes(size, pages), Err("bounds_exceeded".into()));
    }
}
