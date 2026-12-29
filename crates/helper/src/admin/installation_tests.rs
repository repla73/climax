use super::*;
use super::super::{PROFILE, PROFILE_REF};
use serde_json::json;
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering}};

fn installation() -> Installation {
    let corpus: Value = serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let p = &corpus["fixtures"]["plan"];
    let mut bounds = p["bounds"].clone();
    bounds["scope"] = json!({"kind":"host","host_ref":p["identity"]["host_ref"]});
    bounds["run_as"] = json!("uid-0"); bounds["native_privilege"] = json!("host_root");
    bounds["trust"] = json!("trusted_host"); bounds["profile_digest"] = json!(raw_digest(PROFILE));
    bounds["effects"] = json!(["host_mutate","observe"]);
    let mut cwd = p["invocation"]["cwd"].clone(); cwd["path"] = json!("/var/empty");
    Installation::decode(&canonical(&json!({"schema":"climax.admin-installation/1","enabled":false,
        "broker":p["components"]["broker"],"helper":corpus["fixtures"]["helper-authorization"]["audience"],
        "identity":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"],
            "run_as":{"ref":"uid-0","generation":"1"},
            "profile":{"ref":PROFILE_REF,"generation":"1","policy_digest":raw_digest(PROFILE)}},
        "ceiling":bounds,"target":{"uid":0,"gid":0,"groups":[],"capabilities":[0,1],"cwd":cwd}})).unwrap()).unwrap()
}
struct Fixture { root: PathBuf, state: PathBuf, key: PathBuf, floor: PathBuf, install: Installation }
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!("climax-admin-initialization-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        fs::create_dir(&root).unwrap(); fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self { state: root.join("state"), key: root.join("journal.key"), floor: root.join("floor.json"), root, install: installation() }
    }
    fn paths(&self) -> Paths<'_> { Paths { state: &self.state, key: &self.key, floor: &self.floor } }
    fn create(&self) -> Floor { create_fresh(self.paths(), &self.install).unwrap() }
    fn inspect(&self) -> Result<Floor> { inspect_paths(self.paths(), &self.install) }
    fn rejected_unchanged(&self) {
        let before = snapshot(&self.root);
        assert!(self.inspect().is_err());
        assert_eq!(snapshot(&self.root), before, "inspection changed its source");
        assert!(create_fresh(self.paths(), &self.install).is_err());
        assert_eq!(snapshot(&self.root), before, "creation adopted or repaired an existing owner");
    }
}
impl Drop for Fixture { fn drop(&mut self) { fs::remove_dir_all(&self.root).unwrap(); } }
type Stamp = (u64, u64, u32, u32, u32, u64, u64, i64, i64, i64, i64);
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (Stamp, Vec<u8>)> {
    fn visit(path: &Path, out: &mut BTreeMap<PathBuf, (Stamp, Vec<u8>)>) {
        let m = fs::symlink_metadata(path).unwrap();
        let raw = if m.is_file() { fs::read(path).unwrap() } else { vec![] };
        out.insert(path.to_owned(), (stamp(&m), raw));
        if m.is_dir() { for entry in fs::read_dir(path).unwrap() { visit(&entry.unwrap().path(), out); } }
    }
    let mut out = BTreeMap::new(); visit(root, &mut out); out
}
fn file(path: &Path, raw: &[u8]) -> File {
    let mut out = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path).unwrap();
    out.write_all(raw).unwrap(); out.sync_all().unwrap(); out
}

#[test]
fn inherited_exclusive_lease_is_same_description_and_close_only() {
    let f = Fixture::new(); let path = f.root.join("activation.lock");
    let parent = file(&path, &[]); parent.try_lock().unwrap();
    let current = File::open(&path).unwrap();
    let inherited = parent.try_clone().unwrap();
    same_exclusive(&current, &inherited).unwrap();
    let unrelated = File::open(&path).unwrap();
    assert!(same_exclusive(&current, &unrelated).is_err());
    drop(inherited);
    assert!(unrelated.try_lock().is_err(), "child close released coordinator lock");
    drop(parent); unrelated.try_lock().unwrap();
}
#[test]
fn inherited_lease_rejects_replaced_wrong_mode_and_nonempty_lock() {
    for kind in ["replaced", "mode", "nonempty"] {
        let f = Fixture::new(); let path = f.root.join("activation.lock");
        let held = file(&path, &[]); held.try_lock().unwrap();
        match kind {
            "replaced" => { fs::rename(&path, f.root.join("old.lock")).unwrap(); file(&path, &[]); },
            "mode" => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
            _ => { (&held).write_all(b"x").unwrap(); },
        }
        assert!(same_exclusive(&File::open(&path).unwrap(), &held).is_err(), "{kind}");
    }
}
#[test]
fn complete_genesis_lost_ack_inspection_is_read_only_and_not_reinitialization() {
    let f = Fixture::new(); let floor = f.create();
    assert_eq!(floor.sequence, 0);
    let before = snapshot(&f.root);
    assert_eq!(f.inspect().unwrap(), floor); assert_eq!(f.inspect().unwrap(), floor);
    assert_eq!(snapshot(&f.root), before);
    assert!(create_fresh(f.paths(), &f.install).is_err()); assert_eq!(snapshot(&f.root), before);
}
#[test]
fn successor_genesis_survives_move_and_rejects_original_store_generation() {
    let stage = Fixture::new();
    let selected = Fixture::new();
    let mut changed = stage.install.value().clone();
    changed["helper"]["store_generation"] = json!("12345");
    let successor = Installation::decode(&canonical(&changed).unwrap()).unwrap();
    let floor = create_fresh(stage.paths(), &successor).unwrap();
    for (before, after) in [(&stage.state, &selected.state), (&stage.key, &selected.key),
        (&stage.floor, &selected.floor)] {
        fs::rename(before, after).unwrap();
    }
    assert_eq!(inspect_paths(selected.paths(), &successor).unwrap(), floor);
    assert!(selected.inspect().is_err());
}
#[test]
fn every_partial_initialization_is_correction_required_without_repair() {
    // The three durable creation boundaries: key only; key+state; complete state
    // with missing key. None is interpreted as permission to reset or recreate.
    for phase in ["key", "state", "missing-key", "missing-floor", "empty-key"] {
        let f = Fixture::new();
        if phase == "key" || phase == "state" {
            file(&f.key, &[0x42;32]);
            if phase == "state" { drop(Owner::create(&f.state, &f.install, [0x42;32]).unwrap()); }
        } else {
            f.create();
            match phase {
                "missing-key" => fs::remove_file(&f.key).unwrap(),
                "missing-floor" => fs::remove_file(&f.floor).unwrap(),
                _ => fs::write(&f.key, []).unwrap(),
            }
        }
        f.rejected_unchanged();
    }
}
#[test]
fn genesis_inspection_rejects_sidecars_unknown_files_and_busy_owner() {
    for name in ["helper.sqlite3-wal", "helper.sqlite3-shm", "other"] {
        let f = Fixture::new(); f.create(); file(&f.state.join(name), &[]); f.rejected_unchanged();
    }
    let f = Fixture::new(); f.create();
    let lease = File::open(f.state.join("writer.lock")).unwrap(); lease.try_lock().unwrap();
    f.rejected_unchanged(); drop(lease); assert!(f.inspect().is_ok());
}
#[test]
fn genesis_inspection_authenticates_key_floor_identity_schema_and_empty_history() {
    for change in ["key", "floor-sequence", "floor-digest", "history", "schema", "identity"] {
        let f = Fixture::new(); let floor = f.create();
        match change {
            "key" => fs::write(&f.key, [0x23;32]).unwrap(),
            "floor-sequence" => fs::write(&f.floor, canonical(&json!({"sequence":1,"digest":floor.digest})).unwrap()).unwrap(),
            "floor-digest" => fs::write(&f.floor, canonical(&json!({"sequence":0,"digest":"a".repeat(64)})).unwrap()).unwrap(),
            _ => {
                let db = Connection::open(f.state.join("helper.sqlite3")).unwrap();
                match change {
                    "history" => db.execute_batch("INSERT INTO journal VALUES(1,'',X'7b7d',X'00');").unwrap(),
                    "schema" => db.execute_batch("CREATE TABLE foreign_state(x);").unwrap(),
                    _ => db.execute_batch("UPDATE identity SET bytes=X'7b7d';").unwrap(),
                }
            }
        }
        f.rejected_unchanged();
    }
    let f = Fixture::new(); f.create(); let mut other = f.install.value().clone();
    other["target"]["capabilities"] = json!([0]);
    let other = Installation::decode(&canonical(&other).unwrap()).unwrap();
    let before = snapshot(&f.root); assert!(inspect_paths(f.paths(), &other).is_err()); assert_eq!(snapshot(&f.root), before);
}
#[test]
fn first_install_fixed_layout_and_disabled_identity_are_not_caller_selectable() {
    let install = installation();
    let policy = json!({"enabled":false,"installation":install.value(),"state_root":STATE,"journal_key_path":KEY,"floor_path":FLOOR});
    assert!(fixed_paths(&policy, &install).is_ok());
    for field in ["state_root", "journal_key_path", "floor_path"] {
        let mut changed = policy.clone(); changed[field] = json!("/tmp/arbitrary");
        assert!(fixed_paths(&changed, &install).is_err());
    }
    let mut enabled = policy.clone(); enabled["enabled"] = json!(true);
    assert!(fixed_paths(&enabled, &install).is_err());
    let mut mismatch = policy; mismatch["installation"]["target"]["capabilities"] = json!([0]);
    assert!(fixed_paths(&mismatch, &install).is_err());
    assert_eq!(immutable_uri(Path::new("/tmp/a?mode=rwc#x")),
        "file:%2F%74%6D%70%2F%61%3F%6D%6F%64%65%3D%72%77%63%23%78?immutable=1");
}
