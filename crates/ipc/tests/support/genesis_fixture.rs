//! Disposable real-file initialization fixture. There is no production bypass.
#![allow(dead_code)]
#[path = "activation_fixture.rs"]
mod activation;
pub use activation::ActivationFixture;
use climax_contracts::canonical::{canonical, raw_digest};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
};

pub fn write(path: &Path, value: &Value) {
    fs::write(path, canonical(value).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
pub fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
pub fn pin(path: &Path) -> Value {
    let m = fs::symlink_metadata(path).unwrap();
    json!({"dev":m.dev(),"ino":m.ino()})
}
pub fn image() -> String {
    raw_digest(&fs::read(std::env::current_exe().unwrap()).unwrap())
}
pub fn initialize(
    f: &mut ActivationFixture,
    domain: &str,
    root: &Path,
    floor: &Path,
    context: Option<&Value>,
) {
    mkdir(&f.root.join("config"));
    let enrollment = json!({"schema":"disposable.genesis-fixture/1","domain":domain,"owner":f.value["domains"][domain]["owner"]});
    write(&f.root.join("config/enrollment.json"), &enrollment);
    let journal = f
        .root
        .join("lifecycle")
        .join(format!("genesis-{domain}.json"));
    let lock = journal.with_extension("lock");
    fs::write(&lock, b"").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    f.value["mode"] = json!("initializing");
    f.value["domains"][domain]["floor"] = Value::Null;
    f.value["initialization"] = json!({"enrollment_sha256":raw_digest(&canonical(&enrollment).unwrap()),
        "domains":{domain:{"root":root,"floor":floor,"context_sha256":context.map(|v| raw_digest(&canonical(v).unwrap())),
            "journal":journal,"root_parent":pin(root.parent().unwrap()),"floor_parent":pin(floor.parent().unwrap()),
            "journal_parent":pin(journal.parent().unwrap())}}});
    f.publish();
}
