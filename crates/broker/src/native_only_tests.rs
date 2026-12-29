//! Ordinary-user source/contract tests. No installed helper or fs-verity claim.
use super::*;
use std::{fs, os::unix::fs::PermissionsExt};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "climax-native-only-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }
    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn native_enrollment(root: &Scratch, separated: bool) -> Value {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let control = root.directory("control");
    let workspace = if separated {
        root.directory("workload")
    } else {
        control.clone()
    };
    let m = fs::metadata(&workspace).unwrap();
    let mut identity = corpus["fixtures"]["plan"]["identity"].clone();
    identity["workspace"]["root_identity"] =
        json!(raw_digest(format!("{}:{}", m.dev(), m.ino()).as_bytes()));
    let uid = rustix::process::geteuid().as_raw() + u32::from(separated);
    let gid = rustix::process::getegid().as_raw() + u32::from(separated);
    identity["run_as"]["ref"] = json!(format!("uid-{uid}"));
    identity["profile"]["ref"] = json!(if separated {
        climax_helper::workload::PROFILE_REF
    } else {
        "climax-host-user-verity-v1"
    });
    identity["profile"]["policy_digest"] = json!(raw_digest(if separated {
        climax_helper::workload::PROFILE
    } else {
        disk::PROFILE
    }));
    let mut components = corpus["fixtures"]["plan"]["components"].clone();
    components["pi"] = Value::Null;
    let mut e = json!({"schema":if separated {"climax.packaged-native-host/2"} else {"climax.packaged-native-host/1"},
        "hostname":fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim(),
        "identity":identity,"components":components,"workspace":control,"executables":[],"execution_store":null});
    if separated {
        let store = root.0.join("material");
        let anchor = root.0.join("material-control");
        e["execution_store"] = json!({"root":store,"control":anchor,"policy":{"schema":"climax.execution-store/2","object_mode":0o555}});
        e["workload"] = json!({"schema":"climax.workload-context/2","profile_sha256":raw_digest(climax_helper::workload::PROFILE),
            "target":{"principal":e["identity"]["principal"],"run_as":e["identity"]["run_as"],"uid":uid,"gid":gid,"groups":[],
                "workspace":{"path":workspace,"device":m.dev(),"inode":m.ino()},
                "control_roots":[control,store,anchor,root.0]}});
        // The common parent cannot protect a sibling workspace; use a separate
        // host-control parent rather than broadening the declared protected set.
        let host = root.directory("host");
        let host_workspace = host.join("workspace");
        fs::rename(&control, &host_workspace).unwrap();
        e["workspace"] = json!(host_workspace);
        e["workload"]["target"]["control_roots"] = json!([host_workspace, store, anchor, host]);
    }
    e
}

#[test]
fn native_only_fresh_profiles_validate_with_no_pi_asset_or_owner() {
    for separated in [false, true] {
        let root = Scratch::new();
        let e = native_enrollment(&root, separated);
        assert_eq!(
            climax_contracts::native::validate(&e["identity"], "identity"),
            Ok(()),
            "identity separated={separated}"
        );
        for role in ["broker", "supervisor"] {
            assert_eq!(
                validate(&e["components"][role], "component"),
                Ok(()),
                "{role}"
            );
        }
        assert_eq!(model1::validate_fresh(&e), Ok(()), "separated={separated}");
        assert!(!root.0.join("pi").exists());
        assert_eq!(inspection_pi_floor(&e, &root.0).unwrap(), None);
        let path = root.0.join("enrollment.json");
        disk::save(&path, &e, true).unwrap();
        assert_eq!(enrollment(&path).unwrap(), e);
    }
}

#[test]
fn native_only_fresh_rejects_wrong_components_profiles_and_stable_identity() {
    for separated in [false, true] {
        let root = Scratch::new();
        let e = native_enrollment(&root, separated);
        assert_eq!(model1::validate_fresh(&e), Ok(()));
        for role in ["broker", "supervisor", "pi", "helper"] {
            let mut bad = e.clone();
            bad["components"].as_object_mut().unwrap().remove(role);
            assert!(model1::validate_fresh(&bad).is_err(), "missing {role}");
        }
        for role in ["broker", "supervisor"] {
            for malformed in [
                Value::Null,
                json!({}),
                json!({"build_digest":"not-a-digest"}),
            ] {
                let mut bad = e.clone();
                bad["components"][role] = malformed;
                assert!(model1::validate_fresh(&bad).is_err(), "malformed {role}");
            }
        }
        for wrong in [
            json!({}),
            e["components"]["supervisor"].clone(),
            json!(false),
        ] {
            let mut bad = e.clone();
            bad["components"]["pi"] = wrong;
            assert_eq!(
                model1::validate_fresh(&bad).unwrap_err(),
                "native_pi_not_selected"
            );
        }
        for (path, value) in [
            ("/identity/profile/ref", json!("foreign-profile")),
            ("/identity/profile/policy_digest", json!("0".repeat(64))),
            ("/identity/workspace/root_identity", json!("0".repeat(64))),
            ("/identity/run_as/ref", json!("uid-999999")),
            ("/identity/broker/ref", json!("foreign-broker")),
            (
                "/components/supervisor/store_uuid",
                e["components"]["broker"]["store_uuid"].clone(),
            ),
        ] {
            let mut bad = e.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(model1::validate_fresh(&bad).is_err(), "changed {path}");
        }
    }
}

#[test]
fn native_only_inspection_ignores_unused_modules_but_preserves_exact_owner_files() {
    for schema in [
        "climax.packaged-native-host/1",
        "climax.packaged-native-host/2",
    ] {
        let root = Scratch::new();
        let e = json!({"schema":schema});
        let module = root.directory("unselected-pi-module").join("worker.mjs");
        fs::write(&module, b"optional inactive module bytes").unwrap();
        assert_eq!(inspection_pi_floor(&e, &root.0).unwrap(), None);
        for name in ["pi-floor.json", "pi-projection.jsonl"] {
            let path = root.0.join(name);
            fs::write(&path, b"foreign owner evidence").unwrap();
            assert_eq!(
                inspection_pi_floor(&e, &root.0).unwrap_err(),
                "unexpected_pi_owner"
            );
            assert_eq!(fs::read(&path).unwrap(), b"foreign owner evidence");
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(root.0.join("absent-owner-target"), &path).unwrap();
            assert_eq!(
                inspection_pi_floor(&e, &root.0).unwrap_err(),
                "unexpected_pi_owner"
            );
            assert!(
                fs::symlink_metadata(&path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(fs::read(module).unwrap(), b"optional inactive module bytes");
    }
}

#[test]
fn selected_pi_inspection_still_requires_actual_floor_and_exact_owner() {
    let root = Scratch::new();
    let e = json!({"schema":"climax.host-enrollment/1"});
    assert!(inspection_pi_floor(&e, &root.0).is_err());
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let worker = &corpus["fixtures"]["plan"]["components"]["pi"];
    let endpoint = &corpus["fixtures"]["plan"]["components"]["supervisor"];
    let header =
        canonical(&json!({"kind":"climax.pi-projection/1","worker":worker,"endpoint":endpoint}))
            .unwrap();
    let mut journal = header.clone();
    journal.push(b'\n');
    let path = root.0.join("pi-projection.jsonl");
    fs::write(&path, &journal).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let floor = json!({"sequence":0,"digest":raw_digest(&header)});
    disk::save(&root.0.join("pi-floor.json"), &floor, true).unwrap();
    assert_eq!(
        inspection_pi_floor(&e, &root.0).unwrap(),
        Some(floor.clone())
    );
    let inspection = crate::pi::UpgradeJournal::inspect(&root.0, worker, endpoint, &floor).unwrap();
    assert!(inspection.quiescent());
    inspection.check().unwrap();
    drop(inspection);
    let mut wrong = worker.clone();
    wrong["build_digest"] = json!("0".repeat(64));
    assert!(crate::pi::UpgradeJournal::inspect(&root.0, &wrong, endpoint, &floor).is_err());
    assert!(crate::pi::UpgradeJournal::inspect(&root.0, &Value::Null, endpoint, &floor).is_err());
    assert_eq!(fs::read(path).unwrap(), journal);
}
