use climax_contracts::canonical::{canonical, digest, hex, raw_digest, unhex};
use climax_helper::{
    FixtureInstallation, Floor, Helper, InstalledComponents, Simulation,
    protected::{FixtureBroker, ProtectedHandle, SealedAuthorization, sealed},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, PermissionsExt},
    },
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
const BROKER: [u8; 32] = [0x42; 32];
const WRITER: [u8; 32] = [0x91; 32];
// Separately provisioned current installation facts. Deliberately literal: no
// plan/T0/T1/authorization value is used to discover or update either identity.
fn installed_components() -> Value {
    json!({
        "broker": {"ref":"climax-broker-a","generation":"7",
            "build_digest":"faa2a9bdcc837728fffdebbca0ada344aca67ebe6aa54836d298377820590de2",
            "protocol":"climax.local/1","store_uuid":"broker-store-a","store_generation":"1"},
        "helper": {"ref":"climax-helper-a","generation":"1",
            "build_digest":"e81d3b0e9d82feaaf5f6e55bdff24731d7eee08632ffa63801e6397290c5d20a",
            "protocol":"climax.local/1","store_uuid":"helper-store-a","store_generation":"1"}
    })
}
struct Inputs {
    installed: Value,
    plan: Value,
    permit: Value,
    t0: Value,
    auth: Value,
    target: Value,
}
impl Inputs {
    fn new(seals: bool) -> Self {
        let c: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/conformance/climax/v1/corpus.json"
        ))
        .unwrap();
        let f = &c["fixtures"];
        let plan = f[if seals { "sealed-plan" } else { "admin-plan" }].clone();
        let permit = f[if seals {
            "sealed-permit"
        } else {
            "admin-permit"
        }]
        .clone();
        let auth = f[if seals {
            "sealed-helper"
        } else {
            "admin-helper"
        }]
        .clone();
        let mut t0 = f["t0"].clone();
        for k in [
            "owner",
            "identity",
            "invocation_digest",
            "request_fingerprint",
        ] {
            t0[k] = plan[k].clone();
        }
        t0["plan_digest"] = json!(digest("plan", &plan).unwrap());
        let r = &plan["retry"];
        t0["retry_slot"]=json!(digest("retry-slot",&json!({"principal":r["principal"],"scope":r["scope"],"namespace":r["namespace"],"key":r["key"]})).unwrap());
        let target = json!({"uid":1234,"gid":2345,"groups":[3456,4567],"run_as":plan["identity"]["run_as"],"profile":plan["identity"]["profile"],"cwd":plan["invocation"]["cwd"]});
        Self {
            installed: installed_components(),
            plan,
            permit,
            t0,
            auth,
            target,
        }
    }
    fn installation(&self) -> FixtureInstallation {
        self.try_install().unwrap()
    }
    fn try_install(&self) -> climax_helper::Result<FixtureInstallation> {
        FixtureInstallation::new(
            &canonical(&self.plan)?,
            &canonical(&self.permit)?,
            &canonical(&self.t0)?,
            self.components()?,
            self.plan["bounds"].clone(),
            self.target.clone(),
            Some(digest("plan", &self.plan)?),
            BROKER,
            WRITER,
        )
    }
    fn components(&self) -> climax_helper::Result<InstalledComponents> {
        InstalledComponents::new(
            self.installed["broker"].clone(),
            self.installed["helper"].clone(),
        )
    }
    // Recommit the entire candidate tuple, including embedded original bytes.
    // Installed facts and fixture keys are deliberately left untouched.
    fn rebind_components(&mut self) {
        let broker = &self.plan["components"]["broker"];
        self.plan["identity"]["broker"] =
            json!({"ref":broker["ref"],"generation":broker["generation"]});
        for (owner_key, component_key) in [
            ("broker_ref", "ref"),
            ("broker_generation", "generation"),
            ("store_uuid", "store_uuid"),
            ("store_generation", "store_generation"),
        ] {
            self.plan["owner"][owner_key] =
                self.plan["components"]["broker"][component_key].clone();
        }
        let pd = json!(digest("plan", &self.plan).unwrap());
        for record in [&mut self.t0, &mut self.permit] {
            for key in ["owner", "identity", "invocation_digest"] {
                record[key] = self.plan[key].clone();
            }
            record["plan_digest"] = pd.clone();
        }
        self.permit["endpoint"] = self.plan["components"]["helper"].clone();
        self.auth["issuer"] = self.plan["components"]["broker"].clone();
        self.auth["audience"] = self.plan["components"]["helper"].clone();
        self.auth["owner"] = self.plan["owner"].clone();
        self.auth["plan_digest"] = pd;
        self.auth["plan_hex"] = json!(hex(&canonical(&self.plan).unwrap()));
        self.auth["permit_hex"] = json!(hex(&canonical(&self.permit).unwrap()));
    }
    fn sealed(&self) -> SealedAuthorization {
        FixtureBroker::new(BROKER)
            .seal(&canonical(&self.auth).unwrap())
            .unwrap()
    }
    fn handles(&self) -> Vec<ProtectedHandle> {
        let mut out = vec![];
        for c in self.plan["invocation"]["commands"].as_array().unwrap() {
            if c["kind"] == "script" {
                out.push(
                    ProtectedHandle::fixture(
                        c["script_handle_role"].as_str().unwrap(),
                        &unhex(c["content_hex"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                );
            }
        }
        if self.plan["invocation"]["stdin"]["kind"] == "sealed" {
            let raw = b"input\n";
            assert_eq!(
                raw_digest(raw),
                self.plan["invocation"]["stdin"]["content_digest"]
            );
            out.push(ProtectedHandle::fixture("stdin-a", raw).unwrap());
        }
        out
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let parent = match std::env::var_os("CLIMAX_M09_TEST_ROOT") {
            Some(value) => {
                let root = PathBuf::from(value);
                assert!(root.is_absolute());
                assert_eq!(root.canonicalize().unwrap(), root);
                assert!(
                    root.starts_with("/var/lib/climax-test/native/helper")
                        || root.starts_with("/var/lib/climax-test/native/verity")
                );
                assert!(root.is_dir());
                assert_eq!(
                    root.metadata().unwrap().uid(),
                    rustix::process::geteuid().as_raw()
                );
                root
            }
            None => PathBuf::from("/tmp"),
        };
        let p = parent.join(format!(
            "climax-m09-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    fn store(&self) -> PathBuf {
        self.0.join("store")
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn rejected(h: &mut Helper, a: &SealedAuthorization, handles: &[ProtectedHandle]) {
    let before = h.floor();
    assert!(h.submit(a, handles, 1000, Simulation::Success).is_err());
    assert_eq!(h.floor(), before);
}
#[test]
fn exact_m01_sealed_authorization_and_simulated_request() {
    for seal in [false, true] {
        let i = Inputs::new(seal);
        let r = Root::new();
        let mut h = Helper::create(&r.store(), i.installation()).unwrap();
        let a = i.sealed();
        let handles = i.handles();
        let before = (
            rustix::process::geteuid(),
            rustix::process::getegid(),
            std::env::current_dir().unwrap(),
            std::env::vars_os().collect::<Vec<_>>(),
        );
        let e = h.submit(&a, &handles, 1000, Simulation::Success).unwrap();
        let receipt = e.receipt.as_ref().unwrap();
        let c = e.consumption.as_ref().unwrap();
        assert_eq!(receipt.value()["writer_role"], "helper");
        assert_eq!(receipt.value()["writer"], i.plan["components"]["helper"]);
        assert_eq!(receipt.value()["owner"], i.plan["owner"]);
        assert_eq!(
            receipt.value()["consumption_digest"],
            digest("consumption", c.value()).unwrap()
        );
        assert_eq!(receipt.value()["facts"]["exit"], "zero");
        assert_eq!(e.simulated_request, Some(i.installation().launch_request()));
        assert_eq!(e.simulated_request.as_ref().unwrap()["target"], i.target);
        h.verify_receipt(receipt.original_bytes(), e.receipt_tag.as_ref().unwrap())
            .unwrap();
        let floor = h.floor();
        assert_eq!(
            h.submit(&a, &handles, 99999, Simulation::Failure).unwrap(),
            e
        );
        assert_eq!(h.floor(), floor);
        drop(h);
        let mut reopened = Helper::open(&r.store(), i.installation(), &floor).unwrap();
        assert_eq!(
            reopened
                .submit(&a, &handles, 99999, Simulation::Success)
                .unwrap(),
            e
        );
        assert_eq!(
            before,
            (
                rustix::process::geteuid(),
                rustix::process::getegid(),
                std::env::current_dir().unwrap(),
                std::env::vars_os().collect::<Vec<_>>()
            )
        );
    }
}
#[test]
fn strict_original_bytes_and_peer_substitution() {
    let i = Inputs::new(false);
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    let raw = canonical(&i.auth).unwrap();
    let mut cases = vec![
        vec![],
        b"[]".to_vec(),
        vec![b' '; 1_048_576],
        vec![0xff],
        b"{\"schema\":1,\"schema\":2}".to_vec(),
    ];
    let mut space = raw.clone();
    space.push(b' ');
    cases.push(space);
    for (path, value) in [
        ("/schema", json!("climax.helper-authorization/2")),
        ("/mechanism", json!("shell")),
        ("/uid", json!(0)),
        ("/gid", json!(0)),
        ("/groups", json!([0])),
        ("/environment", json!([])),
        ("/cwd", json!("/")),
        ("/profile", json!("root")),
        ("/method", json!("eval")),
    ] {
        let mut a = i.auth.clone();
        a.as_object_mut().unwrap().insert(path[1..].into(), value);
        cases.push(canonical(&a).unwrap());
    }
    for raw in cases {
        rejected(&mut h, &FixtureBroker::new(BROKER).seal(&raw).unwrap(), &[]);
    }
    rejected(
        &mut h,
        &FixtureBroker::new([0x44; 32]).seal(&raw).unwrap(),
        &[],
    );
    let good = i.sealed();
    let mut changed = raw.clone();
    changed[0] = b'[';
    rejected(
        &mut h,
        &SealedAuthorization::import(sealed(&changed).unwrap(), good.tag()),
        &[],
    );
    let mut tag = good.tag();
    tag[0] ^= 1;
    rejected(
        &mut h,
        &SealedAuthorization::import(good.file().try_clone().unwrap(), tag),
        &[],
    );
    let fd = rustix::fs::memfd_create(c"unsealed", rustix::fs::MemfdFlags::ALLOW_SEALING).unwrap();
    let f = File::from(fd);
    f.write_all_at(&raw, 0).unwrap();
    rejected(&mut h, &SealedAuthorization::import(f, good.tag()), &[]);
    assert!(good.file().write_all_at(b"X", 0).is_err());
    assert!(
        FixtureBroker::new(BROKER)
            .seal(&vec![0; 1_048_577])
            .is_err()
    );
}
#[test]
fn confused_deputy_all_bindings() {
    let i = Inputs::new(false);
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    let paths = [
        "/issuer/ref",
        "/issuer/generation",
        "/issuer/store_uuid",
        "/issuer/store_generation",
        "/issuer/build_digest",
        "/issuer/protocol",
        "/audience/ref",
        "/audience/generation",
        "/audience/store_uuid",
        "/audience/store_generation",
        "/audience/build_digest",
        "/audience/protocol",
        "/owner/operation_id",
        "/owner/broker_ref",
        "/owner/broker_generation",
        "/owner/store_uuid",
        "/owner/store_generation",
        "/attempt_id",
        "/plan_digest",
        "/nonce",
        "/approval_evidence_ref",
    ];
    for path in paths {
        let mut a = i.auth.clone();
        let v = a.pointer_mut(path).unwrap();
        *v = json!(if path.contains("digest") {
            raw_digest(b"bad")
        } else if path.contains("generation") {
            "99".into()
        } else {
            "substitution".into()
        });
        rejected(
            &mut h,
            &FixtureBroker::new(BROKER)
                .seal(&canonical(&a).unwrap())
                .unwrap(),
            &[],
        );
    }
    for (p, value) in [
        ("/identity/principal/subject", json!("other")),
        ("/identity/host_generation", json!("99")),
        ("/identity/run_as/ref", json!("root")),
        ("/identity/run_as/generation", json!("99")),
        (
            "/identity/profile/policy_digest",
            json!(raw_digest(b"root")),
        ),
        ("/invocation/commands/0/executable", json!("/bin/sh")),
        ("/invocation/commands/0/argv", json!(["sh", "-c", "id"])),
        (
            "/invocation/commands/0/executable_digest",
            json!(raw_digest(b"other")),
        ),
        ("/invocation/environment/0/value", json!("EVIL")),
        ("/invocation/cwd/path", json!("/")),
        ("/invocation/cwd/root_identity", json!(raw_digest(b"other"))),
        ("/bounds/limits/pids", json!(999)),
        ("/bounds/run_as", json!("root")),
        ("/material_inputs", json!([{"evil":true}])),
    ] {
        let mut plan = i.plan.clone();
        *plan.pointer_mut(p).unwrap() = value;
        let mut a = i.auth.clone();
        a["plan_hex"] = json!(hex(&canonical(&plan).unwrap()));
        a["plan_digest"] = json!(digest("plan", &plan).unwrap());
        rejected(
            &mut h,
            &FixtureBroker::new(BROKER)
                .seal(&canonical(&a).unwrap())
                .unwrap(),
            &[],
        );
    }
    for p in [
        "/owner/operation_id",
        "/attempt_id",
        "/endpoint/ref",
        "/endpoint/generation",
        "/identity/run_as/ref",
        "/identity/profile/ref",
        "/plan_digest",
        "/invocation_digest",
        "/nonce",
    ] {
        let mut t = i.permit.clone();
        *t.pointer_mut(p).unwrap() = json!(if p.contains("digest") {
            raw_digest(b"bad")
        } else if p.contains("generation") {
            "99".into()
        } else {
            "other".into()
        });
        let mut a = i.auth.clone();
        a["permit_hex"] = json!(hex(&canonical(&t).unwrap()));
        rejected(
            &mut h,
            &FixtureBroker::new(BROKER)
                .seal(&canonical(&a).unwrap())
                .unwrap(),
            &[],
        );
    }
    for time in [0, 199, 7000, 9000, i64::MAX, -1] {
        let floor = h.floor();
        assert!(
            h.submit(&i.sealed(), &[], time, Simulation::Success)
                .is_err()
        );
        assert_eq!(h.floor(), floor);
    }
}
#[test]
fn coherent_component_substitutions_and_stale_generations() {
    for role in ["broker", "helper"] {
        for (field, value) in [
            ("ref", json!("substituted-component")),
            ("generation", json!("0")),
            ("generation", json!("99")),
            ("store_uuid", json!("substituted-store")),
            ("store_generation", json!("0")),
            ("store_generation", json!("99")),
            ("build_digest", json!(raw_digest(b"other-build"))),
        ] {
            for seals in [false, true] {
                let original = Inputs::new(seals);
                let mut changed = Inputs::new(seals);
                changed.plan["components"][role][field] = value.clone();
                changed.rebind_components();
                // The complete internally coherent tuple still has the real
                // fixture broker MAC, but cannot become the installed reference.
                assert_eq!(
                    changed.try_install().err().unwrap().to_string(),
                    "installed_component_mismatch"
                );
                let root = Root::new();
                let mut helper = Helper::create(&root.store(), original.installation()).unwrap();
                rejected(&mut helper, &changed.sealed(), &changed.handles());
                assert_eq!(helper.floor().sequence, 0);
                helper
                    .submit(
                        &original.sealed(),
                        &original.handles(),
                        1000,
                        Simulation::Success,
                    )
                    .unwrap();
                // Positive control: only an explicit trusted pin replacement
                // allows this candidate in a *distinct disposable* fixture store.
                // This proves the rejection was not a malformed/rehashed tuple.
                changed.installed[role] = changed.plan["components"][role].clone();
                let control_root = Root::new();
                let mut control =
                    Helper::create(&control_root.store(), changed.installation()).unwrap();
                let evidence = control
                    .submit(
                        &changed.sealed(),
                        &changed.handles(),
                        1000,
                        Simulation::Success,
                    )
                    .unwrap();
                assert_eq!(
                    evidence.receipt.unwrap().value()["writer"],
                    changed.installed["helper"]
                );
                assert_eq!(
                    evidence.consumption.unwrap().value()["owner"],
                    changed.plan["owner"]
                );
            }
        }
    }
    let mut swapped = Inputs::new(false);
    let broker = swapped.plan["components"]["broker"].clone();
    swapped.plan["components"]["broker"] = swapped.plan["components"]["helper"].clone();
    swapped.plan["components"]["helper"] = broker;
    swapped.rebind_components();
    assert_eq!(
        swapped.try_install().err().unwrap().to_string(),
        "installed_component_mismatch"
    );
}
#[test]
fn installed_component_snapshot_is_closed_and_required() {
    for role in ["broker", "helper"] {
        for field in [
            "ref",
            "generation",
            "build_digest",
            "protocol",
            "store_uuid",
            "store_generation",
        ] {
            let mut i = Inputs::new(false);
            i.installed[role].as_object_mut().unwrap().remove(field);
            assert!(i.try_install().is_err());
            let mut i = Inputs::new(false);
            i.installed[role][field] = Value::Null;
            assert!(i.try_install().is_err());
        }
        for component in [Value::Null, json!({}), json!([])] {
            let mut i = Inputs::new(false);
            i.installed[role] = component;
            assert!(i.try_install().is_err());
        }
        let mut i = Inputs::new(false);
        i.installed[role]["extra"] = json!(true);
        assert!(i.try_install().is_err());
        let mut i = Inputs::new(false);
        i.installed[role]["protocol"] = json!("climax.local/2");
        assert!(i.try_install().is_err());
        // Unsupported protocols also fail when the whole candidate agrees.
        let mut i = Inputs::new(false);
        i.plan["components"][role]["protocol"] = json!("climax.local/2");
        i.rebind_components();
        assert!(i.try_install().is_err());
    }
    for field in ["ref", "store_uuid"] {
        let mut i = Inputs::new(false);
        i.installed["helper"][field] = i.installed["broker"][field].clone();
        assert_eq!(
            i.try_install().err().unwrap().to_string(),
            "identity_collision"
        );
    }
}
#[test]
fn component_pins_survive_crash_restart_and_rotation() {
    for role in ["broker", "helper"] {
        let original = Inputs::new(false);
        let root = Root::new();
        let mut helper = Helper::create(&root.store(), original.installation()).unwrap();
        assert!(
            helper
                .submit(&original.sealed(), &[], 1000, Simulation::CrashAfterConsume)
                .is_err()
        );
        let floor = helper.floor();
        assert_eq!(floor.sequence, 1);
        drop(helper);
        let mut rotated = Inputs::new(false);
        for field in ["generation", "store_generation"] {
            rotated.plan["components"][role][field] = json!("99");
        }
        rotated.plan["components"][role]["build_digest"] =
            json!(raw_digest(b"new-installed-build"));
        rotated.rebind_components();
        assert_eq!(
            rotated.try_install().err().unwrap().to_string(),
            "installed_component_mismatch"
        );
        rotated.installed[role] = rotated.plan["components"][role].clone();
        assert_eq!(
            Helper::open(&root.store(), rotated.installation(), &floor)
                .err()
                .unwrap()
                .to_string(),
            "quarantined_identity"
        );
        // Current pins reject the stale original tuple, even with its valid MAC.
        let mut stale = Inputs::new(false);
        stale.installed = rotated.installed;
        assert_eq!(
            stale.try_install().err().unwrap().to_string(),
            "installed_component_mismatch"
        );
        let mut reopened = Helper::open(&root.store(), original.installation(), &floor).unwrap();
        let recovered = reopened
            .submit(&original.sealed(), &[], 1000, Simulation::Success)
            .unwrap();
        assert_eq!(reopened.floor(), floor);
        assert!(recovered.simulated_request.is_none());
        assert_eq!(
            recovered.receipt.unwrap().value()["writer"],
            original.installed["helper"]
        );
    }
}
#[test]
fn installed_profile_and_ceiling_cannot_widen() {
    // M10 labels cannot turn the M09 simulator into an OS enforcement path,
    // even with coherently rewritten candidate plan/T0/T1 and target bindings.
    for name in [
        climax_linux::HOST_USER,
        climax_linux::WORKSPACE,
        climax_linux::ADMIN,
        climax_linux::OCI,
    ] {
        let mut x = Inputs::new(false);
        x.plan["identity"]["profile"]["ref"] = json!(name);
        x.target["profile"] = x.plan["identity"]["profile"].clone();
        x.rebind_components();
        assert_eq!(
            x.try_install().err().unwrap().to_string(),
            "linux_helper_profile_disabled"
        );
    }

    let mut i = Inputs::new(false);
    i.target["run_as"]["generation"] = json!("99");
    assert!(i.try_install().is_err());
    let mut i = Inputs::new(false);
    i.target["profile"]["generation"] = json!("99");
    assert!(i.try_install().is_err());
    let mut i = Inputs::new(false);
    i.target["cwd"]["path"] = json!("/");
    assert!(i.try_install().is_err());
    let i = Inputs::new(false);
    let mut ceiling = i.plan["bounds"].clone();
    ceiling["limits"]["pids"] = json!(1);
    assert!(
        FixtureInstallation::new(
            &canonical(&i.plan).unwrap(),
            &canonical(&i.permit).unwrap(),
            &canonical(&i.t0).unwrap(),
            i.components().unwrap(),
            ceiling,
            i.target.clone(),
            Some(digest("plan", &i.plan).unwrap()),
            BROKER,
            WRITER
        )
        .is_err()
    );
    let r = Root::new();
    let h = Helper::create(&r.store(), i.installation()).unwrap();
    let floor = h.floor();
    drop(h);
    for (p, value) in [
        ("/uid", json!(0)),
        ("/gid", json!(0)),
        ("/groups", json!([0])),
    ] {
        let mut x = Inputs::new(false);
        *x.target.pointer_mut(p).unwrap() = value;
        assert!(Helper::open(&r.store(), x.installation(), &floor).is_err());
    }
}
#[test]
fn protected_handles_exact_bijection_and_order() {
    let i = Inputs::new(true);
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    let mut missing = i.handles();
    missing.pop();
    rejected(&mut h, &i.sealed(), &missing);
    let mut extra = i.handles();
    extra.push(ProtectedHandle::fixture("extra", b"").unwrap());
    rejected(&mut h, &i.sealed(), &extra);
    let mut swapped = i.handles();
    swapped[0].role = "script-b".into();
    swapped[1].role = "script-a".into();
    rejected(&mut h, &i.sealed(), &swapped);
    let mut aliased = i.handles();
    aliased[1].file = aliased[0].file.try_clone().unwrap();
    rejected(&mut h, &i.sealed(), &aliased);
    let mut altered = i.handles();
    altered[0] = ProtectedHandle::fixture("script-a", b"print(9)\n").unwrap();
    rejected(&mut h, &i.sealed(), &altered);
    for field in ["role", "digest", "size"] {
        let mut a = i.auth.clone();
        a["sealed_handles"][0][field] = match field {
            "size" => json!(999),
            "digest" => json!(raw_digest(b"evil")),
            _ => json!("extra"),
        };
        rejected(
            &mut h,
            &FixtureBroker::new(BROKER)
                .seal(&canonical(&a).unwrap())
                .unwrap(),
            &i.handles(),
        );
    }
    // OOB order is not authority in M01. Independently sealed descriptor order may vary.
    let mut a = i.auth.clone();
    a["sealed_handles"].as_array_mut().unwrap().reverse();
    let a = FixtureBroker::new(BROKER)
        .seal(&canonical(&a).unwrap())
        .unwrap();
    let mut handles = i.handles();
    handles.reverse();
    h.submit(&a, &handles, 1000, Simulation::Success).unwrap();
    // Changing even order after consumption is changed-byte replay.
    rejected(&mut h, &i.sealed(), &i.handles());
}
#[test]
fn receipt_integrity_and_exact_conflicting_replay() {
    let i = Inputs::new(false);
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    let e = h
        .submit(&i.sealed(), &[], 1000, Simulation::Failure)
        .unwrap();
    let receipt = e.receipt.unwrap();
    let tag = e.receipt_tag.unwrap();
    assert_eq!(receipt.value()["facts"]["exit"], "nonzero");
    for p in [
        "/writer_role",
        "/writer/ref",
        "/owner/operation_id",
        "/attempt_id",
        "/plan_digest",
        "/invocation_digest",
        "/consumption_digest",
        "/facts/exit",
    ] {
        let mut v = receipt.value().clone();
        *v.pointer_mut(p).unwrap() = json!(if p.contains("digest") {
            raw_digest(b"forged")
        } else if p == "/writer_role" {
            "supervisor".into()
        } else if p == "/facts/exit" {
            "zero".into()
        } else {
            "forged".into()
        });
        assert!(h.verify_receipt(&canonical(&v).unwrap(), &tag).is_err());
    }
    let mut bad = tag.clone();
    bad[0] ^= 1;
    assert!(h.verify_receipt(receipt.original_bytes(), &bad).is_err());
    h.verify_receipt(receipt.original_bytes(), &tag).unwrap();
    let mut a = i.auth.clone();
    a["verification_evidence_ref"] = json!("another-seal");
    rejected(
        &mut h,
        &FixtureBroker::new(BROKER)
            .seal(&canonical(&a).unwrap())
            .unwrap(),
        &[],
    );
}
#[test]
fn cancellation_fences_and_possible_start() {
    for fault in [
        Simulation::CrashBeforeConsume,
        Simulation::CrashAfterConsume,
        Simulation::CrashDuringLaunch,
        Simulation::Success,
        Simulation::CancelDuringLaunch,
    ] {
        let i = Inputs::new(false);
        let r = Root::new();
        let mut h = Helper::create(&r.store(), i.installation()).unwrap();
        let _ = h.submit(&i.sealed(), &[], 1000, fault);
        let e = h.cancel(&i.sealed(), &[]).unwrap();
        let floor = h.floor();
        assert_eq!(h.cancel(&i.sealed(), &[]).unwrap(), e);
        assert_eq!(h.floor(), floor);
        assert_eq!(
            h.submit(&i.sealed(), &[], 1000, Simulation::Success)
                .unwrap(),
            e
        );
        if fault == Simulation::CrashBeforeConsume {
            assert!(e.cancelled_before_consume && e.receipt.is_none() && e.consumption.is_none());
        } else {
            let r = e.receipt.unwrap();
            assert_ne!(r.value()["facts"]["start"], "not_started");
            if fault == Simulation::CrashAfterConsume || fault == Simulation::CrashDuringLaunch {
                assert_eq!(r.value()["facts"]["exit"], "unknown");
                assert_eq!(r.value()["facts"]["cancel"], "requested");
            }
        }
    }
}
#[test]
fn child_fixture_process() {
    let Ok(root) = std::env::var("CLIMAX_M09_CHILD_ROOT") else {
        return;
    };
    let i = Inputs::new(false);
    let minimum = Floor {
        sequence: 0,
        digest: std::env::var("CLIMAX_M09_CHILD_FLOOR").unwrap(),
    };
    let mut h = Helper::open(&PathBuf::from(root), i.installation(), &minimum).unwrap();
    let fault = match std::env::var("CLIMAX_M09_CHILD_FAULT").unwrap().as_str() {
        "before" => Simulation::CrashBeforeConsume,
        "consume" => Simulation::CrashAfterConsume,
        "during" => Simulation::CrashDuringLaunch,
        _ => Simulation::LostAcknowledgement,
    };
    let file = File::open(std::env::var("CLIMAX_M09_AUTH_FD").unwrap()).unwrap();
    let tag: [u8; 32] = unhex(&std::env::var("CLIMAX_M09_AUTH_TAG").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let authorization = SealedAuthorization::import(file, tag);
    assert!(h.submit(&authorization, &[], 1000, fault).is_err());
    std::process::exit(73);
}
#[test]
fn crash_process_restart_and_lost_ack_never_relaunch() {
    for fault in ["before", "consume", "during", "ack", "peer"] {
        let i = Inputs::new(false);
        let r = Root::new();
        let h = Helper::create(&r.store(), i.installation()).unwrap();
        let floor = h.floor();
        drop(h);
        let auth = if fault == "peer" {
            FixtureBroker::new([0x77; 32])
                .seal(&canonical(&i.auth).unwrap())
                .unwrap()
        } else {
            i.sealed()
        };
        let descriptor = format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            auth.file().as_raw_fd()
        );
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_fixture_process", "--nocapture"])
            .env("CLIMAX_M09_CHILD_ROOT", r.store())
            .env("CLIMAX_M09_CHILD_FLOOR", &floor.digest)
            .env("CLIMAX_M09_CHILD_FAULT", fault)
            .env("CLIMAX_M09_AUTH_FD", descriptor)
            .env("CLIMAX_M09_AUTH_TAG", hex(&auth.tag()))
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let mut h = Helper::open(&r.store(), i.installation(), &floor).unwrap();
        let current = h.floor();
        let e = h
            .submit(&i.sealed(), &[], 1000, Simulation::Success)
            .unwrap();
        if fault == "before" || fault == "peer" {
            assert_eq!(current.sequence, 0);
            assert_eq!(h.floor().sequence, 3);
        } else {
            assert_eq!(h.floor(), current);
            assert_eq!(
                e.receipt.as_ref().unwrap().value()["facts"]["exit"],
                if fault == "ack" { "zero" } else { "unknown" }
            );
        }
        assert_eq!(e.simulated_request.is_some(), fault != "consume");
    }
}
#[test]
fn store_writer_identity_history_and_rollback_fences() {
    let i = Inputs::new(false);
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    let initial = h.floor();
    assert!(Helper::open(&r.store(), i.installation(), &initial).is_err());
    h.submit(&i.sealed(), &[], 1000, Simulation::Success)
        .unwrap();
    let final_floor = h.floor();
    drop(h);
    assert!(
        Helper::open(
            &r.store(),
            i.installation(),
            &Floor {
                sequence: final_floor.sequence,
                digest: raw_digest(b"wrong")
            }
        )
        .is_err()
    );
    let db = rusqlite::Connection::open(r.store().join("helper.sqlite3")).unwrap();
    db.execute("DELETE FROM journal WHERE sequence=3", [])
        .unwrap();
    drop(db);
    assert!(Helper::open(&r.store(), i.installation(), &initial).is_err());
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    h.submit(&i.sealed(), &[], 1000, Simulation::Success)
        .unwrap();
    let floor = h.floor();
    drop(h);
    let db = rusqlite::Connection::open(r.store().join("helper.sqlite3")).unwrap();
    db.execute(
        "UPDATE journal SET payload=?1 WHERE sequence=3",
        [canonical(&json!({"kind":"failure"})).unwrap()],
    )
    .unwrap();
    drop(db);
    assert!(Helper::open(&r.store(), i.installation(), &floor).is_err());
    let r = Root::new();
    let h = Helper::create(&r.store(), i.installation()).unwrap();
    let floor = h.floor();
    drop(h);
    let copy = r.0.join("clone");
    fs::create_dir(&copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
    for n in ["helper.sqlite3", "writer.lock"] {
        fs::copy(r.store().join(n), copy.join(n)).unwrap();
    }
    assert!(Helper::open(&copy, i.installation(), &floor).is_err());
}
#[test]
fn bounded_replay_fds_files_and_no_workload_children() {
    let i = Inputs::new(true);
    let r = Root::new();
    let mut h = Helper::create(&r.store(), i.installation()).unwrap();
    let a = i.sealed();
    let handles = i.handles();
    let e = h.submit(&a, &handles, 1000, Simulation::Success).unwrap();
    let fds = fs::read_dir("/proc/self/fd").unwrap().count();
    let floor = h.floor();
    let start = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            h.submit(&a, &handles, 1000, Simulation::Success).unwrap(),
            e
        );
    }
    assert!(start.elapsed().as_secs() < 30);
    assert_eq!(h.floor(), floor);
    assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), fds);
    assert!(
        fs::read_to_string(format!("/proc/self/task/{}/children", std::process::id()))
            .unwrap()
            .trim()
            .is_empty()
    );
    let sizes: Vec<_> = fs::read_dir(r.store())
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .collect();
    assert!(sizes.len() <= 4 && sizes.iter().sum::<u64>() < 16 * 1024 * 1024);
}
