//! Portable contract/custody tests. These never install or invoke a privileged
//! helper and are not Linux aarch64/fs-verity runtime qualification.
use climax_contracts::{
    canonical::{canonical, hex, raw_digest},
    wire::digest,
};
use climax_helper::workload::*;
use serde_json::{Value, json};
fn hash(v: &Value) -> String {
    raw_digest(&canonical(v).unwrap())
}
struct Fixture {
    policy: Value,
    context: Value,
    plan: Value,
    permit: Value,
    consumption: Value,
    observation: Value,
}
impl Fixture {
    fn stable() -> Self {
        let mut f=Self::new();
        let uuid=json!("f".repeat(32));
        let object=f.observation["object"].clone();
        let generation=json!({"device":7,"inode":54,"uid":2101,"gid":2101,"mode":0o700});
        let mut b=f.observation["binding"].clone();
        for (k,v) in json!({"schema":"climax.execution-binding/2","store_id":"test","generation_id":"g1",
            "generation_sha256":"a".repeat(64),"candidate_sha256":"b".repeat(64),"activation_sha256":"c".repeat(64),
            "object_id":"tool","policy_sha256":"d".repeat(64),"filesystem_uuid":uuid,
            "physical_generation":stable_material_identity(&generation,&uuid).unwrap(),
            "physical_object":stable_material_identity(&object,&uuid).unwrap(),
            "verity":{"version":1,"algorithm":"sha256","block_size":4096,"salt_hex":""}}).as_object().unwrap() {
            b[k]=v.clone();
        }
        f.observation=json!({"schema":"climax.execution-observation/2","binding":b,"filesystem_uuid":uuid,
            "generation":generation,"object":object,"measured_verity_digest":b["verity_digest"],
            "mount":{"device":7,"mount_id":"24","boot_id":"00000000-0000-4000-8000-000000000001"}});
        f.plan["material_inputs"]=json!([{"ref":"climax.execution-binding/2/0","digest":hash(&b)}]);
        f.bind();f
    }
    fn new() -> Self {
        let corpus: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/conformance/climax/v1/corpus.json"
        ))
        .unwrap();
        let f = &corpus["fixtures"];
        let mut plan = f["plan"].clone();
        let target = json!({"principal":plan["identity"]["principal"],"run_as":{"ref":"uid-2201","generation":"1"},"uid":2201,"gid":2201,"groups":[],"workspace":{"path":"/var/lib/climax/workloads/alice","device":7,"inode":44},"control_roots":["/var/lib/climax/native","/var/lib/climax/material"]});
        let policy = json!({"schema":"climax.workload-launcher-policy/2","generation":"1","release_sha256":"e".repeat(64),"profile_sha256":raw_digest(PROFILE),"launcher_sha256":"a".repeat(64),"supervisors":[{"uid":2101,"gid":2101,"image_sha256":"b".repeat(64)}],"targets":[target],"host_runtime":[{"path":"/usr/lib/ld.so","sha256":"c".repeat(64)}]});
        let context = json!({"schema":"climax.workload-context/2","profile_sha256":raw_digest(PROFILE),"target":target});
        plan["identity"]["profile"] =
            json!({"ref":PROFILE_REF,"generation":"1","policy_digest":raw_digest(PROFILE)});
        plan["identity"]["run_as"] = target["run_as"].clone();
        plan["invocation"]["cwd"] =
            json!({"path":target["workspace"]["path"],"root_identity":raw_digest(b"7:44")});
        plan["invocation_digest"] = json!(digest("invocation", &plan["invocation"]).unwrap());
        plan["bounds"]["native_privilege"] = json!("host_user");
        plan["bounds"]["trust"] = json!("trusted_host");
        plan["bounds"]["run_as"] = target["run_as"]["ref"].clone();
        plan["bounds"]["profile_digest"] = json!(raw_digest(PROFILE));
        let b = json!({"schema":"climax.execution-binding/1","source_sha256":plan["invocation"]["commands"][0]["executable_digest"],"source_size":1234,"role":"executable","physical_object":{"device":7,"inode":55,"uid":2101,"gid":2101,"mode":365},"verity_digest":"f".repeat(64)});
        plan["material_inputs"] = json!([{"ref":"climax.execution-binding/1/0","digest":hash(&b)}]);
        let observation = json!({"schema":"climax.execution-observation/1","binding":b,"object":b["physical_object"],"measured_verity_digest":b["verity_digest"]});
        let permit = f["t1"].clone();
        let consumption = f["consumption"].clone();
        let mut result = Self {
            policy,
            context,
            plan,
            permit,
            consumption,
            observation,
        };
        result.bind();
        result
    }
    fn bind(&mut self) {
        for field in ["owner", "identity", "invocation_digest"] {
            self.permit[field] = self.plan[field].clone();
        }
        self.permit["plan_digest"] = json!(digest("plan", &self.plan).unwrap());
        self.permit["endpoint"] = self.plan["components"]["supervisor"].clone();
        self.consumption["owner"] = self.plan["owner"].clone();
        self.consumption["endpoint"] = self.permit["endpoint"].clone();
        self.consumption["attempt_id"] = self.permit["attempt_id"].clone();
        self.consumption["permit_digest"] = json!(digest("permit", &self.permit).unwrap());
    }
    fn deployment(&self) -> Value {
        json!({"schema":"climax.workload-deployment/1", "release_sha256":self.policy["release_sha256"],
            "policy_sha256":hash(&self.policy), "launcher_sha256":self.policy["launcher_sha256"],
            "supervisor_image_sha256":self.policy["supervisors"][0]["image_sha256"],
            "supervisor_uid":2101,"supervisor_gid":2101})
    }
    fn start(&self) -> Value {
        json!({"schema":"climax.workload-start/2","request_sha256":raw_digest(&self.request()),
            "deployment":self.deployment(),"profile_sha256":self.context["profile_sha256"],
            "plan_digest":digest("plan",&self.plan).unwrap(),"permit_digest":digest("permit",&self.permit).unwrap(),
            "consumption_digest":digest("consumption",&self.consumption).unwrap(),"command_index":0,
            "target":self.context["target"],"pid":42,"start_ticks":99,
            "denied_roots":self.context["target"]["control_roots"]})
    }
    fn request(&self) -> Vec<u8> {
        canonical(&json!({"schema":"climax.workload-launch/2","context":self.context,"deployment":self.deployment(),"plan_hex":hex(&canonical(&self.plan).unwrap()),"permit_hex":hex(&canonical(&self.permit).unwrap()),"consumption_hex":hex(&canonical(&self.consumption).unwrap()),"command_index":0,"execution":self.observation})).unwrap()
    }
    fn verify(&self) -> climax_helper::Result<Verified> {
        verify_request(
            &self.policy,
            &self.request(),
            2101,
            2101,
            &"b".repeat(64),
            1000,
        )
    }
}

#[test]
fn stable_material_binding_accepts_new_mount_evidence_without_reauthorizing_catalog() {
    let mut f=Fixture::stable();f.verify().unwrap();
    let material=f.plan["material_inputs"].clone();
    f.observation["mount"]=json!({"device":1799,"mount_id":"88","boot_id":"00000000-0000-4000-8000-000000000002"});
    f.observation["generation"]["device"]=json!(1799);f.observation["object"]["device"]=json!(1799);
    f.verify().unwrap();assert_eq!(f.plan["material_inputs"],material);
    for (path,value) in [("/object/inode",json!(999)),("/object/device",json!(7)),("/object/mode",json!(0o755)),
        ("/generation/device",json!(7)),("/filesystem_uuid",json!("e".repeat(32))),
        ("/mount/mount_id",json!(88)),("/mount/boot_id",json!("old")),("/schema",json!("climax.execution-observation/1"))] {
        let previous=f.observation.clone();*f.observation.pointer_mut(path).unwrap()=value;
        assert!(f.verify().is_err(),"{path}");f.observation=previous;
    }
    f.plan["material_inputs"][0]["ref"]=json!("climax.execution-binding/1/0");f.bind();assert!(f.verify().is_err());
}
#[test]
fn exact_peer_plan_consumption_material_and_run_as_are_required() {
    let f = Fixture::new();
    f.verify().unwrap();
    for (uid, gid, image) in [(2201, 2101, "b"), (2101, 2201, "b"), (2101, 2101, "d")] {
        assert!(
            verify_request(&f.policy, &f.request(), uid, gid, &image.repeat(64), 1000).is_err()
        );
    }
    assert!(verify_request(&f.policy, &f.request(), 2101, 2101, &"b".repeat(64), 100000).is_err());
}
#[test]
fn changing_any_authority_or_material_input_is_denied() {
    for case in 0..10 {
        let mut f = Fixture::new();
        match case {
            0 => f.plan["identity"]["principal"]["subject"] = json!("mallory"),
            1 => f.plan["identity"]["run_as"]["ref"] = json!("uid-0"),
            2 => f.plan["bounds"]["native_privilege"] = json!("host_root"),
            3 => f.plan["invocation"]["cwd"]["path"] = json!("/var/lib/climax/native"),
            4 => f.plan["invocation"]["commands"][0]["executable_digest"] = json!("0".repeat(64)),
            5 => f.observation["binding"]["physical_object"]["mode"] = json!(0o500),
            6 => f.context["profile_sha256"] = json!("0".repeat(64)),
            7 => f.consumption["possible_start"] = json!(false),
            8 => f.permit["attempt_id"] = json!("another-attempt"),
            9 => f.plan["bounds"]["limits"]["wall_ms"] = json!(10001),
            _ => unreachable!(),
        }
        if case == 5 {
            f.observation["object"] = f.observation["binding"]["physical_object"].clone();
            f.plan["material_inputs"][0]["digest"] = json!(hash(&f.observation["binding"]));
        }
        // Recommitting the plan does not confer permission for a different run-as,
        // path, image or profile, even to an otherwise authenticated native peer.
        if ![7, 8].contains(&case) {
            f.bind();
        }
        assert!(f.verify().is_err(), "case {case}");
    }
}
#[test]
fn installed_policy_rejects_same_uid_shared_groups_and_cross_principal_aliases() {
    for case in 0..9 {
        let mut f = Fixture::new();
        match case {
            0 => {
                f.policy["targets"][0]["uid"] = json!(2101);
                f.policy["targets"][0]["run_as"]["ref"] = json!("uid-2101");
            }
            1 => f.policy["targets"][0]["gid"] = json!(2101),
            2 => f.policy["targets"][0]["groups"] = json!([2101]),
            3 => {
                f.policy["targets"][0]["workspace"]["path"] = json!("/var/lib/climax/native/subdir")
            }
            4 => f.policy["targets"][0]["workspace"]["path"] = json!("/var/lib/../native"),
            5 => {
                let mut other = f.policy["targets"][0].clone();
                other["principal"]["subject"] = json!("bob");
                f.policy["targets"].as_array_mut().unwrap().push(other);
            }
            6 => {
                f.policy["targets"][0]["uid"] = json!(0);
                f.policy["targets"][0]["run_as"]["ref"] = json!("uid-0");
            }
            7 => f.policy["targets"][0]["root_shell"] = json!(true),
            8 => f.policy["supervisors"]
                .as_array_mut()
                .unwrap()
                .push(json!({"uid":2102,"gid":2102,"image_sha256":"d".repeat(64)})),
            _ => unreachable!(),
        };
        assert!(validate_policy(&f.policy).is_err(), "case {case}");
    }
}
#[test]
fn launch_cutoff_is_bound_to_this_boot_and_old_requests_remain_readable() {
    let f = Fixture::new();
    assert!(f.verify().unwrap().monotonic_end_ms.is_none());
    let mut q: Value = serde_json::from_slice(&f.request()).unwrap();
    q["schema"] = json!("climax.workload-launch/3");
    q["boot_id"] = json!(boot_id().unwrap());
    q["monotonic_end_ms"] = json!(monotonic_ms().unwrap() + 60_000);
    let verify = |q: &Value| verify_request(&f.policy, &canonical(q).unwrap(), 2101, 2101, &"b".repeat(64), 1000);
    assert_eq!(verify(&q).unwrap().monotonic_end_ms, q["monotonic_end_ms"].as_u64());
    let mut wrong_boot = q.clone();
    wrong_boot["boot_id"] = json!("different-boot");
    assert!(verify(&wrong_boot).is_err());
    q["monotonic_end_ms"] = json!(monotonic_ms().unwrap());
    assert!(verify(&q).is_err());
}

#[test]
fn empty_and_wrong_schema_requests_do_not_panic() {
    let f = Fixture::new();
    for raw in [
        b"{}".as_slice(),
        b"[]",
        b"null",
        b"{\"schema\":\"climax.workload-launch/2\"}",
    ] {
        assert!(verify_request(&f.policy, raw, 2101, 2101, &"b".repeat(64), 1000).is_err());
    }
}
#[test]
fn terminal_evidence_cannot_cross_pid_attempt_or_claim_unknown_cleanup() {
    let start = json!({"request_sha256":"a".repeat(64),"pid":42,"start_ticks":99});
    let complete = json!({"schema":"climax.workload-completion/1","request_sha256":"a".repeat(64),"pid":42,"start_ticks":99,"exit":"signal","exit_code":null,"cleanup":"proven","residue":"none","stop_requested":true,"signal_rounds":2,"reason":"cancel"});
    validate_completion(&complete, &start).unwrap();
    for (field, value) in [
        ("pid", json!(43)),
        ("start_ticks", json!(100)),
        ("request_sha256", json!("b".repeat(64))),
        ("cleanup", json!("unknown")),
        ("residue", json!("present")),
        ("exit_code", json!(0)),
        ("signal_rounds", json!(0)),
    ] {
        let mut bad = complete.clone();
        bad[field] = value;
        assert!(validate_completion(&bad, &start).is_err(), "{field}");
    }
}
#[test]
fn rejected_paths_never_open_fifo_symlink_or_shared_writable_custody() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let base = std::path::PathBuf::from(
        std::env::var_os("CLIMAX_TEST_ROOT").expect("task-owned test root"),
    );
    let root = base.join(format!("workload-custody-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = rustix::process::geteuid().as_raw();
    assert!(protected_path(&root, uid, true, true).is_ok());
    let file = root.join("image");
    fs::write(&file, b"test image").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(protected_path(&file, uid, false, true).is_ok());
    let link = root.join("alias");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(protected_path(&link, uid, false, true).is_err());
    let hard = root.join("hard");
    fs::hard_link(&file, &hard).unwrap();
    assert!(protected_path(&file, uid, false, true).is_err());
    assert!(protected_path(&file, uid, false, false).is_err());
    if uid != 0 {
        // Runtime mode does not turn an ordinary user's file into trusted OS.
        assert!(protected_host_runtime_path(&file).is_err());
    }
    let fifo = root.join("fifo");
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::RUSR).unwrap();
    assert!(protected_path(&fifo, uid, false, true).is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(protected_path(&file, uid, false, false).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires a root-owned protected CLIMAX_TEST_ROOT; never runs the privileged helper"]
fn root_host_runtime_hardlink_is_admitted_without_relaxing_policy_custody() {
    use std::{fs, io::Read, os::unix::fs::PermissionsExt};
    assert!(rustix::process::geteuid().is_root());
    let base = std::path::PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
    let root = base.join(format!("root-runtime-hardlinks-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("runtime");
    let alias = root.join("package-alias");
    fs::write(&path, b"pinned root runtime").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::hard_link(&path, &alias).unwrap();
    let mut file = protected_host_runtime_path(&path).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(raw_digest(&bytes), raw_digest(b"pinned root runtime"));
    assert_ne!(raw_digest(&bytes), raw_digest(b"unapproved runtime"));
    assert!(protected_path(&path, 0, false, false).is_err());
    assert!(protected_path(&path, 0, false, true).is_err());
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(protected_host_runtime_path(&path).is_err());
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o644)).unwrap();
    let symlink = root.join("symbolic-alias");
    std::os::unix::fs::symlink(&path, &symlink).unwrap();
    assert!(protected_host_runtime_path(&symlink).is_err());
    assert!(protected_host_runtime_path(&root).is_err());
    let fifo = root.join("fifo");
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::RUSR).unwrap();
    assert!(protected_host_runtime_path(&fifo).is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(protected_host_runtime_path(&path).is_err());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn unprivileged_launcher_entry_is_fail_closed_before_workload_effects() {
    if rustix::process::getuid().is_root() {
        return;
    }
    let error = climax_helper::workload::launcher::entry()
        .unwrap_err()
        .to_string();
    assert!(
        error == "workload_platform_not_qualified"
            || error == "workload_setuid_installation_required"
    );
}

#[test]
fn fixture_helper_cannot_claim_the_new_production_profile() {
    assert!(climax_linux::helper_profile(PROFILE_REF).is_err());
}

#[test]
fn code_only_release_change_keeps_identity_and_replays_recorded_completion() {
    let mut f = Fixture::new();
    let stable = canonical(&f.context).unwrap();
    let old = f.start();
    validate_evidence(&old, &f.context, &f.plan, &f.permit, &f.consumption, 0).unwrap();
    validate_current_evidence(&old, &f.deployment()).unwrap();
    let completion = json!({"schema":"climax.workload-completion/1","request_sha256":old["request_sha256"],
        "pid":42,"start_ticks":99,"exit":"zero","exit_code":0,"cleanup":"proven","residue":"none",
        "stop_requested":false,"signal_rounds":1,"reason":"exit"});
    validate_completion(&completion, &old).unwrap();
    f.policy["release_sha256"] = json!("1".repeat(64));
    f.policy["launcher_sha256"] = json!("2".repeat(64));
    f.policy["supervisors"][0]["image_sha256"] = json!("3".repeat(64));
    f.policy["generation"] = json!("2");
    assert_eq!(canonical(&f.context).unwrap(), stable);
    verify_request(&f.policy, &f.request(), 2101, 2101, &"3".repeat(64), 1000).unwrap();
    // No old policy/helper file or callback is available to structural replay.
    validate_evidence(&old, &f.context, &f.plan, &f.permit, &f.consumption, 0).unwrap();
    validate_completion(&completion, &old).unwrap();
    assert!(validate_current_evidence(&old, &f.deployment()).is_err());
    let new = f.start();
    validate_current_evidence(&new, &f.deployment()).unwrap();
    validate_evidence(&new, &f.context, &f.plan, &f.permit, &f.consumption, 0).unwrap();
    assert!(verify_request(&f.policy, &f.request(), 2101, 2101, &"b".repeat(64), 1000).is_err());
}
#[test]
fn recorded_measurements_are_required_but_cannot_authorize_current_or_changed_identity() {
    let f = Fixture::new();
    for field in [
        "release_sha256",
        "policy_sha256",
        "launcher_sha256",
        "supervisor_image_sha256",
    ] {
        let mut start = f.start();
        start["deployment"].as_object_mut().unwrap().remove(field);
        assert!(
            validate_evidence(&start, &f.context, &f.plan, &f.permit, &f.consumption, 0).is_err()
        );
    }
    for field in [
        "uid",
        "gid",
        "groups",
        "workspace",
        "control_roots",
        "run_as",
        "principal",
    ] {
        let mut changed = f.context.clone();
        changed["target"][field] = Value::Null;
        assert!(authorize_deployment(&f.policy, &changed, 2101, 2101, &"b".repeat(64)).is_err());
    }
    let mut request: Value = serde_json::from_slice(&f.request()).unwrap();
    request["deployment"]["release_sha256"] = json!("0".repeat(64));
    assert!(
        verify_request(
            &f.policy,
            &canonical(&request).unwrap(),
            2101,
            2101,
            &"b".repeat(64),
            1000
        )
        .is_err()
    );
}

#[test]
fn native_subject_workload_target_retains_exact_authority_identity() {
    let c: Value = serde_json::from_slice(include_bytes!(
        "../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let subject = &c["fixtures"]["native-subject"];
    let mut f = Fixture::new();
    f.context["target"]["principal"] = subject.clone();
    f.policy["targets"][0] = f.context["target"].clone();
    validate_context(&f.context).unwrap();
    validate_policy(&f.policy).unwrap();
    assert_eq!(f.context["target"]["principal"], *subject);
    assert_eq!(f.policy["targets"][0]["principal"], *subject);
    for bad in [
        Value::Null,
        json!({}),
        c["fixtures"]["principal"].clone(),
        json!({"schema":"climax.native-subject/2","authority_id":subject["authority_id"],"principal_id":subject["principal_id"]}),
        json!({"schema":"climax.native-subject/1","authority_id":"a","principal_id":subject["principal_id"]}),
        json!({"schema":"climax.native-subject/1","authority_id":subject["authority_id"],"principal_id":subject["principal_id"],"generation":"1"}),
        json!({"schema":"climax.native-subject/1","principal_id":subject["principal_id"]}),
    ] {
        let mut context = f.context.clone();
        context["target"]["principal"] = bad.clone();
        assert!(
            validate_context(&context).is_err(),
            "context accepted {bad}"
        );
        let mut policy = f.policy.clone();
        policy["targets"][0] = context["target"].clone();
        assert!(validate_policy(&policy).is_err(), "policy accepted {bad}");
    }
    // A change to either native identifier is a different stable target, never
    // an executable/deployment measurement that can be discarded on replay.
    for field in ["authority_id", "principal_id"] {
        let mut changed = f.context.clone();
        changed["target"]["principal"][field] = json!("c".repeat(32));
        validate_context(&changed).unwrap();
        assert_ne!(hash(&changed), hash(&f.context));
        assert_ne!(changed["target"], f.policy["targets"][0]);
        assert_eq!(
            authorize_deployment(&f.policy, &changed, 2101, 2101, &"b".repeat(64))
                .unwrap_err()
                .to_string(),
            "workload_policy_binding"
        );
    }
}

#[test]
fn workload_schema_uses_the_exact_native_subject_definition() {
    let schema: Value = serde_json::from_slice(include_bytes!(
        "../../../schemas/climax/v1/workload-launcher.schema.json"
    ))
    .unwrap();
    let native = climax_contracts::native::bundle();
    for name in ["native-id", "native-subject"] {
        assert_eq!(schema["$defs"][name], native["$defs"][name]);
    }
    assert_eq!(
        schema["$defs"]["target"]["properties"]["principal"]["oneOf"][1],
        json!({"$ref":"#/$defs/native-subject"})
    );
    assert_eq!(
        schema["$defs"]["context"]["properties"]["target"],
        schema["$defs"]["target"]
    );
    assert_eq!(
        schema["$defs"]["policy"]["properties"]["targets"]["items"],
        schema["$defs"]["target"]
    );
}

#[test]
fn actual_fresh_native_producer_target_validates_without_principal_conversion() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/climax/verity/test_native_subject.py");
    let output = std::process::Command::new("python3")
        .arg(script)
        .arg("--emit")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let produced: Value = serde_json::from_slice(&output.stdout).unwrap();
    let fresh = &produced["fresh_enrollment"];
    assert_eq!(fresh["schema"], "climax.packaged-native-host/2");
    assert!(fresh["components"]["pi"].is_null());
    assert_eq!(
        fresh["identity"]["principal"]["schema"],
        "climax.native-subject/1"
    );
    assert_eq!(
        fresh["workload"]["target"]["principal"],
        fresh["identity"]["principal"]
    );
    assert_eq!(
        produced["root_policy"]["targets"][0],
        fresh["workload"]["target"]
    );
    validate_context(&fresh["workload"]).unwrap();
    validate_policy(&produced["root_policy"]).unwrap();

    let mut f = Fixture::new();
    f.context["target"]["principal"] = fresh["identity"]["principal"].clone();
    f.plan["identity"]["principal"] = fresh["identity"]["principal"].clone();
    f.bind();
    validate_evidence(
        &f.start(),
        &f.context,
        &f.plan,
        &f.permit,
        &f.consumption,
        0,
    )
    .unwrap();
    for field in ["authority_id", "principal_id"] {
        let mut changed = f.plan.clone();
        changed["identity"]["principal"][field] = json!("c".repeat(32));
        let mut start = f.start();
        start["plan_digest"] = json!(digest("plan", &changed).unwrap());
        assert_eq!(
            validate_evidence(&start, &f.context, &changed, &f.permit, &f.consumption, 0)
                .unwrap_err()
                .to_string(),
            "workload_evidence_identity"
        );
    }
}
