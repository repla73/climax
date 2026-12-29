//! Focused f01 boundary unit tests. These do NOT prove packaged native execution;
//! that additionally requires the real broker, verity store and physical writer.
use super::*;
use climax_contracts::canonical::{digest, hex};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Fixture {
    root: PathBuf,
    plan: Value,
    external: Value,
    enrollment: Value,
    request: Value,
}
impl Fixture {
    fn new() -> Self {
        // This is an enrollment/authorization unit fixture, not a kernel or
        // installed-host qualification. Keep actual hostname binding intact.
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let hostname = hostname.trim();
        assert!(!hostname.is_empty());
        let task = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private test root"));
        crate::storage::check_root(&task).expect("owned canonical private test root");
        assert!(task.ancestors().all(|p| !p.is_symlink()));
        let root = task.join("f01-policy-boundary");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v1/corpus.json"
        ))
        .unwrap();
        let mut plan = corpus["fixtures"]["plan"].clone();
        plan["identity"]["profile"]["ref"] = json!("climax-host-user-verity-v1");
        plan["identity"]["profile"]["policy_digest"] = json!(raw_digest(disk::PROFILE));
        plan["identity"]["policy_epoch"] = json!("1");
        let mut external = plan.clone();
        external["identity"]["principal"]["subject"] = json!("external-fixture");
        external["identity"]["policy_epoch"] = json!("2");
        external["authority"]["grant"]["principal"] = external["identity"]["principal"].clone();
        external["authority"]["grant"]["policy_epoch"] = json!("2");
        let now = ipc::now_ms().unwrap();
        let enrollment = json!({
            "schema":"climax.host-enrollment/2", "hostname":hostname,
            "identity":plan["identity"], "components":plan["components"],
            "authority":plan["authority"], "workspace":root, "executables":[],
            "execution_store":null, "admissions":false, "new_retry_domain":true,
            "native_authorities":[{"identity":external["identity"],"authority":external["authority"]}],
            "external_identity":{
                "schema":"climax.external-identity-config/1", "policy_epoch":2,
                "fingerprint_key_id":"unused-unit-fixture", "not_before":0,
                "expires":now+60000, "providers":[], "bindings":[{
                    "principal":external["identity"]["principal"], "enabled":true,
                    "capabilities":{"read":true,"execute":true,"control":true},
                    "not_before":0,"expires":now+60000,
                    "targets":[{"project_id":external["identity"]["principal"]["project"],
                        "host_ref":external["identity"]["host_ref"],
                        "host_generation":external["identity"]["host_generation"]}]
                }]
            }
        });
        Self {
            root,
            plan,
            external,
            enrollment,
            request: corpus["fixtures"]["supervisor-request"].clone(),
        }
    }
    fn context(&self) -> SyntheticContext {
        let path = self.root.join("enrollment.json");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        disk::save(&path, &self.enrollment, true).unwrap();
        let context = json!({"schema":"climax.supervisor-context/1",
            "writer":self.plan["components"]["supervisor"],"peer":self.plan["components"]["broker"],
            "identity":self.plan["identity"],"root":self.root,
            "run_as":self.plan["identity"]["run_as"]["ref"],
            "profile_digest":self.plan["identity"]["profile"]["policy_digest"],
            "policy_enrollment":path,"policy_digest":raw_digest(&canonical(&self.enrollment).unwrap())});
        SyntheticContext::decode_production(&canonical(&context).unwrap()).unwrap()
    }
    fn call(&self, plan: &Value, action: &str) -> Vec<u8> {
        let mut request = self.request.clone();
        request["action"] = json!(action);
        request["plan_hex"] = json!(hex(&canonical(plan).unwrap()));
        request["plan_digest"] = json!(digest("plan", plan).unwrap());
        if action == "prepare" {
            request["permit_hex"] = Value::Null;
        }
        canonical(&json!({"schema":"climax.local-call/1",
            "sender":self.plan["components"]["broker"], "recipient":self.plan["components"]["supervisor"],
            "t0_hex":"", "request_hex":hex(&canonical(&request).unwrap()), "stdin_hex":""})).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn f01_native_lane_is_exact_and_external_revocation_stays_external() {
    let mut f = Fixture::new();
    let initial = f.context();
    for action in ["prepare", "start"] {
        assert_eq!(
            current_policy_identity(&initial, &f.call(&f.plan, action)).unwrap(),
            None
        );
        assert_eq!(
            current_policy_identity(&initial, &f.call(&f.external, action)).unwrap(),
            Some(f.external["identity"].clone())
        );
        for field in [
            "policy_epoch",
            "principal_generation",
            "membership_generation",
            "host_generation",
            "host_ref",
        ] {
            let mut bad = f.external.clone();
            bad["identity"][field] = json!("999");
            assert!(
                current_policy_identity(&initial, &f.call(&bad, action)).is_err(),
                "{field}"
            );
        }
        let mut partial = f.external.clone();
        partial["identity"]["principal"] = f.plan["identity"]["principal"].clone();
        assert!(
            current_policy_identity(&initial, &f.call(&partial, action)).is_err(),
            "principal-only match cannot select native lane"
        );
        let mut injected: Value = serde_json::from_slice(&f.call(&f.external, action)).unwrap();
        injected["lane"] = json!("native");
        assert!(current_policy_identity(&initial, &canonical(&injected).unwrap()).is_err());
    }
    let original = f.enrollment.clone();
    for mode in [
        "disabled",
        "removed",
        "no-execute",
        "expired",
        "wrong-grant",
        "wrong-target",
        "absent-authority",
    ] {
        f.enrollment = original.clone();
        match mode {
            "disabled" => {
                f.enrollment["external_identity"]["bindings"][0]["enabled"] = json!(false)
            }
            "removed" => f.enrollment["external_identity"]["bindings"] = json!([]),
            "no-execute" => {
                f.enrollment["external_identity"]["bindings"][0]["capabilities"]["execute"] =
                    json!(false)
            }
            "expired" => f.enrollment["external_identity"]["bindings"][0]["expires"] = json!(0),
            "wrong-grant" => {
                f.enrollment["native_authorities"][0]["authority"]["grant"]["principal"] =
                    f.plan["identity"]["principal"].clone()
            }
            "wrong-target" => {
                f.enrollment["external_identity"]["bindings"][0]["targets"][0]["project_id"] =
                    json!("foreign")
            }
            "absent-authority" => f.enrollment["native_authorities"] = json!([]),
            _ => unreachable!(),
        }
        let ctx = f.context();
        for action in ["prepare", "start"] {
            assert_eq!(
                current_policy_identity(&ctx, &f.call(&f.plan, action)).unwrap(),
                None,
                "{mode}"
            );
            assert!(
                current_policy_identity(&ctx, &f.call(&f.external, action)).is_err(),
                "{mode}"
            );
            assert!(
                current_policy_identity(&initial, &f.call(&f.plan, action)).is_err(),
                "unselected policy bytes still denied"
            );
        }
    }
    // Selected enrollment and the original native context must agree exactly.
    let mut ctx = f.context();
    ctx.value["identity"]["principal_generation"] = json!("999");
    assert!(current_policy_identity(&ctx, &f.call(&f.plan, "prepare")).is_err());
}

#[test]
fn physical_policy_is_timed_after_one_authenticated_read() {
    use climax_host_channel::online::CurrentPolicyReader;
    use std::cell::Cell;
    struct Reader<'a> {
        wall: &'a Cell<i64>,
        after: i64,
        calls: Cell<usize>,
    }
    impl CurrentPolicyReader for Reader<'_> {
        fn selected(&self) -> climax_host_channel::Result<Value> {
            self.calls.set(self.calls.get() + 1);
            self.wall.set(self.after);
            Ok(json!({"last_now_ms":101}))
        }
    }
    let wall = Cell::new(100);
    let reader = Reader { wall: &wall, after: 101, calls: Cell::new(0) };
    let (snapshot, time) = execution_snapshot(&reader, || Ok(wall.get())).unwrap();
    assert_eq!(time.now_ms, 101);
    assert_eq!(time.skew_ms, 0);
    assert_eq!(snapshot.selected().unwrap()["last_now_ms"], time.now_ms);
    assert_eq!(reader.calls.get(), 1);
    assert_eq!(time.contains(80, 101).unwrap_err(), "expired");
    time.contains(80, 102).unwrap();

    let reversed = Reader { wall: &wall, after: 99, calls: Cell::new(0) };
    assert!(matches!(execution_snapshot(&reversed, || Ok(wall.get())),
                     Err(e) if e == "untrusted_time"));
    assert_eq!(reversed.calls.get(), 1);
    // Do not adopt the broker's future time. The existing verifier must
    // receive the real local sample and reject a floor still ahead of it.
    let future = Reader { wall: &wall, after: 100, calls: Cell::new(0) };
    let (view, time) = execution_snapshot(&future, || Ok(wall.get())).unwrap();
    assert!(time.now_ms < view.selected().unwrap()["last_now_ms"].as_u64().unwrap());
}
