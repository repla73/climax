//! In-memory replay of the exact production event validator. No privileged
//! launcher, ext4 filesystem or real workload execution is simulated as qualified.
use super::*;
use climax_helper::workload as helper;

pub(crate) struct Fixture {
    pub(crate) ctx: SyntheticContext,
    plan: Value,
    t0: Value,
    permit: Value,
    observation: Value,
    pub(crate) policy: Value,
}
fn sha(v: &Value) -> String {
    raw_digest(&canonical(v).unwrap())
}
impl Fixture {
    pub(crate) fn new(operation: &str) -> Self {
        let corpus: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/conformance/climax/v1/corpus.json"
        ))
        .unwrap();
        let mut plan = corpus["fixtures"]["plan"].clone();
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let profile = raw_digest(helper::PROFILE);
        let target = json!({"principal":plan["identity"]["principal"],"run_as":{"ref":format!("uid-{}",uid+10000),"generation":"1"},
            "uid":uid+10000,"gid":gid+10000,"groups":[],"workspace":{"path":"/var/lib/climax/workload","device":7,"inode":44},
            "control_roots":["/var/lib/climax/native","/var/lib/climax/material","/var/lib/climax/control"]});
        let context =
            json!({"schema":"climax.workload-context/2","profile_sha256":profile,"target":target});
        plan["operation_id"] = json!(operation);
        plan["owner"]["operation_id"] = json!(operation);
        plan["retry"]["key"] = json!(operation);
        plan["identity"]["profile"] =
            json!({"ref":helper::PROFILE_REF,"generation":"1","policy_digest":profile});
        plan["identity"]["run_as"] = target["run_as"].clone();
        plan["identity"]["workspace"]["root_identity"] = json!(raw_digest(b"7:44"));
        plan["invocation"]["cwd"] =
            json!({"path":target["workspace"]["path"],"root_identity":raw_digest(b"7:44")});
        plan["invocation"]["commands"][0]["executable"] =
            json!("/var/lib/climax/material/generations/g1/tool");
        plan["invocation_digest"] = json!(digest("invocation", &plan["invocation"]).unwrap());
        plan["bounds"]["native_privilege"] = json!("host_user");
        plan["bounds"]["trust"] = json!("trusted_host");
        plan["bounds"]["run_as"] = target["run_as"]["ref"].clone();
        plan["bounds"]["profile_digest"] = json!(profile);
        plan["bounds"]["limits"]["memory_bytes"] = json!(67108864);
        plan["authority"]["grant"]["ceiling"] = plan["bounds"].clone();
        for field in ["local_ceiling", "workspace_ceiling", "run_as_ceiling"] {
            plan["authority"][field] = plan["bounds"].clone();
        }
        let physical = json!({"device":7,"inode":50,"uid":uid,"gid":gid,"mode":0o700});
        let object_physical = json!({"device":7,"inode":51,"uid":uid,"gid":gid,"mode":0o555});
        let object = json!({"source_sha256":plan["invocation"]["commands"][0]["executable_digest"],"source_size":1234,"role":"executable",
            "verity":{"version":1,"algorithm":"sha256","block_size":4096,"salt_hex":""},"verity_digest":"f".repeat(64)});
        let authority = json!({"schema":"climax.execution-authority/1","root":"/var/lib/climax/material","control":"/var/lib/climax/control",
            "head_sha256":"c".repeat(64),"sequence":1,
            "policy":{"schema":"climax.execution-store/2","object_mode":0o555,"store_id":"test","filesystem_profile":"ext4-verity-v1",
                "filesystem_uuid":"d".repeat(32),"root_identity":physical,"control_identity":physical,"lease_identity":physical},
            "generation":{"schema":"climax.execution-generation/1","store_id":"test","generation_id":"g1","candidate_sha256":"e".repeat(64),"compatibility":"test","objects":{"tool":object}},
            "physical":{"generation":physical,"manifest":physical,"objects":{"tool":object_physical}}});
        let b = json!({"schema":"climax.execution-binding/1","store_id":"test","generation_id":"g1",
            "generation_sha256":sha(&authority["generation"]),"candidate_sha256":"e".repeat(64),"activation_sha256":"c".repeat(64),"object_id":"tool",
            "policy_sha256":sha(&authority["policy"]),"filesystem_uuid":"d".repeat(32),"physical_generation":physical,"physical_object":object_physical,
            "source_sha256":object["source_sha256"],"source_size":object["source_size"],"role":object["role"],"verity":object["verity"],"verity_digest":object["verity_digest"]});
        plan["material_inputs"] = json!([{"ref":"climax.execution-binding/1/0","digest":sha(&b)}]);
        let observation = json!({"schema":"climax.execution-observation/1","binding":b,"filesystem_uuid":b["filesystem_uuid"],
            "generation":physical,"object":object_physical,"measured_verity_digest":object["verity_digest"]});
        let mut t0 = corpus["fixtures"]["t0"].clone();
        let mut permit = corpus["fixtures"]["t1"].clone();
        for record in [&mut t0, &mut permit] {
            record["owner"] = plan["owner"].clone();
            record["identity"] = plan["identity"].clone();
            record["plan_digest"] = json!(digest("plan", &plan).unwrap());
            record["invocation_digest"] = plan["invocation_digest"].clone();
        }
        t0["retry_slot"] = json!(d::retry_slot(&plan["retry"]).unwrap());
        permit["attempt_id"] = json!(operation);
        permit["nonce"] = json!(format!("nonce-{operation}"));
        let value = json!({"schema":"climax.supervisor-context/1","writer":plan["components"]["supervisor"],"peer":plan["components"]["broker"],
            "identity":plan["identity"],"root":"/var/lib/climax/native","run_as":target["run_as"]["ref"],"profile_digest":profile,
            "workload":context,"execution_store":authority});
        let ctx = SyntheticContext::decode_production(&canonical(&value).unwrap()).unwrap();
        let policy = json!({"schema":"climax.workload-launcher-policy/2","generation":"1","release_sha256":"1".repeat(64),
            "profile_sha256":profile,"launcher_sha256":"2".repeat(64),"supervisors":[{"uid":uid,"gid":gid,"image_sha256":"3".repeat(64)}],
            "targets":[target],"host_runtime":[{"path":"/usr/lib/ld.so","sha256":"4".repeat(64)}]});
        Self {
            ctx,
            plan,
            t0,
            permit,
            observation,
            policy,
        }
    }
    pub(crate) fn at_root(mut self, root: &std::path::Path) -> Self {
        let mut value = self.ctx.value().clone();
        value["root"] = json!(root);
        value["workload"]["target"]["control_roots"][0] = json!(root);
        self.policy["targets"][0] = value["workload"]["target"].clone();
        self.ctx = SyntheticContext::decode_production(&canonical(&value).unwrap()).unwrap();
        self
    }
    fn deployment(&self) -> Value {
        helper::authorize_deployment(
            &self.policy,
            &self.ctx.value()["workload"],
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            self.policy["supervisors"][0]["image_sha256"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }
    pub(crate) fn prepare(&self) -> Value {
        json!({"kind":"prepare","plan_hex":hex(&canonical(&self.plan).unwrap()),"t0_hex":hex(&canonical(&self.t0).unwrap()),"attempt_id":self.permit["attempt_id"]})
    }
    fn consume(&self, now: u64) -> Value {
        json!({"kind":"consume","key":self.key(),"permit_hex":hex(&canonical(&self.permit).unwrap()),"now_ms":now})
    }
    pub(crate) fn key(&self) -> String {
        key(
            &self.plan["owner"],
            self.permit["attempt_id"].as_str().unwrap(),
        )
        .unwrap()
    }
    pub(crate) fn complete(&self, state: &mut State, events: &mut Vec<Value>) {
        let append = |state: &mut State, events: &mut Vec<Value>, event: Value| {
            state.apply(state.sequence + 1, &event, &self.ctx).unwrap();
            events.push(event);
        };
        append(state, events, self.prepare());
        append(state, events, self.consume(1000));
        let consumption = state
            .attempt(&self.key())
            .unwrap()
            .consumption
            .as_ref()
            .unwrap()
            .value();
        let start = json!({"schema":"climax.workload-start/2","request_sha256":raw_digest(self.key().as_bytes()),"deployment":self.deployment(),
            "profile_sha256":self.ctx.value()["workload"]["profile_sha256"],"plan_digest":digest("plan",&self.plan).unwrap(),
            "permit_digest":digest("permit",&self.permit).unwrap(),"consumption_digest":digest("consumption",consumption).unwrap(),
            "command_index":0,"target":self.ctx.value()["workload"]["target"],"pid":42,"start_ticks":99,
            "denied_roots":self.ctx.value()["workload"]["target"]["control_roots"]});
        helper::validate_current_evidence(&start, &self.deployment()).unwrap();
        append(
            state,
            events,
            json!({"kind":"native","key":self.key(),"command_index":0,
            "identity":{"pid":41,"start_ticks":98,"boot_id":"test-boot","supervisor_pid":40,"execution":self.observation,"workload":start}}),
        );
        let completion = json!({"schema":"climax.workload-completion/1","request_sha256":start["request_sha256"],"pid":42,"start_ticks":99,
            "exit":"zero","exit_code":0,"cleanup":"proven","residue":"none","stop_requested":false,"signal_rounds":1,"reason":"exit"});
        append(
            state,
            events,
            json!({"kind":"command_exit","key":self.key(),"command_index":0,"exit":"zero","exit_code":0,"workload":completion}),
        );
        let mut facts = state
            .attempt(&self.key())
            .unwrap()
            .receipt
            .as_ref()
            .unwrap()
            .value()["facts"]
            .clone();
        facts["exit"] = json!("zero");
        facts["command_exit_codes"] = json!([0]);
        facts["output"] = json!("proven");
        facts["cleanup"] = json!("proven");
        facts["residue"] = json!("none");
        append(
            state,
            events,
            json!({"kind":"observe","key":self.key(),"facts":facts,"state":"exited"}),
        );
    }
}
#[test]
fn completed_journal_replays_then_new_release_executes_without_changing_stable_context() {
    let old = Fixture::new("operation-old");
    let stable = old.ctx.durable_value();
    let mut state = State::default();
    let mut events = vec![];
    old.complete(&mut state, &mut events);
    assert!(state.attempt(&old.key()).unwrap().finished());
    let prior_receipt = state.attempt(&old.key()).unwrap().receipt.clone();
    let mut next = Fixture::new("operation-new");
    next.policy["release_sha256"] = json!("5".repeat(64));
    next.policy["launcher_sha256"] = json!("6".repeat(64));
    next.policy["supervisors"][0]["image_sha256"] = json!("7".repeat(64));
    next.policy["generation"] = json!("2");
    assert_eq!(next.ctx.durable_value(), stable);
    let mut reopened = State::default();
    for event in &events {
        reopened
            .apply(reopened.sequence + 1, event, &next.ctx)
            .unwrap();
    }
    assert_eq!(reopened.attempt(&old.key()).unwrap().receipt, prior_receipt);
    assert!(
        helper::validate_current_evidence(&events[2]["identity"]["workload"], &next.deployment())
            .is_err()
    );
    next.complete(&mut reopened, &mut events);
    assert!(reopened.attempt(&next.key()).unwrap().finished());
    assert_eq!(reopened.permits.len(), 2);
}
#[test]
fn changed_or_expired_current_rights_do_not_consume_after_code_update() {
    for expired in [false, true] {
        let fixture = Fixture::new(if expired { "expired" } else { "revoked" });
        let mut state = State::default();
        state.apply(1, &fixture.prepare(), &fixture.ctx).unwrap();
        let mut event = fixture.consume(if expired { 8000 } else { 1000 });
        if !expired {
            let mut identity = fixture.plan["identity"].clone();
            identity["principal_generation"] = json!("99");
            event["current_identity"] = identity;
        }
        assert!(state.apply(2, &event, &fixture.ctx).is_err());
        assert!(state.permits.is_empty());
        assert!(state.nonces.is_empty());
        assert!(state.attempt(&fixture.key()).unwrap().consumption.is_none());
    }
}
