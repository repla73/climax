//! Supplementary read-only diagnostics. Never a dispatch or recovery admission.
use super::*;

pub(super) const SCHEMA: &str = "climax.packaged-readiness-diagnostic/1";
const CONTEXT: &str = "climax.readiness-context/1";
const OBSERVATION: &str = "climax.readiness-observation/1";

fn binding(runtime: &disk::RuntimePin) -> Result<Value> {
    // Full selected-image/custody checks; ABI drift is measured separately below.
    runtime.check()?;
    let value = runtime.value();
    validate(&value["release"], "digest")?;
    validate(&value["activation_digest"], "digest")?;
    Ok(json!({"release_sha256":value["release"], "activation_digest":value["activation_digest"]}))
}

fn target(e: &Value, supplied: &Value) -> Result<()> {
    n::validate(supplied, "target")?;
    let identity = &e["identity"];
    need(*supplied == json!({"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],
        "broker_ref":identity["broker"]["ref"],"broker_generation":identity["broker"]["generation"]}),
        "binding_mismatch")
}

fn context<S: DomainStore>(b: &Broker<S>, owner: &Value, target: &Value,
    key: &SigningKey, clock: az::Time) -> Result<Value>
{
    let signed = b.operation_context(owner, key, clock)?;
    let value = ipc::decode(&signed.payload)?;
    need(value["target"] == *target, "binding_mismatch")?;
    serde_json::to_value(signed).map_err(err)
}

/// Validate and authorize in disposable memory only. In particular a cancel
/// preview cannot invoke Local/Resources or publish its cancellation bookkeeping.
fn authorize<S: DomainStore>(b: &Broker<S>, q: &Value, publication: &climax_host_channel::online::Publication,
    lease: Option<&n::Record>, peer: &climax_host_channel::transport::AuthenticatedPeer,
    key: &SigningKey, clock: az::Time) -> Result<u64>
{
    let snapshot = b.store().snapshot()?;
    let revision = snapshot.revision();
    let mut preview = Broker::new(crate::store::MemoryStore::preview(snapshot)?);
    // Reuse signed update, exact target, issuer, monotonic revision and time checks.
    // The generated acknowledgement stays in memory and is NEVER sent.
    preview.apply_native_policy(revision, publication, lease, peer, key, clock)?;
    let selected = preview.store().snapshot()?;
    let policy = selected.native_policy().ok_or("unready")?;
    need(policy["trust"]["target"] == q["target"], "binding_mismatch")?;
    let current = uint(&policy["selected"]["update"]["control_revision"])?;
    match text(&q["kind"])? {
        "inventory" => {
            let request: climax_host_channel::online::ActionRequest =
                serde_json::from_value(q["request"].clone()).map_err(err)?;
            need(request.action == "inventory.read" && request.target == q["target"], "read_action_denied")?;
            let signed: climax_host_channel::Signed = serde_json::from_value(q["evidence"].clone()).map_err(err)?;
            preview.host_action_online(selected.revision(), &request, &signed, None, clock)?;
        },
        "control" => {
            let request = n::Record::from_value(q["request"].clone(), "ingress-control")?;
            need(["status", "collect", "cancel"].contains(&text(&request.value()["action"])?), "read_action_denied")?;
            let signed = n::Record::from_value(q["evidence"].clone(), "signed-evidence")?;
            need(signed.value()["kind"] == "online-authorization", "authentication")?;
            // Same original owner, actor, action, signature and fresh current
            // permission checks as normal control, without physical inspection.
            preview.control_online(selected.revision(), &request, &signed, clock)?;
        },
        _ => return Err("read_action_denied".into()),
    }
    Ok(current)
}

pub(super) async fn query<S: DomainStore>(b: &Broker<S>, e: &Value, runtime: &disk::RuntimePin,
    online: &Value, q: &Value, read_lane: bool) -> Result<Value>
{
    keys(q, &["schema", "action", "kind", "token", "target", "binding", "request", "evidence"])?;
    need(q["schema"] == SCHEMA, "unsupported_version")?;
    validate(&q["token"], "digest")?;
    target(e, &q["target"])?;
    need(["inventory", "control"].contains(&text(&q["kind"])?)
        && (!read_lane || q["kind"] == "inventory"), "read_action_denied")?;
    // Diagnostics never broaden this retained-store/recovery gate.
    runtime.require_recovery("original-owner-status/1", false)?;
    let selected = binding(runtime)?;
    if q["action"] == "context" {
        need(q["binding"].is_null() && q["evidence"].is_null(), "schema_invalid")?;
        let context = if q["kind"] == "control" {
            // This signed context stays on protected native/Authority lanes.
            // It is not permission, public output, or evidence of readiness.
            let key = signing(&online["signing_key"])?;
            context(b, &q["request"], &q["target"], &key,
                time(uint(&online["clock_uncertainty_ms"])?)?)?
        } else {
            need(q["request"].is_null(), "schema_invalid")?;
            Value::Null
        };
        need(binding(runtime)? == selected, "binding_mismatch")?;
        return Ok(json!({"schema":CONTEXT,"token":q["token"],"target":q["target"],
            "binding":selected,"context":context}));
    }
    need(q["action"] == "observe" && q["binding"] == selected, "binding_mismatch")?;
    super::super::admit_request(runtime, &json!({"schema":"climax.packaged-online-request/1",
        "action":q["kind"],"request":q["request"],"evidence":q["evidence"]}))?;
    let started = std::time::Instant::now();
    let (channel, publication, lease, key, clock) = publication(online).await?;
    let revision = authorize(b, q, &publication, lease.as_ref(), channel.peer(), &key, clock)?;
    // Dropping without Applied cannot acknowledge/select the preview on the host.
    drop(channel);
    need(started.elapsed() <= std::time::Duration::from_secs(1), "readiness_expired")?;
    need(binding(runtime)? == selected, "binding_mismatch")?;
    // Only this fresh measured negative is public. Never promote q/error text,
    // old selected-policy facts, old logs, or a transport failure into a reason.
    let negative = runtime.check_readiness(&["broker.history/1", "broker.native-policy/1"]);
    need(negative == Err("runtime_host_refresh_required".into()), "readiness_unavailable")?;
    need(binding(runtime)? == selected, "binding_mismatch")?;
    let observed = time(uint(&online["clock_uncertainty_ms"])?)?.now_ms;
    need(observed >= clock.now_ms && observed - clock.now_ms <= 1000, "readiness_expired")?;
    Ok(json!({"schema":OBSERVATION,"token":q["token"],"target":q["target"],
        "binding":selected,"request_digest":raw_digest(&canonical(&json!({
            "kind":q["kind"],"request":q["request"],"evidence":q["evidence"]}))?),
        "control_revision":revision,"observed_at_ms":observed,"expires_at_ms":observed + 1000,
        "policy_ready":false,"authority":"none","reason":"runtime_host_refresh_required"}))
}

#[cfg(test)]
#[path = "../../host-channel/tests/support/mod.rs"]
mod channel_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::host_binding_tests::history_fixture;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn diagnostic_context_is_exact_original_owner_and_target_without_store_changes() {
        let (broker, _) = history_fixture();
        let before = broker.store().snapshot().unwrap();
        let key = SigningKey::ephemeral().unwrap();
        let clock = az::Time { now_ms: 1000, skew_ms: 0 };
        // These expectations specify the conformance owner independently of
        // operation_context(), the implementation delegated to by context().
        let owner = json!({"runtime":"climax-target","broker_ref":"climax-broker-a",
            "broker_generation":"7","store_uuid":"broker-store-a",
            "store_generation":"1","operation_id":"operation-a"});
        let target = json!({"host_ref":"host-a","host_generation":"3",
            "broker_ref":"climax-broker-a","broker_generation":"7"});
        let actual: climax_host_channel::Signed = serde_json::from_value(
            context(&broker, &owner, &target, &key, clock).unwrap()).unwrap();
        let payload: Value = actual.verify(
            climax_host_channel::online::HISTORY_DOMAIN, &key.public_key()).unwrap();
        assert_eq!(payload.as_object().unwrap().len(), 8);
        assert_eq!(payload["schema"], "climax.operation-context/1");
        assert_eq!(payload["owner"], owner);
        assert_eq!(payload["initiator"], json!({"schema":"climax.native-subject/1",
            "authority_id":"a".repeat(32),"principal_id":"b".repeat(32)}));
        assert_eq!(payload["target"], target);
        assert_eq!(payload["workspace"], json!({"kind":"workspace","host_ref":"host-a",
            "host_generation":"3","workspace_ref":"workspace-a","workspace_generation":"4"}));
        assert_eq!(payload["not_before_ms"], 1000);
        assert_eq!(payload["expires_ms"], 31_000);
        assert_eq!(payload["plan_digest"], before.operation(&owner).unwrap().plan().digest());
        for field in ["operation_id", "store_uuid", "store_generation", "broker_ref", "broker_generation"] {
            let mut foreign = owner.clone();
            foreign[field] = json!(if field.ends_with("generation") { "2" } else { "foreign" });
            assert!(context(&broker, &foreign, &target, &key, clock).is_err());
        }
        for field in ["host_ref", "host_generation", "broker_ref", "broker_generation"] {
            let mut foreign = target.clone();
            foreign[field] = json!(if field.ends_with("generation") { "2" } else { "foreign" });
            assert!(context(&broker, &owner, &foreign, &key, clock).is_err());
        }
        assert_eq!(before, broker.store().snapshot().unwrap());
        assert!(before.operation(&owner).unwrap().attempts().is_empty());
    }

    #[test]
    fn target_tuple_is_closed_and_cannot_cross_enrollment() {
        let e = json!({"identity":{"host_ref":"host","host_generation":"1",
            "broker":{"ref":"broker","generation":"1"}}});
        let selected = json!({"host_ref":"host","host_generation":"1","broker_ref":"broker","broker_generation":"1"});
        target(&e, &selected).unwrap();
        for field in ["host_ref", "host_generation", "broker_ref", "broker_generation"] {
            let mut bad = selected.clone(); bad[field] = json!("2");
            assert!(target(&e, &bad).is_err());
        }
        let mut bad = selected.clone(); bad["secret"] = json!("private-marker");
        assert!(target(&e, &bad).is_err());
    }

    struct DisposableStoreRoot(PathBuf);
    impl DisposableStoreRoot {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!("readiness-authorization-{}-{}",
                std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for DisposableStoreRoot {
        fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); }
    }

    fn fixture_policy(f: &Value, key: &SigningKey, revision: u64, permit: bool) -> az::Policy {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../packages/workspace/tests/direct-production-native-vector.json")).unwrap();
        let mut value = vector["policy"].clone();
        value["installation"]["authority_id"] = f["principal"]["subject"]["authority_id"].clone();
        value["installation"]["signing_key"] = json!(key.public_key());
        value["installation"]["control_revision"] = json!(revision);
        value["members"] = json!({});
        value["members"][text(&f["principal"]["subject"]["principal_id"]).unwrap()] =
            json!({"principal":f["principal"],"membership":f["membership"]});
        value["links"] = json!({"login-a":f["login-link"]});
        // Policy snapshots retain lifecycle metadata around these wire contracts.
        value["profiles"] = json!({"profile-a":{"contract":f["provider-profile"],
            "retired":false,"successor":null,"changed_revision":revision,"overlap_expires_ms":null}});
        value["access"] = json!({});
        if permit {
            let mut access = f["access-binding"].clone();
            access["actions"] = json!(["execution.submit","operation.cancel","operation.read"]);
            value["access"]["access-a"] = access;
        }
        value["entitlements"] = json!({"entitlement-a":{"contract":f["execution-entitlement"],"revoked":false}});
        // External-profile actors must match the issuer's retained session exactly.
        let actor = &f["online-authorization"]["actor"];
        value["credentials"] = json!({});
        value["credentials"][text(&actor["application"]["session_ref"]).unwrap()] = actor.clone();
        az::Policy::new(value).unwrap()
    }

    fn fixture_update(f: &Value, key: &SigningKey, policy: &az::Policy,
        revision: u64, ceiling: &str) -> climax_host_channel::Signed
    {
        let update = json!({"schema":"climax.control-policy-update/1",
            "authority_id":f["principal"]["subject"]["authority_id"],"authority_generation":1,
            "control_revision":revision,"semantics":"climax.authorization/1",
            "policy_digest":policy.identity()["policy_digest"],"host":f["target"],
            "observed_ceiling_digest":ceiling,"mode":"online","offline_window_ms":1000,
            "maintenance":false,"affected":[]});
        key.sign("climax.control-policy-update/1", &update).unwrap()
    }

    fn signed_policy(f: &Value, key: &SigningKey, peer: &climax_host_channel::transport::AuthenticatedPeer,
        revision: u64, permit: bool, ceiling: &str) -> climax_host_channel::online::Publication
    {
        let policy = fixture_policy(f, key, revision, permit);
        climax_host_channel::online::Publication {
            schema: "climax.online-policy-publication/1".into(),
            channel_binding: peer.binding().into(),
            update: fixture_update(f, key, &policy, revision, ceiling),
            policy: Some(policy.value().clone()),
        }
    }

    fn signed_control(f: &Value, key: &SigningKey, policy: &az::Policy,
        owner: &Value, action: &str) -> Value
    {
        assert!(["status", "cancel"].contains(&action));
        let mut request = f["ingress-control"].clone();
        request["action"] = json!(action);
        request["owner"] = owner.clone();
        let mut evidence = f["online-authorization"].clone();
        evidence["id"] = json!(format!("readiness-{action}"));
        evidence["key_ref"] = json!(raw_digest(&key.public_key()));
        evidence["policy"] = policy.identity().clone();
        evidence["action"] = json!(if action == "cancel" { "operation.cancel" } else { "operation.read" });
        evidence["resource"] = json!({"kind":"operation","owner":owner});
        evidence["binding"] = json!({"kind":"control","request_contract":"climax.ingress-control/2","owner":owner,
            "request_id":request["request_id"],"cursor":request["cursor"],
            "request_digest":n::digest_v2("request", &request).unwrap()});
        evidence["entitlement"] = Value::Null;
        evidence["approval"] = json!("not_applicable");
        let request_record = n::Record::from_value(request.clone(), "ingress-control").unwrap();
        let evidence = n::Record::from_value(evidence, "online-authorization").unwrap();
        n::bind_control(&evidence, &request_record).unwrap();
        let evidence = climax_host_channel::sign_native(key, &evidence).unwrap();
        json!({"schema":SCHEMA,"action":"observe","kind":"control","token":"e".repeat(64),
            "target":f["target"],"binding":null,"request":request,"evidence":evidence.value()})
    }

    // One constructor supplies both the fast preflight and real integration.
    // The four negatives remain well-formed inputs, not schema rejection tests.
    fn control_fixtures(f: &Value, key: &SigningKey, current: &az::Policy,
        revoked: &az::Policy, owner: &Value) -> [Value; 6]
    {
        let mut foreign_owner = owner.clone(); foreign_owner["store_uuid"] = json!("foreign-store");
        let mut forged = signed_control(f, key, current, owner, "status");
        forged["evidence"]["signature_hex"] = json!("00".repeat(64));
        let mut wrong_target = signed_control(f, key, current, owner, "status");
        wrong_target["target"]["host_generation"] = json!("99");
        [signed_control(f, key, current, owner, "status"),
            signed_control(f, key, current, owner, "cancel"),
            signed_control(f, key, current, &foreign_owner, "status"),
            signed_control(f, key, revoked, owner, "status"), forged, wrong_target]
    }

    #[test]
    fn generated_signed_control_fixtures_validate_before_transport() {
        let f: Value = serde_json::from_str::<Value>(include_str!(
            "../../../tests/conformance/climax/v2/corpus.json")).unwrap()["fixtures"].clone();
        let key = SigningKey::ephemeral().unwrap();
        let retained = fixture_policy(&f, &key, 128, true);
        let current = fixture_policy(&f, &key, 132, true);
        let revoked = fixture_policy(&f, &key, 132, false);
        let clock = az::Time { now_ms: 10_000, skew_ms: 0 };
        // Schema/signature validation only; this digest is not a host trust grant.
        let ceiling = "c".repeat(64);
        for (policy, revision) in [(&retained, 128), (&current, 132), (&revoked, 132)] {
            let update = fixture_update(&f, &key, policy, revision, &ceiling);
            let value: Value = update.verify("climax.control-policy-update/1", &key.public_key()).unwrap();
            climax_host_channel::online::validate_update(&value).unwrap();
            assert_eq!(value["control_revision"], revision);
            assert_eq!(value["policy_digest"], policy.identity()["policy_digest"]);
            assert_eq!(value["host"], f["target"]);
            policy.actor(&f["online-authorization"]["actor"], clock).unwrap();
        }
        let fixtures = control_fixtures(&f, &key, &current, &revoked, &f["plan"]["owner"]);
        for (index, (label, q)) in ["status", "cancel", "foreign-owner", "revoked", "forged", "wrong-target"]
            .into_iter().zip(&fixtures).enumerate()
        {
            keys(q, &["schema", "action", "kind", "token", "target", "binding", "request", "evidence"]).unwrap();
            assert_eq!(q["schema"], SCHEMA, "{label}");
            assert_eq!(q["action"], "observe", "{label}");
            assert_eq!(q["kind"], "control", "{label}");
            assert!(q["binding"].is_null(), "{label}");
            validate(&q["token"], "digest").unwrap();
            n::validate(&q["target"], "target").unwrap();
            let request = n::Record::from_value(q["request"].clone(), "ingress-control").unwrap();
            let envelope = n::Record::from_value(q["evidence"].clone(), "signed-evidence").unwrap();
            let raw = unhex(text(&envelope.value()["payload_hex"]).unwrap()).unwrap();
            let evidence = n::Record::decode(&raw, "online-authorization", true)
                .unwrap_or_else(|error| panic!("{label} evidence: {error}"));
            n::bind_control(&evidence, &request).unwrap();
            let policy = if index == 3 { &revoked } else { &current };
            assert_eq!(&evidence.value()["policy"], policy.identity(), "{label}");
            assert_eq!(evidence.value()["target"], f["target"], "{label}");
            assert_eq!(q["target"] == f["target"], index != 5, "{label}");
            let verified = climax_host_channel::verify_native(&envelope, "online-authorization",
                &raw_digest(&key.public_key()), &key.public_key());
            if index == 4 {
                assert_eq!(verified.unwrap_err(), "authentication", "{label}");
            } else {
                assert_eq!(verified.unwrap(), evidence, "{label}");
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn current_signed_policy_authorizes_only_exact_owner_in_preview_without_durable_changes() {
        let root = DisposableStoreRoot::new();
        let path = root.0.join("store");
        let (original, _) = history_fixture();
        let initial = original.store().snapshot().unwrap();
        let component = initial.broker.clone();
        let mut store = SqliteStore::create_synthetic(&path, component.clone(), vec![], true).unwrap();
        // Existing validated synthetic genesis transition, never a live import.
        store.transaction(0, |state| { *state = initial; Ok(()) }).unwrap();
        let mut broker = Broker::new(store);
        let f: Value = serde_json::from_str::<Value>(include_str!(
            "../../../tests/conformance/climax/v2/corpus.json")).unwrap()["fixtures"].clone();
        let certificates = super::channel_fixture::Certificates::new();
        let (mut host, mut authority) = certificates.pair().await;
        let key = SigningKey::ephemeral().unwrap();
        let clock = az::Time { now_ms: 10_000, skew_ms: 0 };
        let (stream, _other) = UnixStream::pair().unwrap();
        let admin = LocalAdminPeer::from_stream(&stream).unwrap();
        let mut identity = f["identity"].clone();
        for field in ["principal","principal_generation","policy_epoch","membership_revision","authority_generation"] {
            identity.as_object_mut().unwrap().remove(field);
        }
        let profiles = json!([{"identity":identity,"ceiling":f["plan"]["bounds"],
            "workspace_ceiling":f["plan"]["bounds"],"run_as_ceiling":f["plan"]["bounds"]}]);
        broker.bootstrap_host(broker.store().snapshot().unwrap().revision(), &admin,
            profiles.clone(), &RecoverySecret::from_bytes([91;32])).unwrap();
        let ceiling = raw_digest(&canonical(&profiles).unwrap());
        let trust = json!({"authority_id":f["principal"]["subject"]["authority_id"],"authority_generation":"1",
            "key_ref":raw_digest(&key.public_key()),"public_key_hex":climax_contracts::canonical::hex(&key.public_key()),
            "channel_fingerprint":host.peer().fingerprint(),"target":f["target"],"enrollment_ceiling_digest":ceiling});
        broker.local_host_change(broker.store().snapshot().unwrap().revision(), 1, &admin, 1,
            LocalChange::Trust(trust)).unwrap();
        let retained = signed_policy(&f, &key, host.peer(), 128, true, &ceiling);
        let update: Value = retained.update.verify("climax.control-policy-update/1", &key.public_key()).unwrap();
        // Seed retained signed policy exactly as existing signed_read_fixture does.
        let revision = broker.store().snapshot().unwrap().revision();
        broker.store_mut().transaction(revision, |state| {
            let policy = state.native_policy.as_mut().unwrap();
            policy["selected"] = json!({"signed":retained.update,"update":update,"policy":retained.policy});
            policy["quarantine"] = json!(false);
            crate::host_admin::bump(policy)
        }).unwrap();
        let before = broker.store().snapshot().unwrap();
        let before_floor = broker.store().floor().unwrap();
        let owner = f["plan"]["owner"].clone();
        assert_eq!(before.native_policy().unwrap()["selected"]["update"]["control_revision"], 128);
        assert!(!before.operation(&owner).unwrap().cancel_requested());
        let current = signed_policy(&f, &key, host.peer(), 132, true, &ceiling);
        let message = Message::Policy(current);
        // Poll both ends: a complete signed policy exceeds the bounded duplex.
        let (sent, received) = tokio::join!(authority.send_online(&message), host.receive_online());
        sent.unwrap();
        let Message::Policy(current) = received.unwrap() else { panic!("signed policy required") };
        let revoked = signed_policy(&f, &key, host.peer(), 132, false, &ceiling);
        let current_policy = az::Policy::new(current.policy.clone().unwrap()).unwrap();
        let revoked_policy = az::Policy::new(revoked.policy.clone().unwrap()).unwrap();
        let [status, cancel, foreign, denied, forged, wrong_target] =
            control_fixtures(&f, &key, &current_policy, &revoked_policy, &owner);
        for (action, q) in [("status", &status), ("cancel", &cancel)] {
            assert_eq!(authorize(&broker, q, &current, None, host.peer(), &key, clock).unwrap(), 132);
            assert_eq!(broker.store().snapshot().unwrap(), before, "{action} changed retained durable state");
        }
        assert_eq!(authorize(&broker, &foreign, &current, None, host.peer(), &key, clock).unwrap_err(), "foreign_owner");
        assert_eq!(authorize(&broker, &denied, &revoked, None, host.peer(), &key, clock).unwrap_err(), "permission_denied");
        assert!(authorize(&broker, &forged, &current, None, host.peer(), &key, clock).is_err());
        assert_eq!(authorize(&broker, &wrong_target, &current, None, host.peer(), &key, clock).unwrap_err(), "binding_mismatch");
        assert_eq!(broker.store().snapshot().unwrap(), before);
        let after_floor = broker.store().floor().unwrap();
        assert_eq!((after_floor.revision,after_floor.sequence,after_floor.claims,after_floor.attempts,after_floor.digest),
            (before_floor.revision,before_floor.sequence,before_floor.claims,before_floor.attempts,before_floor.digest.clone()));
        // Transport teardown only; authorize() has no publication channel.
        drop(host);
        let closed = authority.receive_online().await;
        assert!(matches!(closed, Err("disconnected" | "protocol")),
            "transport teardown must observe peer closure, not a message or timeout: {closed:?}");
        drop(broker);
        let reopened = SqliteStore::open(&path, &component, &before_floor).unwrap();
        assert_eq!(reopened.snapshot().unwrap(), before, "preview changed persisted owner, cancellation or evidence state");
    }
}
