//! Versioned native host messages over the existing pinned mTLS transport.
use crate::Signed;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub schema: String,
    pub channel_binding: String,
    pub update: Signed,
    pub policy: Option<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub enum Message {
    Policy(Publication),
    BoundedPolicy { publication: Publication, lease: Value },
    Applied(Signed),
}

pub const ACTION_DOMAIN: &str = "climax.native.host-action/1";
pub const HISTORY_DOMAIN: &str = "climax.native.operation-context/1";
/// Non-execution host actions have their own closed message/domain. They cannot
/// be decoded as execution evidence or satisfy a native T0/T1 carrier.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub schema: String,
    pub request_id: String,
    pub action: String,
    pub resource: Value,
    pub target: Value,
    pub change: Option<HostChange>,
    // The authorization commits to the content digest, never the file bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileAction>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostChange {
    pub expected_revision: u64,
    pub delegation_generation: u64,
    pub successor_digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileAction {
    Status { original: String },
    List { prefix: String, after: String },
    Read { name: String },
    Create { name: String, digest: String },
    Replace { name: String, digest: String, expected: String },
    Delete { name: String, expected: String },
}

pub const FILE_BYTES: usize = 16384;

impl FileAction {
    pub fn action(&self) -> &'static str {
        match self {
            Self::List { .. } | Self::Read { .. } => "files.read",
            _ => "files.write",
        }
    }

    pub fn validate(&self) -> crate::Result<()> {
        use crate::require;
        let leaf = |name: &str| {
            !name.is_empty() && name.len() <= 128 && !name.starts_with('.')
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        let hash = |s: &str| climax_contracts::schema::validate(&serde_json::json!(s), "digest");
        let name = match self {
            Self::Status { original } => return climax_contracts::schema::validate(&serde_json::json!(original), "id"),
            Self::List { prefix, after } => return require(
                (prefix.is_empty() || leaf(prefix)) && (after.is_empty() || leaf(after)),
                "invalid_file_name",
            ),
            Self::Read { name } => name,
            Self::Create { name, digest } => { hash(digest)?; name }
            Self::Replace { name, digest, expected } => { hash(digest)?; hash(expected)?; name }
            Self::Delete { name, expected } => { hash(expected)?; name }
        };
        require(leaf(name), "invalid_file_name")
    }
}

impl ActionRequest {
    pub fn validate(&self) -> crate::Result<()> {
        use crate::require;
        use climax_contracts::{native, schema};
        use serde_json::json;
        require(
            self.schema == "climax.host-action-request/1",
            "unsupported_version",
        )?;
        schema::validate(&json!(self.request_id), "id")?;
        native::validate(&self.target, "target")?;
        native::validate(&self.resource, "resource")?;
        if let Some(file) = &self.file {
            file.validate()?;
            return require(
                self.action == file.action() && self.change.is_none()
                    && self.resource["kind"] == "workspace"
                    && self.resource["host_ref"] == self.target["host_ref"]
                    && self.resource["host_generation"] == self.target["host_generation"],
                "binding_mismatch",
            );
        }
        require(
            ["inventory.read", "host.policy.manage"].contains(&self.action.as_str())
                && self.resource["kind"] == "host"
                && self.resource["host_ref"] == self.target["host_ref"]
                && self.resource["host_generation"] == self.target["host_generation"],
            "binding_mismatch",
        )?;
        require(
            self.change.is_some() == (self.action == "host.policy.manage"),
            "binding_mismatch",
        )?;
        if let Some(c) = &self.change {
            schema::validate(&json!(c.successor_digest), "digest")?;
            require(
                c.expected_revision > 0 && c.delegation_generation > 0,
                "schema_invalid",
            )?;
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActionAuthorization {
    pub schema: String,
    pub id: String,
    pub key_ref: String,
    pub policy: Value,
    pub actor: Value,
    pub request: ActionRequest,
    pub request_digest: String,
    pub issued_ms: u64,
    pub not_before_ms: u64,
    pub expires_ms: u64,
}
impl ActionAuthorization {
    pub fn validate(&self) -> crate::Result<()> {
        use crate::require;
        use climax_contracts::{native, schema};
        use serde_json::json;
        require(
            self.schema == "climax.host-action-authorization/1",
            "unsupported_version",
        )?;
        self.request.validate()?;
        native::validate(&self.policy, "policy-identity")?;
        native::validate(&self.actor, "actor")?;
        schema::validate(&json!(self.id), "id")?;
        schema::validate(&json!(self.key_ref), "id")?;
        require(
            self.request_digest == crate::hash(&crate::encode(&self.request)?)
                && self.actor["subject"]["authority_id"] == self.policy["authority_id"]
                && self.not_before_ms <= self.issued_ms
                && self.issued_ms < self.expires_ms
                && self.expires_ms - self.not_before_ms <= 60_000
                && self.expires_ms
                    <= self.actor["credential_expires_ms"]
                        .as_u64()
                        .ok_or("schema_invalid")?,
            "binding_mismatch",
        )
    }
}

/// Closed S2 update shape shared by the broker and physical policy reader.
pub fn validate_update(update: &Value) -> crate::Result<()> {
    use crate::require;
    use climax_contracts::{native, schema};
    let fields = [
        "schema",
        "authority_id",
        "authority_generation",
        "control_revision",
        "semantics",
        "policy_digest",
        "host",
        "observed_ceiling_digest",
        "mode",
        "offline_window_ms",
        "maintenance",
        "affected",
    ];
    require(
        update
            .as_object()
            .is_some_and(|o| o.len() == fields.len() && fields.iter().all(|k| o.contains_key(*k))),
        "schema_invalid",
    )?;
    require(
        update["schema"] == "climax.control-policy-update/1"
            && update["semantics"] == "climax.authorization/1",
        "unsupported_version",
    )?;
    for k in ["authority_generation", "control_revision"] {
        require(
            update[k]
                .as_u64()
                .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n)),
            "schema_invalid",
        )?;
    }
    native::validate(&update["host"], "target")?;
    schema::validate(&update["policy_digest"], "digest")?;
    schema::validate(&update["observed_ceiling_digest"], "digest")?;
    require(
        update["maintenance"].is_boolean()
            && ["online", "bounded_offline"]
                .iter()
                .any(|m| update["mode"] == *m)
            && update["offline_window_ms"]
                .as_u64()
                .is_some_and(|n| (1000..=86_400_000).contains(&n))
            && update["affected"]
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string)),
        "schema_invalid",
    )?;
    Ok(())
}

pub fn execution_policy_view(value: &Value) -> Value {
    serde_json::json!({"trust":value["trust"],"selected":value["selected"],"quarantine":value["quarantine"],
        "revision":value["revision"],"profiles":value["profiles"],"last_now_ms":value["last_now_ms"],"offline":value["offline"],"offline_runtime_digest":value["offline_runtime_digest"]})
}

/// Implemented by a protected local broker-policy reader. Its result must come
/// from the selected broker revision, never a request payload or saved plan.
pub trait CurrentPolicyReader {
    fn selected(&self) -> crate::Result<Value>;
}
/// Fresh verification result has no deserializer or public field constructor.
pub struct VerifiedExecution {
    identity: Value,
    plan_digest: String,
}
impl VerifiedExecution {
    pub fn identity(&self) -> &Value {
        &self.identity
    }
    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }
}
pub fn verify_execution(
    reader: &impl CurrentPolicyReader,
    request: &climax_contracts::native::Record,
    time: climax_contracts::authorization::Time,
) -> crate::Result<VerifiedExecution> {
    use crate::{require, verify_native};
    use climax_contracts::{authorization as az, canonical::unhex, native as n};
    require(
        ["supervisor-request", "helper-authorization"].contains(&request.definition()),
        "schema_invalid",
    )?;
    let q = request.value();
    let p = n::Record::decode(
        &unhex(q["plan_hex"].as_str().ok_or("schema_invalid")?)?,
        "plan",
        true,
    )?;
    let p = p.value();
    let view = reader.selected()?;
    let trust = &view["trust"];
    let selected = &view["selected"];
    let signed: Signed =
        serde_json::from_value(selected["signed"].clone()).map_err(|_| "schema_invalid")?;
    let key = unhex(trust["public_key_hex"].as_str().ok_or("authentication")?)?;
    let update: Value = signed.verify("climax.control-policy-update/1", &key)?;
    validate_update(&update)?;
    let policy = az::Policy::new(selected["policy"].clone())?;
    require(
        policy.value()["installation"]["signing_key"] == serde_json::json!(key)
            && policy.value()["installation"]["mode"] == update["mode"],
        "binding_mismatch",
    )?;
    require(
        view["quarantine"] == false
            && update == selected["update"]
            && update["maintenance"] == false
            && (update["mode"] == "online" || update["mode"] == "bounded_offline")
            && update["authority_id"] == trust["authority_id"]
            && update["authority_generation"]
                .as_u64()
                .map(|n| n.to_string())
                .as_deref()
                == trust["authority_generation"].as_str()
            && update["policy_digest"] == policy.identity()["policy_digest"]
            && policy.identity()["authority_id"] == trust["authority_id"]
            && policy.identity()["authority_generation"] == trust["authority_generation"]
            && update["semantics"] == "climax.authorization/1"
            && update["observed_ceiling_digest"] == trust["enrollment_ceiling_digest"]
            && update["host"] == trust["target"]
            && update["control_revision"]
                .as_u64()
                .map(|n| n.to_string())
                .as_deref()
                == policy.identity()["control_revision"].as_str()
            && view["revision"].as_u64().map(|n| n.to_string()).as_deref()
                == p["identity"]["policy_epoch"].as_str(),
        "stale_policy",
    )?;
    require(
        time.now_ms >= view["last_now_ms"].as_u64().ok_or("untrusted_time")?,
        "untrusted_time",
    )?;
    let envelope = n::Record::decode(
        &unhex(
            q["authority_evidence_hex"]
                .as_str()
                .ok_or("schema_invalid")?,
        )?,
        "signed-evidence",
        true,
    )?;
    let offline=p["authority"]["evidence_kind"]=="bounded_offline";
    let e=if offline {
        let selected=n::Record::from_value(view["offline"]["lease"].clone(),"signed-evidence")?;
        require(view["offline_runtime_digest"]==crate::hash(selected.original_bytes()),"online_renewal_required")?;
        crate::offline::lease(&view,&selected,time)?;
        crate::offline::lease(&view,&envelope,time)?
    }else{
        require(update["mode"]=="online","stale_policy")?;
        verify_native(&envelope,"online-authorization",trust["key_ref"].as_str().ok_or("authentication")?,&key)?
    };
    require(
        e.value()["policy"] == *policy.identity() && e.value()["target"] == trust["target"],
        "stale_policy",
    )?;
    let v = &e.value()["validity"];
    time.contains(
        v["not_before_ms"].as_u64().ok_or("schema_invalid")?,
        v["expires_ms"].as_u64().ok_or("schema_invalid")?,
    )?;
    let a = &p["authority"];
    time.within_plan(p)?;
    let decision = policy.authorize(az::Input {
        actor: &a["actor"],
        action: "execution.submit",
        resource: if offline {&a["entitlement"]["resource"]}else{&e.value()["resource"]},
        history: None,
        execution: Some(az::Execution {
            target: &trust["target"],
            bounds: &p["bounds"],
        }),
        time,
    })?;
    require(
        decision.entitlement.as_ref() == Some(&a["entitlement"]),
        "authority_denied",
    )?;
    let profiles = view["profiles"].as_array().ok_or("schema_invalid")?;
    let mut found = 0;
    for r in profiles {
        if [
            "host_ref",
            "host_generation",
            "workspace",
            "run_as",
            "profile",
            "broker",
        ]
        .iter()
        .all(|k| r["identity"][*k] == p["identity"][*k])
        {
            found += 1;
            for (snapshot, field) in [
                ("local_ceiling", "ceiling"),
                ("workspace_ceiling", "workspace_ceiling"),
                ("run_as_ceiling", "run_as_ceiling"),
            ] {
                require(a[snapshot] == r[field], "host_ceiling")?;
                az::within(&p["bounds"], &r[field])?;
            }
        }
    }
    require(found == 1, "unready")?;
    az::check_native_plan(
        p,
        &p["identity"],
        time.now_ms.try_into().map_err(|_| "untrusted_time")?,
        true,
        !offline && e.value()["binding"]["kind"] == "plan",
    )?;
    if !q["permit_hex"].is_null() {
        let permit = n::Record::decode(
            &unhex(q["permit_hex"].as_str().ok_or("schema_invalid")?)?,
            "t1",
            true,
        )?;
        let t = permit.value();
        time.contains(
            t["not_before_ms"].as_u64().ok_or("schema_invalid")?,
            t["expires_ms"].as_u64().ok_or("schema_invalid")?,
        )?;
        require(
            t["expires_ms"].as_u64() <= v["expires_ms"].as_u64()
                && t["expires_ms"].as_u64() <= a["actor"]["credential_expires_ms"].as_u64(),
            "expired",
        )?;
    }
    Ok(VerifiedExecution {
        identity: p["identity"].clone(),
        plan_digest: n::digest_v2("plan", p)?,
    })
}
