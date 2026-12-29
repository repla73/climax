//! Native contract decoding and commitments. No authentication, policy evaluation,
//! persistence, admission, or conversion of historical bytes happens here.
use crate::{
    Result,
    canonical::{canonical, committed, digest, hex, parse, unhex},
    schema,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// A generation-bound commitment to Home's original run/call reference.
/// This is a routing hint only. Authority must authenticate the service profile.
pub fn home_call(retry: &Value) -> Option<&str> {
    let (generation, nonce) = retry["key"].as_str()?.strip_prefix("g-")?.split_once('.')?;
    let digest = nonce.strip_prefix("mh1-")?;
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    (retry["namespace"] == "configured-command" && generation.len() == 64
        && digest.len() == 48 && hex(generation) && hex(digest)).then_some(digest)
}

pub const HOME_CALL: &str = "home-call-";
pub const HOME_RELEASE: &str = "home-release-";

pub fn home_release(request: &Value) -> bool {
    // This explicit retirement reference is independent of output delivery.
    // It remains usable after native stream storage has been retired.
    request["action"] == "status" && request["cursor"] == 0
        && request["auth_evidence_ref"].as_str().is_some_and(|id| id.starts_with("pih-"))
        && request["request_id"].as_str().is_some_and(|id| id.starts_with(HOME_RELEASE))
}

pub fn bundle() -> &'static Value {
    static BUNDLE: OnceLock<Value> = OnceLock::new();
    BUNDLE
        .get_or_init(|| serde_json::from_slice(crate::NATIVE_SCHEMA_BYTES).expect("native schema"))
}
fn need(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or("schema_invalid")
}
fn number(v: &Value) -> Result<i64> {
    v.as_i64().ok_or("schema_invalid")
}

/// New roles only. Invocation and output deliberately retain their v1 domains.
pub const DOMAINS: &[&str] = &[
    "authority-evidence",
    "request",
    "plan",
    "retry-slot",
    "permit",
    "consumption",
    "receipt",
    "settlement",
    "prestart",
    "dependencies",
    "online-authorization",
    "identity-attestation",
    "policy-lease",
    "policy-projection",
    "lease-derivation",
    "legacy-link",
    "retry-links",
    "retry-claims",
    "retry-fence",
    "delegation",
    "local-fence",
    "m12-delegated-route",
    "m12-host-evidence",
];
pub fn digest_v2(domain: &str, value: &Value) -> Result<String> {
    need(DOMAINS.contains(&domain), "unsupported_version")?;
    let mut h = Sha256::new();
    h.update(format!("Climax\0{domain}\0v2\0").as_bytes());
    h.update(canonical(value)?);
    Ok(hex(&h.finalize()))
}
/// Passed explicitly to the existing M12 signer/verifier; never token-selected trust.
pub fn signature_domain(definition: &str) -> Result<&'static str> {
    match definition {
        "online-authorization" => Ok("climax.native.online-authorization/1"),
        "identity-attestation" => Ok("climax.native.identity-attestation/1"),
        "policy-lease" => Ok("climax.native.policy-lease/1"),
        "delegation" => Ok("climax.native.delegation/2"),
        "m12-delegated-route" => Ok("climax.native.m12-delegated-route/2"),
        "m12-host-evidence" => Ok("climax.native.m12-host-evidence/2"),
        "helper-authorization" => Ok("climax.native.helper-authorization/2"),
        "local-fence" => Ok("climax.native.local-fence/2"),
        _ => Err("unsupported_version"),
    }
}
pub fn signature_preimage(raw: &[u8], definition: &str) -> Result<Vec<u8>> {
    Record::decode(raw, definition, true)?;
    let mut out = signature_domain(definition)?.as_bytes().to_vec();
    out.push(0);
    out.extend(raw);
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    definition: String,
    value: Value,
    bytes: Vec<u8>,
}
impl Record {
    pub fn decode(raw: &[u8], definition: &str, is_committed: bool) -> Result<Self> {
        let value = if is_committed {
            committed(raw)?
        } else {
            parse(raw)?
        };
        validate(&value, definition)?;
        Ok(Self {
            definition: definition.into(),
            value,
            bytes: raw.to_vec(),
        })
    }
    pub fn from_value(value: Value, definition: &str) -> Result<Self> {
        Self::decode(&canonical(&value)?, definition, true)
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn original_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn definition(&self) -> &str {
        &self.definition
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionedRecord {
    Historical(schema::Record),
    Native(Record),
}
/// Match an exact declared tag, including the accepted entitlement union.
/// This selects a decoder only; the entire record is still validated below.
pub(crate) fn has_version(definition: &Value, actual: &Value) -> bool {
    definition.pointer("/properties/schema/const") == Some(actual)
        || definition.get("oneOf").and_then(Value::as_array).is_some_and(|variants| {
            variants.iter().any(|v| v.pointer("/properties/schema/const") == Some(actual))
        })
}
/// Exact dispatch, preserving bytes. No prefix matching and no v1-to-native conversion.
pub fn decode_versioned(
    raw: &[u8],
    definition: &str,
    is_committed: bool,
) -> Result<VersionedRecord> {
    let v = if is_committed {
        committed(raw)?
    } else {
        parse(raw)?
    };
    let actual = v.get("schema").ok_or("unsupported_version")?;
    if schema::bundle()["$defs"][definition].pointer("/properties/schema/const") == Some(actual) {
        return schema::Record::decode(raw, definition, is_committed)
            .map(VersionedRecord::Historical);
    }
    if has_version(&bundle()["$defs"][definition], actual) {
        return Record::decode(raw, definition, is_committed).map(VersionedRecord::Native);
    }
    Err("unsupported_version")
}

fn actor_policy(actor: &Value, policy: &Value) -> Result<()> {
    need(
        actor["subject"]["authority_id"] == policy["authority_id"],
        "binding_mismatch",
    )
}
fn validity(v: &Value, ceiling: Option<i64>, maximum: i64) -> Result<()> {
    let issued = number(&v["issued_ms"])?;
    let start = number(&v["not_before_ms"])?;
    let end = number(&v["expires_ms"])?;
    need(
        start <= issued && issued < end && end - start <= maximum,
        "binding_mismatch",
    )?;
    if let Some(expiry) = ceiling {
        need(end <= expiry, "binding_mismatch")?;
    }
    Ok(())
}
fn execution(entitlement: &Value, actor: &Value, target: &Value) -> Result<()> {
    need(
        entitlement["subject"] == actor["subject"] && entitlement["target"] == *target,
        "binding_mismatch",
    )?;
    need(
        actor["credential_ceiling"]
            .as_array()
            .ok_or("schema_invalid")?
            .contains(&json!("execution.submit")),
        "binding_mismatch",
    )
}
fn target_of(identity: &Value) -> Value {
    json!({"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],
        "broker_ref":identity["broker"]["ref"],"broker_generation":identity["broker"]["generation"]})
}
fn request(value: &Value) -> Result<()> {
    need(value["bounds"]["lifetime"]["kind"] != "until_revoked", "authority_denied")?;
    need(
        value["retry"]["principal"] == value["target_identity"]["principal"]
            && value["retry"]["scope"] == value["bounds"]["scope"]
            && value["retry"]["request_contract"] == value["schema"],
        "binding_mismatch",
    )
}
fn native_hex(v: &Value, field: &str, definition: &str) -> Result<Option<Record>> {
    if v[field].is_null() {
        return Ok(None);
    }
    Record::decode(&unhex(text(&v[field])?)?, definition, true).map(Some)
}
fn projection(value: &Value) -> Result<()> {
    use std::collections::BTreeSet;
    let mut subjects = BTreeSet::new();
    for p in value["principals"].as_array().unwrap() {
        need(
            subjects.insert(canonical(&p["subject"])?),
            "binding_mismatch",
        )?;
    }
    let mut profile_ids = BTreeSet::new();
    for p in value["profiles"].as_array().unwrap() {
        need(profile_ids.insert(text(&p["id"])?), "binding_mismatch")?;
    }
    let mut accounts = BTreeSet::new();
    let mut members = BTreeSet::new();
    for kind in ["memberships", "links", "access", "entitlements"] {
        let mut ids = BTreeSet::new();
        for row in value[kind].as_array().unwrap() {
            need(
                subjects.contains(&canonical(&row["subject"])?),
                "binding_mismatch",
            )?;
            if kind == "memberships" {
                need(
                    members.insert(canonical(&row["subject"])?),
                    "binding_mismatch",
                )?;
            } else {
                need(ids.insert(text(&row["id"])?), "binding_mismatch")?;
            }
            if kind == "links" {
                need(
                    accounts.insert(canonical(&row["account"])?),
                    "binding_mismatch",
                )?;
                for id in row["profile_ids"].as_array().unwrap() {
                    need(profile_ids.contains(text(id)?), "binding_mismatch")?;
                }
            }
            if kind == "access" {
                for id in row["entitlement_ids"].as_array().unwrap() {
                    need(
                        value["entitlements"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|e| e["id"] == *id && e["subject"] == row["subject"]),
                        "binding_mismatch",
                    )?;
                }
            }
        }
    }
    need(subjects == members, "binding_mismatch")
}
/// Structural and internal consistency checks only. A current-policy verifier is mandatory at use.
pub fn validate(value: &Value, definition: &str) -> Result<()> {
    schema::validate_bundle(value, definition, bundle())?;
    semantics(value, definition)
}
fn semantics(v: &Value, definition: &str) -> Result<()> {
    // Check nested typed definitions through their schemas (including schema-less snapshots).
    fn walk(v: &Value, s: &Value) -> Result<()> {
        if let Some(reference) = s["$ref"].as_str() {
            if let Some(name) = reference.strip_prefix("#/$defs/") {
                return semantics(v, name);
            }
            return Ok(()); // Frozen v1 referenced types were already validated structurally.
        }
        if let Some(props) = s["properties"].as_object() {
            for (k, sub) in props {
                if let Some(child) = v.get(k) {
                    walk(child, sub)?;
                }
            }
        }
        if let Some(a) = v.as_array()
            && let Some(items) = s.get("items")
        {
            for child in a {
                walk(child, items)?;
            }
        }
        if let Some(variants) = s["oneOf"].as_array() {
            // Select the already validated branch; never interpret all union alternatives.
            for variant in variants {
                if schema::valid(v, variant, false, bundle())? {
                    walk(v, variant)?;
                }
            }
        }
        Ok(())
    }
    walk(v, &bundle()["$defs"][definition])?;
    match definition {
        "public-request" => request(v)?,
        "execution-entitlement" => {
            need(
                crate::validity::entitlement(v)?.contains(0, v["not_before_ms"].as_u64().ok_or("schema_invalid")?, 0).is_ok(),
                "binding_mismatch",
            )?;
            need(
                v["bounds"]["scope"]["host_ref"] == v["target"]["host_ref"],
                "binding_mismatch",
            )?;
            need(
                v["resource"]["host_ref"] == v["target"]["host_ref"]
                    && v["resource"]["host_generation"] == v["target"]["host_generation"],
                "binding_mismatch",
            )?;
            need(
                v["resource"]["kind"] == v["bounds"]["scope"]["kind"],
                "binding_mismatch",
            )?;
            if v["resource"]["kind"] == "workspace" {
                need(
                    v["resource"]["workspace_ref"] == v["bounds"]["scope"]["workspace_ref"],
                    "binding_mismatch",
                )?;
            }
        }
        "access-binding" => {
            if v["actions"].as_array().unwrap().iter().any(|a| a=="files.read" || a=="files.write") {
                need(v["resource"]["kind"]=="workspace" && v["initiator"]=="any",
                     "binding_mismatch")?;
            }
            let execute = v["actions"]
                .as_array()
                .unwrap()
                .contains(&json!("execution.submit"));
            need(
                execute != v["entitlement_ids"].as_array().unwrap().is_empty(),
                "binding_mismatch",
            )?;
            if v["initiator"] == "self" {
                need(
                    v["actions"].as_array().unwrap().iter().all(|a| {
                        [
                            json!("operation.read"),
                            json!("operation.output.read"),
                            json!("operation.cancel"),
                        ]
                        .contains(a)
                    }),
                    "binding_mismatch",
                )?;
            }
        }
        "authority_snapshot" => {
            actor_policy(&v["actor"], &v["policy"])?;
            execution(&v["entitlement"], &v["actor"], &v["entitlement"]["target"])?;
        }
        "plan" => {
            let a = &v["authority"];
            let i = &v["identity"];
            let actor = &a["actor"];
            need(
                i["principal"] == actor["subject"]
                    && i["principal_generation"] == actor["principal_generation"]
                    && i["membership_revision"] == actor["membership_revision"]
                    && i["authority_generation"] == a["policy"]["authority_generation"],
                "binding_mismatch",
            )?;
            execution(&a["entitlement"], actor, &target_of(i))?;
            need(
                v["retry"]["principal"] == i["principal"]
                    && v["retry"]["scope"] == v["bounds"]["scope"]
                    && v["retry"]["request_contract"] == "climax.public-request/2",
                "binding_mismatch",
            )?;
            need(
                v["invocation_digest"] == digest("invocation", &v["invocation"])?,
                "binding_mismatch",
            )?;
            need(
                v["owner"]["operation_id"] == v["operation_id"]
                    && v["owner"]["broker_ref"] == i["broker"]["ref"]
                    && v["owner"]["broker_generation"] == i["broker"]["generation"],
                "binding_mismatch",
            )?;
        }
        "online-authorization" => {
            actor_policy(&v["actor"], &v["policy"])?;
            validity(
                &v["validity"],
                Some(number(&v["actor"]["credential_expires_ms"])?),
                60_000,
            )?;
            need(
                v["actor"]["credential_ceiling"]
                    .as_array()
                    .unwrap()
                    .contains(&v["action"]),
                "binding_mismatch",
            )?;
            if v["action"] == "execution.submit" {
                need(
                    !v["entitlement"].is_null() && v["binding"]["kind"] != "control",
                    "binding_mismatch",
                )?;
                execution(&v["entitlement"], &v["actor"], &v["target"])?;
                need(
                    v["approval"] == v["entitlement"]["approval"]
                        && v["resource"] == v["entitlement"]["resource"],
                    "binding_mismatch",
                )?;
                if v["approval"] == "exact_plan" {
                    need(v["binding"]["kind"] == "plan", "binding_mismatch")?;
                }
            } else {
                need(
                    v["entitlement"].is_null()
                        && v["approval"] == "not_applicable"
                        && v["binding"]["kind"] == "control"
                        && v["resource"]["kind"] == "operation"
                        && v["resource"]["owner"] == v["binding"]["owner"],
                    "binding_mismatch",
                )?;
                need(
                    [
                        "operation.read",
                        "operation.output.read",
                        "operation.cancel",
                    ]
                    .contains(&text(&v["action"])?),
                    "binding_mismatch",
                )?;
            }
        }
        "identity-attestation" => {
            actor_policy(&v["actor"], &v["policy"])?;
            validity(
                &v["validity"],
                Some(number(&v["actor"]["credential_expires_ms"])?),
                number(&v["offline_window_ms"])?,
            )?;
        }
        "policy-projection" => projection(v)?,
        "policy-lease" => {
            for p in v["projection"]["principals"].as_array().unwrap() {
                need(
                    p["subject"]["authority_id"] == v["policy"]["authority_id"],
                    "binding_mismatch",
                )?;
            }
            for e in v["projection"]["entitlements"].as_array().unwrap() {
                need(e["target"] == v["target"], "binding_mismatch")?;
            }
            validity(&v["validity"], None, number(&v["offline_window_ms"])?)?;
            need(
                v["projection_digest"] == digest_v2("policy-projection", &v["projection"])?,
                "binding_mismatch",
            )?;
        }
        "lease-derivation" => {
            actor_policy(&v["actor"], &v["policy"])?;
            execution(&v["entitlement"], &v["actor"], &v["target"])?;
        }
        "delegation" => {
            actor_policy(&v["actor"], &v["issuer"])?;
            execution(&v["entitlement"], &v["actor"], &v["target"])?;
            validity(
                &v["validity"],
                Some(number(&v["actor"]["credential_expires_ms"])?),
                60_000,
            )?;
        }
        "signed-evidence" => {
            let record =
                native_hex(v, "payload_hex", text(&v["kind"])?)?.ok_or("schema_invalid")?;
            signature_domain(record.definition())?;
            need(
                record.value()["key_ref"] == v["key_ref"],
                "binding_mismatch",
            )?;
        }
        "ingress-request" => {
            let request =
                native_hex(v, "request_hex", "public-request")?.ok_or("schema_invalid")?;
            let target = &request.value()["target_identity"];
            need(
                v["route"]["host_ref"] == target["host_ref"]
                    && v["route"]["host_generation"] == target["host_generation"],
                "binding_mismatch",
            )?;
        }
        "supervisor-request" | "pi-request" | "helper-authorization" => {
            let plan = native_hex(v, "plan_hex", "plan")?.ok_or("schema_invalid")?;
            let p = plan.value();
            need(
                v["plan_digest"] == digest_v2("plan", p)? && v["owner"] == p["owner"],
                "binding_mismatch",
            )?;
            let evidence = native_hex(v, "authority_evidence_hex", "signed-evidence")?
                .ok_or("schema_invalid")?;
            let payload = native_hex(
                evidence.value(),
                "payload_hex",
                text(&evidence.value()["kind"])?,
            )?
            .ok_or("schema_invalid")?;
            let e = payload.value();
            let a = &p["authority"];
            let derivation = native_hex(v, "lease_derivation_hex", "lease-derivation")?;
            match payload.definition() {
                "online-authorization" => {
                    need(
                        derivation.is_none() && a["evidence_kind"] == "online",
                        "binding_mismatch",
                    )?;
                    evidence_plan(e, p)?;
                }
                "policy-lease" => {
                    let derived = derivation.as_ref().ok_or("binding_mismatch")?.value();
                    need(
                        a["evidence_kind"] == "bounded_offline"
                            && e["id"] == a["evidence_id"]
                            && e["policy"] == a["policy"]
                            && e["target"] == target_of(&p["identity"])
                            && derived["lease_id"] == e["id"]
                            && derived["lease_digest"] == digest_v2("policy-lease", e)?
                            && derived["policy"] == e["policy"]
                            && derived["actor"] == a["actor"]
                            && derived["target"] == e["target"]
                            && derived["entitlement"] == a["entitlement"]
                            && derived["binding"]["request_digest"] == p["request_fingerprint"],
                        "binding_mismatch",
                    )?;
                    if derived["binding"]["kind"] == "plan" {
                        need(
                            derived["binding"]["plan_digest"] == digest_v2("plan", p)?,
                            "binding_mismatch",
                        )?;
                    }
                }
                _ => return Err("binding_mismatch"), // Identity proof alone is never action authority.
            }
            if let Some(t) = native_hex(v, "permit_hex", "t1")? {
                let t = t.value();
                need(
                    t["plan_digest"] == v["plan_digest"]
                        && t["owner"] == v["owner"]
                        && t["identity"] == p["identity"]
                        && t["attempt_id"] == v["attempt_id"]
                        && t["authority_evidence_digest"]
                            == digest_v2("authority-evidence", evidence.value())?,
                    "binding_mismatch",
                )?;
                let expected = derivation
                    .as_ref()
                    .map(|d| digest_v2("lease-derivation", d.value()))
                    .transpose()?;
                need(
                    t["lease_derivation_digest"]
                        == serde_json::to_value(expected).map_err(|_| "schema_invalid")?,
                    "binding_mismatch",
                )?;
                if definition == "helper-authorization" {
                    need(t["endpoint"] == v["audience"], "binding_mismatch")?;
                }
            }
            native_hex(v, "delegation_hex", "delegation")?;
        }
        "coordinator-route" => {
            let d = native_hex(v, "delegation_hex", "delegation")?.ok_or("schema_invalid")?;
            let d = d.value();
            need(
                d["issuer"] == v["policy"]
                    && d["target"] == v["target"]
                    && d["parent_operation"] == v["parent_operation"]
                    && d["child_operation"] == v["child_operation"]
                    && d["plan_digest"] == v["plan_digest"]
                    && d["dependencies_digest"] == digest_v2("dependencies", &v["dependencies"])?,
                "binding_mismatch",
            )?;
        }
        "local-call" => {
            native_hex(v, "t0_hex", "t0")?;
            native_hex(v, "request_hex", "supervisor-request")?;
        }
        "local-fence-request" => {
            native_hex(v, "plan_hex", "plan")?;
            native_hex(v, "t0_hex", "t0")?;
            if v["kind"] == "retry" {
                native_hex(v, "permit_hex", "t1")?.ok_or("binding_mismatch")?;
                need(
                    v["disposition"].is_null()
                        && !v["query_contract"].is_null()
                        && !v["absent_predicate"].is_null(),
                    "binding_mismatch",
                )?;
            } else {
                need(
                    v["permit_hex"].is_null()
                        && v["query_contract"].is_null()
                        && v["absent_predicate"].is_null()
                        && !v["disposition"].is_null(),
                    "binding_mismatch",
                )?;
            }
        }
        "local-reply" => {
            need(
                v["result"].is_null() != v["error"].is_null(),
                "binding_mismatch",
            )?;
        }
        "m12-message" => {
            need(
                v["body"]["kind"]
                    == if v["kind"] == "delegation" {
                        "m12-delegated-route"
                    } else {
                        "m12-host-evidence"
                    },
                "binding_mismatch",
            )?;
        }
        "m12-delegated-route" => {
            need(
                v["policy"] == v["route"]["policy"] && v["target"] == v["route"]["target"],
                "binding_mismatch",
            )?;
        }
        "m12-host-evidence" => {
            let t = native_hex(v, "t2_hex", "t2")?.ok_or("schema_invalid")?;
            need(
                t.value()["plan_digest"] == v["plan_digest"]
                    && t.value()["owner"]["operation_id"] == v["child"],
                "binding_mismatch",
            )?;
        }
        "host-control-request" => {
            if v["action"] == "submit" {
                let request =
                    native_hex(v, "request_hex", "public-request")?.ok_or("schema_invalid")?;
                need(
                    v["owner"].is_null()
                        && v["target"] == target_of(&request.value()["target_identity"]),
                    "binding_mismatch",
                )?;
            } else {
                need(
                    v["target"].is_null() && v["request_hex"].is_null() && !v["owner"].is_null(),
                    "binding_mismatch",
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}
/// Check original request and candidate plan without evaluating permissions.
pub fn request_plan(request: &Record, plan: &Record) -> Result<()> {
    need(
        request.definition() == "public-request" && plan.definition() == "plan",
        "schema_invalid",
    )?;
    need(
        plan.value()["request_fingerprint"] == digest_v2("request", request.value())?
            && plan.value()["retry"] == request.value()["retry"]
            && plan.value()["identity"] == request.value()["target_identity"],
        "binding_mismatch",
    )
}
/// Non-circular exact online-evidence binding. Authentication/current-policy checks are external.
pub fn bind_online(evidence: &Record, request: &Record, plan: &Record) -> Result<()> {
    need(
        evidence.definition() == "online-authorization",
        "schema_invalid",
    )?;
    request_plan(request, plan)?;
    evidence_plan(evidence.value(), plan.value())
}
fn evidence_plan(e: &Value, p: &Value) -> Result<()> {
    let a = &p["authority"];
    need(
        e["action"] == "execution.submit"
            && e["id"] == a["evidence_id"]
            && a["evidence_kind"] == "online"
            && e["policy"] == a["policy"]
            && e["actor"] == a["actor"]
            && e["entitlement"] == a["entitlement"]
            && e["target"] == target_of(&p["identity"])
            && e["binding"]["request_digest"] == p["request_fingerprint"],
        "binding_mismatch",
    )?;
    if e["binding"]["kind"] == "plan" {
        need(
            e["binding"]["plan_digest"] == digest_v2("plan", p)?,
            "binding_mismatch",
        )?;
    }
    Ok(())
}
/// Exact non-execution request binding. This is neither authentication nor current disclosure policy.
pub fn bind_control(evidence: &Record, request: &Record) -> Result<()> {
    need(
        evidence.definition() == "online-authorization"
            && request.definition() == "ingress-control",
        "schema_invalid",
    )?;
    let e = evidence.value();
    let q = request.value();
    let action = match text(&q["action"])? {
        "status" => "operation.read",
        "collect" => "operation.output.read",
        "cancel" => "operation.cancel",
        _ => return Err("unsupported_version"),
    };
    need(
        e["action"] == action
            && e["actor"]["subject"] == q["actor"]
            && e["binding"]["kind"] == "control"
            && e["binding"]["request_digest"] == digest_v2("request", q)?
            && e["binding"]["owner"] == q["owner"]
            && e["binding"]["request_id"] == q["request_id"]
            && e["binding"]["cursor"] == q["cursor"]
            && e["target"]["broker_ref"] == q["owner"]["broker_ref"]
            && e["target"]["broker_generation"] == q["owner"]["broker_generation"],
        "binding_mismatch",
    )
}

/// Detect persisted grants and ceilings without interpreting names or opaque data as authority.
pub fn has_file_actions(binding: &serde_json::Value) -> bool {
    ["actions", "assignable_actions", "credential_ceiling"].iter().any(|key| {
        binding[*key].as_array().is_some_and(|actions| actions.iter()
            .any(|a| matches!(a.as_str(), Some("files.read" | "files.write"))))
    })
}
