//! Pure fixed authorization over one complete ControlAuthority policy image.
//! Authentication and selecting/protecting the image belong to the callers.
use crate::{
    Result,
    canonical::{raw_digest, unhex},
    native,
    schema::validate,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Internal classification; the public authorization error remains unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorRejection {
    MissingPublishedCredential,
    Rejected(&'static str),
}
impl From<&'static str> for ActorRejection {
    fn from(value: &'static str) -> Self { Self::Rejected(value) }
}
impl ActorRejection {
    pub fn public_error(self) -> &'static str {
        match self { Self::MissingPublishedCredential => "authentication", Self::Rejected(error) => error }
    }
}

/// An absent row is a candidate for a protected retained-operation resolver,
/// never fresh admission authority. There is no deserializer or field constructor.
pub struct MissingPublishedCredential<'a> {
    policy: &'a Policy,
    actor: &'a Value,
    time: Time,
}
impl MissingPublishedCredential<'_> {
    /// Pure original-time re-evaluation only. The native policy-application owner
    /// must first verify the existing operation and its signed renewal fact.
    /// This result cannot supply a credential, signed admission, T0 or T1.
    pub fn authorize_retained_execution(&self, input: Input<'_>) -> Result<Decision> {
        require(input.action == "execution.submit" && input.actor == self.actor
            && input.time.now_ms == self.time.now_ms && input.time.skew_ms == self.time.skew_ms,
            "binding_mismatch")?;
        self.policy.actor_inner(input.actor, input.time, true).map_err(ActorRejection::public_error)?;
        self.policy.authorize_checked_actor(input)
    }
}
fn require(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn keys(v: &Value, fields: &[&str]) -> Result<()> {
    require(
        v.as_object()
            .is_some_and(|o| o.len() == fields.len() && fields.iter().all(|k| o.contains_key(*k))),
        "schema_invalid",
    )
}
fn arr(v: &Value) -> &[Value] {
    v.as_array().expect("validated array")
}
fn num(v: &Value) -> i64 {
    v.as_i64().expect("validated integer")
}
fn text(v: &Value) -> &str {
    v.as_str().expect("validated string")
}
fn subset(a: &Value, b: &Value) -> bool {
    arr(a).iter().all(|v| arr(b).contains(v))
}
fn ordered(values: &Value) -> Result<()> {
    require(
        arr(values)
            .windows(2)
            .all(|w| text(&w[0]).as_bytes() < text(&w[1]).as_bytes()),
        "canonical_mismatch",
    )
}
pub fn check_bounds(b: &Value) -> Result<()> {
    validate(b, "bounds")?;
    for k in [
        "filesystem",
        "network",
        "secrets",
        "effects",
        "required_evidence",
    ] {
        ordered(&b[k])?;
    }
    if b["native_privilege"] != "restricted" {
        require(b["trust"] == "trusted_host", "authority_denied")?;
    }
    if b["scope"]["kind"] == "workspace" {
        require(
            ["restricted", "host_user"].contains(&text(&b["native_privilege"]))
                && !arr(&b["effects"]).contains(&json!("host_mutate")),
            "authority_denied",
        )?;
    }
    if b["lifetime"]["kind"] == "persistent" {
        require(
            arr(&b["effects"]).contains(&json!("persistent")),
            "authority_denied",
        )?;
    }
    if !b["publication"].is_null() {
        require(
            arr(&b["effects"]).contains(&json!("publish"))
                && arr(&b["required_evidence"]).contains(&json!("publication")),
            "authority_denied",
        )?;
    }
    let r = &b["recovery"];
    if r["classification"] == "one_shot" {
        require(
            [
                "native_key",
                "query_contract",
                "complete_predicate",
                "absent_predicate",
            ]
            .iter()
            .all(|k| r[k].is_null()),
            "authority_denied",
        )?;
    } else {
        require(
            ["query_contract", "complete_predicate", "absent_predicate"]
                .iter()
                .all(|k| !r[k].is_null()),
            "authority_denied",
        )?;
        require(
            !r["native_key"].is_null() == (r["classification"] == "native_idempotent"),
            "authority_denied",
        )?;
    }
    Ok(())
}
const EXACT_BOUNDS: &[&str] = &[
    "capability",
    "scope",
    "run_as",
    "profile_digest",
    "native_privilege",
    "trust",
    "lifetime",
    "interruption",
    "acquisition",
    "publication",
    "recovery",
];
pub fn within(requested: &Value, ceiling: &Value) -> Result<()> {
    check_bounds(requested)?;
    check_bounds(ceiling)?;
    for k in EXACT_BOUNDS {
        require(requested[k] == ceiling[k] || (k == &"lifetime"
            && ceiling[k]["kind"] == "until_revoked" && requested[k]["kind"] == "bounded"), "authority_denied")?;
    }
    for k in ["filesystem", "network", "secrets", "effects"] {
        require(subset(&requested[k], &ceiling[k]), "authority_denied")?;
    }
    require(
        subset(
            &ceiling["required_evidence"],
            &requested["required_evidence"],
        ),
        "authority_denied",
    )?;
    for (k, max) in ceiling["limits"].as_object().expect("validated limits") {
        require(num(&requested["limits"][k]) <= num(max), "authority_denied")?;
    }
    Ok(())
}
/// Explicit meet: exact policy dimensions must agree; resources intersect, proofs
/// union, limits take minima. It cannot infer profile ranks or path containment.
pub fn intersect(requested: &Value, ceilings: &[Value]) -> Result<Value> {
    check_bounds(requested)?;
    require(!ceilings.is_empty(), "authority_denied")?;
    let mut out = requested.clone();
    for c in ceilings {
        check_bounds(c)?;
        for k in EXACT_BOUNDS {
            require(out[k] == c[k] || (k == &"lifetime"
                && c[k]["kind"] == "until_revoked" && out[k]["kind"] == "bounded"), "authority_denied")?;
        }
        for k in ["filesystem", "network", "secrets", "effects"] {
            out[k] = arr(&out[k])
                .iter()
                .filter(|v| arr(&c[k]).contains(v))
                .cloned()
                .collect();
        }
        let proofs: BTreeSet<_> = arr(&out["required_evidence"])
            .iter()
            .chain(arr(&c["required_evidence"]))
            .map(|v| text(v).to_owned())
            .collect();
        out["required_evidence"] = json!(proofs);
        for (k, max) in c["limits"].as_object().expect("validated limits") {
            out["limits"][k] = json!(num(&out["limits"][k]).min(num(max)));
        }
    }
    check_bounds(&out)?;
    for c in ceilings {
        within(&out, c)?;
    }
    within(&out, requested)?;
    Ok(out)
}

/// Trusted clock interval. Overflow, negative time and uncertain expiry deny.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    pub now_ms: u64,
    pub skew_ms: u64,
}
impl Time {
    /// Fresh admission may narrow, but never exceed, the uncertainty already
    /// accounted for by the immutable plan's lifetime and credential checks.
    pub fn within_plan(self, plan: &Value) -> Result<()> {
        require(
            self.skew_ms
                <= plan["authority"]["max_clock_skew_ms"]
                    .as_u64()
                    .ok_or("schema_invalid")?,
            "untrusted_time",
        )
    }
    pub fn contains(self, start: u64, end: u64) -> Result<()> {
        require(
            self.now_ms
                .checked_sub(self.skew_ms)
                .is_some_and(|n| start <= n)
                && self
                    .now_ms
                    .checked_add(self.skew_ms)
                    .is_some_and(|n| n < end),
            "expired",
        )
    }
}
/// Historical context comes from the original broker operation, never a user hint.
pub struct History<'a> {
    pub owner: &'a Value,
    pub initiator: &'a Value,
    pub target: &'a Value,
    pub workspace: Option<&'a Value>,
}
/// Explicit containment; installation scope is within this authority only.
pub fn scope_contains(
    parent: &Value,
    child: &Value,
    authority: &str,
    history: Option<&History<'_>>,
) -> bool {
    if parent == child {
        return true;
    }
    if parent == &json!({"kind":"installation","authority_id":authority}) {
        return true;
    }
    let target = if child["kind"] == "operation" {
        match history {
            Some(h) if child["owner"] == *h.owner => h.target,
            _ => return false,
        }
    } else {
        child
    };
    if parent["host_ref"] != target["host_ref"]
        || parent["host_generation"] != target["host_generation"]
    {
        return false;
    }
    if parent["kind"] == "host" && parent["include_descendants"] == true {
        return child["kind"] == "host"
            || child["kind"] == "workspace"
            || child["kind"] == "operation";
    }
    parent["kind"] == "workspace"
        && child["kind"] == "operation"
        && history
            .and_then(|h| h.workspace)
            .is_some_and(|w| w == parent)
}

/// Complete native policy/checkpoint images are not individual S1 wire records.
/// Sorted JSON roundtrip is exact; every contained security record is validated
/// separately. Retained entries do not consume a lifetime wire-row allowance.
pub fn snapshot_bytes(value: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| "schema_invalid")
}
pub fn snapshot_read(bytes: &[u8]) -> Result<Value> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "schema_invalid")?;
    require(snapshot_bytes(&value)? == bytes, "canonical_mismatch")?;
    Ok(value)
}
/// Validated complete S2 replacement, including absence-as-denial. No mutable DB.
#[derive(Clone, Debug)]
pub struct Policy {
    value: Value,
    identity: Value,
}
impl Policy {
    pub fn new(value: Value) -> Result<Self> {
        require(
            value["schema"] == "climax.control-policy/3",
            "unsupported_version",
        )?;
        keys(
            &value,
            &[
                "schema",
                "installation",
                "members",
                "links",
                "profiles",
                "access",
                "entitlements",
                "credentials",
                "local_credential_generation",
            ],
        )?;
        let i = &value["installation"];
        keys(
            i,
            &[
                "authority_id",
                "authority_generation",
                "control_revision",
                "initialized",
                "maintenance",
                "issuer_fenced",
                "signing_key",
                "mode",
                "offline_window_ms",
                "semantics",
            ],
        )?;
        require(
            ["initialized", "maintenance", "issuer_fenced"]
                .iter()
                .all(|k| i[*k].is_boolean())
                && ["online", "bounded_offline"]
                    .iter()
                    .any(|m| i["mode"] == *m)
                && i["offline_window_ms"]
                    .as_u64()
                    .is_some_and(|n| (1000..=86_400_000).contains(&n))
                && i["signing_key"].as_array().is_some_and(|a| {
                    a.len() == 32 && a.iter().all(|v| v.as_u64().is_some_and(|n| n <= 255))
                }),
            "schema_invalid",
        )?;
        require(
            i["semantics"] == "climax.authorization/1",
            "unsupported_version",
        )?;
        let authority = i["authority_id"].as_str().ok_or("schema_invalid")?;
        let identity = json!({"authority_id":authority,
            "authority_generation":i["authority_generation"].as_u64().ok_or("schema_invalid")?.to_string(),
            "control_revision":i["control_revision"].as_u64().ok_or("schema_invalid")?.to_string(),
            "policy_semantics":"climax.authorization/1",
            "policy_digest":crate::canonical::raw_digest(&snapshot_bytes(&value)?)});
        native::validate(&identity, "policy-identity")?;
        require(
            value.as_object().is_some_and(|o| o.len() == 9),
            "schema_invalid",
        )?;
        for key in ["members", "links", "profiles", "access", "entitlements"] {
            let rows = value[key].as_object().ok_or("schema_invalid")?;
            for (id, row) in rows {
                if key == "members" {
                    keys(row, &["principal", "membership"])?;
                    native::validate(&row["principal"], "principal")?;
                    native::validate(&row["membership"], "membership")?;
                    require(
                        row["principal"]["subject"] == row["membership"]["subject"]
                            && row["principal"]["subject"]["principal_id"] == *id
                            && row["principal"]["subject"]["authority_id"] == authority,
                        "binding_mismatch",
                    )?;
                } else {
                    if key == "entitlements" {
                        keys(row, &["contract", "revoked"])?;
                        require(row["revoked"].is_boolean(), "schema_invalid")?;
                    } else if key == "profiles" {
                        keys(
                            row,
                            &[
                                "contract",
                                "retired",
                                "successor",
                                "changed_revision",
                                "overlap_expires_ms",
                            ],
                        )?;
                        require(
                            row["retired"].is_boolean()
                                && row["changed_revision"].as_u64().is_some(),
                            "schema_invalid",
                        )?;
                    }
                    let (r, def) = match key {
                        "links" => (row, "login-link"),
                        "profiles" => (&row["contract"], "provider-profile"),
                        "access" => (row, "access-binding"),
                        _ => (&row["contract"], "execution-entitlement"),
                    };
                    native::validate(r, def)?;
                    require(r["id"] == *id, "binding_mismatch")?;
                    if key != "profiles" {
                        require(
                            r["subject"]["authority_id"] == authority
                                && value["members"]
                                    .get(
                                        r["subject"]["principal_id"]
                                            .as_str()
                                            .ok_or("schema_invalid")?,
                                    )
                                    .is_some(),
                            "binding_mismatch",
                        )?;
                    }
                }
            }
        }
        require(
            value["local_credential_generation"]
                .as_u64()
                .is_some_and(|v| v > 0),
            "schema_invalid",
        )?;
        for (id, actor) in value["credentials"].as_object().ok_or("schema_invalid")? {
            native::validate(actor, "actor")?;
            require(
                actor["application"]["session_ref"] == *id
                    && actor["subject"]["authority_id"] == authority,
                "binding_mismatch",
            )?;
        }
        Ok(Self { value, identity })
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn identity(&self) -> &Value {
        &self.identity
    }
    fn retained_actor(&self, actor: &Value) -> std::result::Result<(), ActorRejection> {
        let reference = actor["application"]["session_ref"]
            .as_str()
            .ok_or("authentication")?;
        let retained = self.value["credentials"].get(reference)
            .ok_or(ActorRejection::MissingPublishedCredential)?;
        let mut presented = actor.clone();
        require(
            actor["credential_expires_ms"].as_u64()
                <= retained["credential_expires_ms"].as_u64()
                && retained["credential_ceiling"].is_array()
                && subset(
                &actor["credential_ceiling"],
                &retained["credential_ceiling"],
                ),
            "authentication",
        )?;
        presented["credential_expires_ms"] = retained["credential_expires_ms"].clone();
        presented["credential_ceiling"] = retained["credential_ceiling"].clone();
        require(presented == *retained, "authentication")?;
        Ok(())
    }
    pub fn actor(&self, actor: &Value, time: Time) -> Result<()> {
        self.actor_evaluation(actor, time).map_err(ActorRejection::public_error)
    }
    pub fn actor_evaluation(&self, actor: &Value, time: Time) -> std::result::Result<(), ActorRejection> {
        self.actor_inner(actor, time, false)
    }
    pub fn missing_published_credential<'a>(&'a self, actor: &'a Value, time: Time)
        -> Result<MissingPublishedCredential<'a>>
    {
        require(actor["profile"]["id"] == "native-local" && !actor["application"].is_null()
            && self.actor_evaluation(actor, time) == Err(ActorRejection::MissingPublishedCredential),
            "authentication")?;
        // A second, non-bypassing check proves that absence is the ONLY failure.
        self.actor_inner(actor, time, true).map_err(ActorRejection::public_error)?;
        Ok(MissingPublishedCredential { policy: self, actor, time })
    }
    fn actor_inner(&self, actor: &Value, time: Time, retained_missing: bool)
        -> std::result::Result<(), ActorRejection>
    {
        native::validate(actor, "actor")?;
        let i = &self.value["installation"];
        require(
            i["initialized"] == true && i["maintenance"] == false && i["issuer_fenced"] == false,
            "maintenance",
        )?;
        require(
            actor["subject"]["authority_id"] == self.identity["authority_id"],
            "authentication",
        )?;
        let p = actor["subject"]["principal_id"]
            .as_str()
            .ok_or("authentication")?;
        let m = &self.value["members"][p];
        require(
            m["principal"]["status"] == "active"
                && m["membership"]["status"] == "eligible"
                && m["principal"]["generation"] == actor["principal_generation"]
                && m["membership"]["revision"] == actor["membership_revision"],
            "not_admitted",
        )?;
        let l = &self.value["links"][text(&actor["link"]["id"])];
        let delegated_local = actor["profile"]["id"] == "native-local" && !actor["application"].is_null();
        if delegated_local {
            // Exact issuer-published native application credential, generated only
            // from a current operator admission. A caller cannot assert a new
            // principal against the operator's login or a different session.
            match self.retained_actor(actor) {
                Err(ActorRejection::MissingPublishedCredential) if retained_missing => {},
                result => result?,
            }
        }
        require(
            (delegated_local || l["subject"] == actor["subject"])
                && l["status"] == "active"
                && l["generation"] == actor["link"]["generation"],
            "authentication",
        )?;
        if actor["profile"]["id"] == "native-local" {
            require(
                l["account"]["issuer"]
                    == format!("native-local:{}", text(&self.identity["authority_id"]))
                    && l["profile_ids"] == json!([])
                    && actor["profile"]["generation"].as_str()
                        == Some(
                            &self.value["local_credential_generation"]
                                .as_u64()
                                .ok_or("authentication")?
                                .to_string(),
                        )
                    && (delegated_local || actor["application"].is_null()),
                "authentication",
            )?;
        } else {
            self.retained_actor(actor)?;
            let p = &self.value["profiles"][text(&actor["profile"]["id"])];
            require(
                p["retired"] == false
                    && p["contract"]["generation"] == actor["profile"]["generation"]
                    && arr(&l["profile_ids"]).contains(&actor["profile"]["id"])
                    && subset(
                        &actor["credential_ceiling"],
                        &p["contract"]["credential_ceiling"],
                    ),
                "authentication",
            )?;
            time.contains(
                0,
                p["contract"]["verification_expires_ms"]
                    .as_u64()
                    .ok_or("authentication")?,
            )?;
        }
        Ok(time.contains(
            0,
            actor["credential_expires_ms"]
                .as_u64()
                .ok_or("authentication")?,
        )?)
    }
    /// This permission primitive also serves S2 management after its credential
    /// resolver, which additionally enforces delegation and last-owner guards.
    pub fn permits(
        &self,
        subject: &Value,
        ceiling: &Value,
        action: &str,
        resource: &Value,
        history: Option<&History<'_>>,
    ) -> Result<Vec<&Value>> {
        native::validate(subject, "native-subject")?;
        native::validate(&json!(action), "action")?;
        native::validate(resource, "resource")?;
        require(
            subject["authority_id"] == self.identity["authority_id"],
            "not_admitted",
        )?;
        let m = &self.value["members"][text(&subject["principal_id"])];
        require(
            m["principal"]["status"] == "active" && m["membership"]["status"] == "eligible",
            "not_admitted",
        )?;
        require(
            ceiling
                .as_array()
                .is_some_and(|a| a.contains(&json!(action))),
            "permission_denied",
        )?;
        if resource["kind"] == "installation" {
            require(
                resource["authority_id"] == self.identity["authority_id"],
                "permission_denied",
            )?;
        }
        if resource["kind"] == "operation" {
            require(
                history.is_some_and(|h| resource["owner"] == *h.owner),
                "binding_mismatch",
            )?;
        }
        let matches: Vec<_> = self.value["access"]
            .as_object()
            .unwrap()
            .values()
            .filter(|b| {
                binding_allows(
                    b,
                    subject,
                    action,
                    resource,
                    text(&self.identity["authority_id"]),
                    history,
                )
            })
            .collect();
        require(!matches.is_empty(), "permission_denied")?;
        Ok(matches)
    }
    pub fn authorize(&self, input: Input<'_>) -> Result<Decision> {
        self.actor(input.actor, input.time)?;
        self.authorize_checked_actor(input)
    }
    fn authorize_checked_actor(&self, input: Input<'_>) -> Result<Decision> {
        let bindings = self.permits(
            &input.actor["subject"],
            &input.actor["credential_ceiling"],
            input.action,
            input.resource,
            input.history,
        )?;
        let entitlement = if input.action == "execution.submit" {
            let execution = input.execution.ok_or("entitlement_required")?;
            native::validate(execution.target, "target")?;
            let ids: BTreeSet<_> = bindings
                .iter()
                .flat_map(|b| arr(&b["entitlement_ids"]))
                .map(text)
                .collect();
            let mut sufficient = Vec::new();
            let mut rejection = "entitlement_required";
            for id in ids {
                let row = &self.value["entitlements"][id];
                let e = &row["contract"];
                if row["revoked"] != false
                    || e["subject"] != input.actor["subject"]
                    || e["target"] != *execution.target
                    || e["resource"] != *input.resource
                {
                    continue;
                }
                if crate::validity::entitlement(e)?.contains(
                        e["not_before_ms"].as_u64().ok_or("schema_invalid")?,
                        input.time.now_ms, input.time.skew_ms,
                    )
                    .is_err()
                {
                    rejection = "entitlement_expired";
                    continue;
                }
                if within(execution.bounds, &e["bounds"]).is_ok() {
                    sufficient.push(e);
                } else { rejection = "entitlement_ceiling"; }
            }
            require(
                sufficient.len() == 1,
                if sufficient.is_empty() {
                    rejection
                } else {
                    "ambiguous_entitlement"
                },
            )?;
            Some(sufficient[0].clone())
        } else {
            require(input.execution.is_none(), "binding_mismatch")?;
            None
        };
        Ok(Decision {
            actor: input.actor.clone(),
            action: input.action.into(),
            resource: input.resource.clone(),
            policy: self.identity.clone(),
            entitlement,
        })
    }
}
pub struct Execution<'a> {
    pub target: &'a Value,
    pub bounds: &'a Value,
}
pub struct Input<'a> {
    pub actor: &'a Value,
    pub action: &'a str,
    pub resource: &'a Value,
    pub history: Option<&'a History<'a>>,
    pub execution: Option<Execution<'a>>,
    pub time: Time,
}
#[derive(Clone, Debug)]
pub struct Decision {
    pub actor: Value,
    pub action: String,
    pub resource: Value,
    pub policy: Value,
    pub entitlement: Option<Value>,
}

/// Validated binding predicate shared with the control writer's management guards.
pub fn binding_allows(
    b: &Value,
    subject: &Value,
    action: &str,
    resource: &Value,
    authority: &str,
    history: Option<&History<'_>>,
) -> bool {
    b["subject"] == *subject
        && b["actions"]
            .as_array()
            .is_some_and(|a| a.contains(&json!(action)))
        && scope_contains(&b["resource"], resource, authority, history)
        && (b["initiator"] == "any"
            || (b["initiator"] == "self" && history.is_some_and(|h| *h.initiator == *subject)))
}

pub fn check_native_plan(
    p: &Value,
    current: &Value,
    now: i64,
    authenticated: bool,
    approved: bool,
) -> Result<&'static str> {
    native::validate(p, "plan")?;
    native::validate(current, "identity")?;
    require(authenticated && p["identity"] == *current, "stale_identity")?;
    let i = &p["identity"];
    let a = &p["authority"];
    let e = &a["entitlement"];
    let b = &p["bounds"];
    require(b["lifetime"]["kind"] != "until_revoked", "authority_denied")?;
    require(a["evidence_kind"] == "online" || a["evidence_kind"] == "bounded_offline", "unsupported_mode")?;
    require(
        p["components"]["broker"]["ref"] == i["broker"]["ref"]
            && p["components"]["broker"]["generation"] == i["broker"]["generation"]
            && p["owner"]["store_uuid"] == p["components"]["broker"]["store_uuid"]
            && p["owner"]["store_generation"] == p["components"]["broker"]["store_generation"],
        "binding_mismatch",
    )?;
    let cs = p["components"]
        .as_object()
        .ok_or("schema_invalid")?
        .values()
        .filter(|c| !c.is_null())
        .collect::<Vec<_>>();
    for key in ["ref", "store_uuid"] {
        let set = cs
            .iter()
            .map(|v| text(&v[key]))
            .collect::<std::collections::BTreeSet<_>>();
        require(set.len() == cs.len(), "binding_mismatch")?;
    }
    require(
        b["scope"]["host_ref"] == i["host_ref"]
            && b["run_as"] == i["run_as"]["ref"]
            && b["profile_digest"] == i["profile"]["policy_digest"],
        "binding_mismatch",
    )?;
    if b["scope"]["kind"] == "workspace" {
        require(
            i["workspace"]["ref"] == b["scope"]["workspace_ref"]
                && i["workspace"]["root_identity"] == p["invocation"]["cwd"]["root_identity"],
            "binding_mismatch",
        )?;
    } else {
        require(i["workspace"].is_null(), "binding_mismatch")?;
    }
    for c in [
        &e["bounds"],
        &a["local_ceiling"],
        &a["workspace_ceiling"],
        &a["run_as_ceiling"],
    ] {
        within(b, c)?;
    }
    let time = Time {
        now_ms: u64::try_from(now).map_err(|_| "untrusted_time")?,
        skew_ms: a["max_clock_skew_ms"].as_u64().ok_or("schema_invalid")?,
    };
    crate::validity::entitlement(e)?.contains(
        e["not_before_ms"].as_u64().ok_or("schema_invalid")?, time.now_ms, time.skew_ms,
    )?;
    time.contains(
        0,
        a["actor"]["credential_expires_ms"]
            .as_u64()
            .ok_or("schema_invalid")?,
    )?;
    require(num(&p["created_ms"]) <= now, "untrusted_time")?;
    if b["lifetime"]["kind"] == "bounded" {
        time.contains(
            0,
            b["lifetime"]["deadline_ms"]
                .as_u64()
                .ok_or("schema_invalid")?,
        )?;
    }
    require(
        e["approval"] != "exact_plan" || (approved && !a["approval_evidence_ref"].is_null()),
        "approval_required",
    )?;
    if [json!("scoped_admin"), json!("host_root")].contains(&p["bounds"]["native_privilege"]) {
        require(!p["components"]["helper"].is_null(), "unready")?;
    }
    check_invocation(&p["invocation"])?;
    for v in arr(&p["invocation"]["environment"]) {
        if v["kind"] == "secret_ref" {
            require(arr(&b["secrets"]).contains(&v["ref"]), "authority_denied")?;
        }
    }
    Ok("valid_plan")
}

pub fn check_invocation(inv: &Value) -> Result<()> {
    validate(inv, "invocation")?;
    let names: Value = arr(&inv["environment"])
        .iter()
        .map(|e| e["name"].clone())
        .collect();
    ordered(&names)?;
    for c in arr(&inv["commands"]) {
        require(
            text(&c["executable"]).starts_with('/') && !c["executable_digest"].is_null(),
            "unready",
        )?;
        if c["kind"] == "script" {
            require(
                raw_digest(&unhex(text(&c["content_hex"]))?) == c["content_digest"],
                "binding_mismatch",
            )?;
        }
    }
    Ok(())
}
