//! Independent helper verification of frozen M01 bytes and installed fixture facts.
use crate::{
    Result, need,
    protected::{ProtectedHandle, read_sealed},
};
use climax_contracts::{
    canonical::{canonical, raw_digest, unhex},
    schema::{Record, validate},
    wire::digest,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Current component facts provisioned by the trusted fixture launcher, separately
/// from candidate plan/T0/T1/authorization bytes. No caller-derived defaults or
/// refresh path: changing a pin requires a new trusted installation.
#[derive(Clone)]
pub struct InstalledComponents {
    broker: Value,
    helper: Value,
}
impl InstalledComponents {
    pub fn new(broker: Value, helper: Value) -> Result<Self> {
        validate(&broker, "component")?;
        validate(&helper, "component")?;
        need(
            broker["ref"] != helper["ref"] && broker["store_uuid"] != helper["store_uuid"],
            "identity_collision",
        )?;
        Ok(Self { broker, helper })
    }
}

/// Trusted task-local installation, constructed outside the caller entrance. An
/// exact plan/permit checked against independently installed component snapshots;
/// never a grant resolver. Pins include ref, generation, build, protocol and store.
/// UID/GID/groups are *simulated* resolution of the exact run-as generation.
#[derive(Clone)]
pub struct FixtureInstallation {
    pub(crate) plan: Record,
    pub(crate) permit: Record,
    pub(crate) t0: Record,
    components: InstalledComponents,
    pub(crate) ceiling: Value,
    pub(crate) target: Value,
    pub(crate) broker_key: [u8; 32],
    pub(crate) helper_key: [u8; 32],
    pub(crate) approval_digest: Option<String>,
}
impl FixtureInstallation {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        plan: &[u8],
        permit: &[u8],
        t0: &[u8],
        installed_components: InstalledComponents,
        installed_ceiling: Value,
        simulated_target: Value,
        approval_digest: Option<String>,
        broker_key: [u8; 32],
        helper_key: [u8; 32],
    ) -> Result<Self> {
        Self::construct(
            plan,
            permit,
            t0,
            installed_components,
            installed_ceiling,
            simulated_target,
            approval_digest,
            broker_key,
            helper_key,
            false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new_online(
        plan: &[u8],
        permit: &[u8],
        t0: &[u8],
        installed_components: InstalledComponents,
        installed_ceiling: Value,
        simulated_target: Value,
        approval_digest: Option<String>,
        broker_key: [u8; 32],
        helper_key: [u8; 32],
    ) -> Result<Self> {
        Self::construct(
            plan,
            permit,
            t0,
            installed_components,
            installed_ceiling,
            simulated_target,
            approval_digest,
            broker_key,
            helper_key,
            true,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn construct(
        plan: &[u8],
        permit: &[u8],
        t0: &[u8],
        installed_components: InstalledComponents,
        installed_ceiling: Value,
        simulated_target: Value,
        approval_digest: Option<String>,
        broker_key: [u8; 32],
        helper_key: [u8; 32],
        online: bool,
    ) -> Result<Self> {
        let decode = |raw: &[u8], def: &str| -> climax_contracts::Result<Record> {
            if online {
                Ok(Record::from_native(
                    climax_contracts::native::Record::decode(raw, def, true)?,
                ))
            } else {
                Record::decode(raw, def, true)
            }
        };
        let plan = decode(plan, "plan")?;
        let permit = decode(permit, "t1")?;
        let t0 = decode(t0, "t0")?;
        validate(&installed_ceiling, "bounds")?;
        let keys = simulated_target.as_object().ok_or("schema_invalid")?;
        need(
            keys.len() == 6
                && ["uid", "gid", "groups", "run_as", "profile", "cwd"]
                    .iter()
                    .all(|k| keys.contains_key(*k)),
            "schema_invalid",
        )?;
        for k in ["uid", "gid"] {
            need(
                simulated_target[k]
                    .as_u64()
                    .is_some_and(|x| x <= u32::MAX as u64),
                "schema_invalid",
            )?;
        }
        let groups = simulated_target["groups"]
            .as_array()
            .ok_or("schema_invalid")?;
        need(
            groups.len() <= 128
                && groups
                    .iter()
                    .all(|x| x.as_u64().is_some_and(|n| n <= u32::MAX as u64))
                && groups.windows(2).all(|w| w[0].as_u64() < w[1].as_u64()),
            "schema_invalid",
        )?;
        need(broker_key != helper_key, "identity_collision")?;
        let s = Self {
            plan,
            permit,
            t0,
            components: installed_components,
            ceiling: installed_ceiling,
            target: simulated_target,
            approval_digest,
            broker_key,
            helper_key,
        };
        s.bind()?;
        Ok(s)
    }
    pub(crate) fn fingerprint(&self) -> Result<Value> {
        Ok(
            json!({"schema":"climax.m09-fixture-installation/1","plan":raw_digest(self.plan.original_bytes()),"permit":raw_digest(self.permit.original_bytes()),"t0":raw_digest(self.t0.original_bytes()),"installed_components":{"broker":self.components.broker,"helper":self.components.helper},"ceiling":self.ceiling,"target":self.target,"approval":self.approval_digest,"broker_key":raw_digest(&self.broker_key),"helper_key":raw_digest(&self.helper_key)}),
        )
    }
    pub fn launch_request(&self) -> Value {
        json!({"schema":"climax.m09-simulated-launch/1","owner":self.plan.value()["owner"],"attempt_id":self.permit.value()["attempt_id"],"plan_digest":self.permit.value()["plan_digest"],"invocation":self.plan.value()["invocation"],"bounds":self.plan.value()["bounds"],"target":self.target})
    }
    fn bind(&self) -> Result<()> {
        let p = self.plan.value();
        let t = self.permit.value();
        let z = self.t0.value();
        let b = &p["bounds"];
        let id = &p["identity"];
        let a = &p["authority"];
        climax_linux::helper_profile(id["profile"]["ref"].as_str().ok_or("schema_invalid")?)?;
        let broker = &self.components.broker;
        let helper = &self.components.helper;
        need(
            p["components"]["broker"] == *broker && p["components"]["helper"] == *helper,
            "installed_component_mismatch",
        )?;
        need(
            !helper.is_null()
                && ["scoped_admin", "host_root"]
                    .iter()
                    .any(|x| b["native_privilege"] == *x)
                && b["trust"] == "trusted_host",
            "authority_denied",
        )?;
        let components: Vec<_> = p["components"]
            .as_object()
            .unwrap()
            .values()
            .filter(|v| !v.is_null())
            .collect();
        for k in ["ref", "store_uuid"] {
            need(
                components
                    .iter()
                    .map(|v| v[k].as_str().unwrap())
                    .collect::<BTreeSet<_>>()
                    .len()
                    == components.len(),
                "identity_collision",
            )?;
        }
        need(
            broker["ref"] == id["broker"]["ref"]
                && broker["generation"] == id["broker"]["generation"]
                && p["owner"]["broker_ref"] == broker["ref"]
                && p["owner"]["broker_generation"] == broker["generation"]
                && p["owner"]["store_uuid"] == broker["store_uuid"]
                && p["owner"]["store_generation"] == broker["store_generation"]
                && p["owner"]["operation_id"] == p["operation_id"]
                && p["owner"]["runtime"] == "climax-target",
            "binding_mismatch",
        )?;
        need(
            b["scope"]["kind"] == "host"
                && b["scope"]["host_ref"] == id["host_ref"]
                && id["workspace"].is_null()
                && b["run_as"] == id["run_as"]["ref"]
                && b["profile_digest"] == id["profile"]["policy_digest"],
            "binding_mismatch",
        )?;
        need(
            self.target["run_as"] == id["run_as"]
                && self.target["profile"] == id["profile"]
                && self.target["cwd"] == p["invocation"]["cwd"],
            "profile_mismatch",
        )?;
        need(
            p["invocation_digest"] == digest("invocation", &p["invocation"])?
                && p["retry"]["principal"] == id["principal"]
                && p["retry"]["scope"] == b["scope"],
            "binding_mismatch",
        )?;
        let pd = digest("plan", p)?;
        for k in ["owner", "identity", "invocation_digest"] {
            need(p[k] == t[k] && p[k] == z[k], "binding_mismatch")?;
        }
        need(
            t["plan_digest"] == pd
                && z["plan_digest"] == pd
                && t["endpoint"] == *helper
                && t["t0_sequence"] == z["sequence"]
                && t["sequence"].as_u64() > z["sequence"].as_u64()
                && z["request_fingerprint"] == p["request_fingerprint"],
            "binding_mismatch",
        )?;
        if p["schema"] == "climax.plan/2" {
            need(
                z["retry_slot"] == climax_contracts::migration::slot(&p["retry"])?
                    && z["authority_evidence_digest"] == t["authority_evidence_digest"]
                    && z["lease_derivation_digest"].is_null()
                    && t["lease_derivation_digest"].is_null(),
                "binding_mismatch",
            )?;
            climax_contracts::authorization::within(b, &self.ceiling)?;
            climax_contracts::authorization::check_native_plan(
                p,
                id,
                p["created_ms"].as_i64().ok_or("schema_invalid")?,
                true,
                self.approval_digest.as_deref() == Some(pd.as_str())
                    || a["entitlement"]["approval"] == "standing",
            )?;
        } else {
            let retry = &p["retry"];
            need(
                z["retry_slot"]
                    == digest(
                        "retry-slot",
                        &json!({"principal":retry["principal"],"scope":retry["scope"],"namespace":retry["namespace"],"key":retry["key"]}),
                    )?,
                "binding_mismatch",
            )?;
            for c in [
                &self.ceiling,
                &a["grant"]["ceiling"],
                &a["local_ceiling"],
                &a["workspace_ceiling"],
                &a["run_as_ceiling"],
            ] {
                within(b, c)?;
            }
            let g = &a["grant"];
            need(
                g["principal"] == id["principal"]
                    && g["host_ref"] == id["host_ref"]
                    && g["host_generation"] == id["host_generation"]
                    && g["policy_epoch"] == id["policy_epoch"]
                    && g["issuer"] == a["membership_authority"],
                "authority_denied",
            )?;
            // Coordinated delegation/service lifetime require later integration. Explicitly unavailable.
            need(
                a["membership_mode"] == "standalone"
                    && a["delegation_ref"].is_null()
                    && b["lifetime"]["kind"] == "bounded"
                    && b["publication"].is_null(),
                "unavailable_profile",
            )?;
            need(
                (a["approval"] == "exact_plan") == !a["approval_evidence_ref"].is_null(),
                "binding_mismatch",
            )?;
            if a["approval"] == "exact_plan" {
                need(
                    self.approval_digest.as_deref() == Some(pd.as_str()),
                    "authority_denied",
                )?;
            }
        }
        let inv = &p["invocation"];
        ordered(&inv["environment"], Some("name"))?;
        for e in inv["environment"].as_array().unwrap() {
            if e["kind"] == "secret_ref" {
                need(
                    b["secrets"].as_array().unwrap().contains(&e["ref"]),
                    "authority_denied",
                )?;
            }
        }
        for c in inv["commands"].as_array().unwrap() {
            need(
                c["executable"].as_str().unwrap().starts_with('/')
                    && !c["executable_digest"].is_null(),
                "unready",
            )?;
            if c["kind"] == "script" {
                need(
                    raw_digest(&unhex(c["content_hex"].as_str().unwrap())?) == c["content_digest"],
                    "binding_mismatch",
                )?;
            }
        }
        expected_handles(inv)?;
        Ok(())
    }
    pub(crate) fn fresh(&self, now: i64) -> Result<()> {
        validate(&json!(now), "uint")?;
        let p = self.plan.value();
        let a = &p["authority"];
        if p["schema"] == "climax.plan/2" {
            climax_contracts::authorization::check_native_plan(
                p,
                &p["identity"],
                now,
                true,
                self.approval_digest.as_deref() == Some(digest("plan", p)?.as_str())
                    || a["entitlement"]["approval"] == "standing",
            )?;
            return Ok(());
        }
        let g = &a["grant"];
        let t = self.permit.value();
        let skew = a["max_clock_skew_ms"].as_i64().unwrap();
        let before = g["not_before_ms"].as_i64().unwrap();
        let end = g["expires_ms"].as_i64().unwrap();
        need(
            before <= now - skew
                && now + skew < end
                && end > before
                && end - before <= a["max_grant_lifetime_ms"].as_i64().unwrap()
                && p["created_ms"].as_i64().unwrap() <= now
                && now + skew < p["bounds"]["lifetime"]["deadline_ms"].as_i64().unwrap()
                && t["not_before_ms"].as_i64().unwrap() <= now
                && now < t["expires_ms"].as_i64().unwrap()
                && t["expires_ms"].as_i64().unwrap() <= end,
            "authority_denied",
        )
    }
    pub(crate) fn authorization(&self, raw: &[u8], handles: &[ProtectedHandle]) -> Result<Record> {
        let r = climax_contracts::wire::decode(raw, "helper-authorization", true)?;
        let a = r.value();
        let p = self.plan.value();
        let t = self.permit.value();
        need(
            unhex(a["plan_hex"].as_str().unwrap())? == self.plan.original_bytes()
                && unhex(a["permit_hex"].as_str().unwrap())? == self.permit.original_bytes(),
            "binding_mismatch",
        )?;
        need(
            a["issuer"] == self.components.broker
                && a["audience"] == self.components.helper
                && a["audience"] == t["endpoint"]
                && a["owner"] == p["owner"]
                && a["attempt_id"] == t["attempt_id"]
                && a["plan_digest"] == t["plan_digest"]
                && a["nonce"] == t["nonce"]
                && a["expires_ms"] == t["expires_ms"]
                && a["approval_evidence_ref"] == p["authority"]["approval_evidence_ref"]
                && a["delegation_hex"].is_null(),
            "binding_mismatch",
        )?;
        let expected = expected_handles(&p["invocation"])?;
        let mut declared = a["sealed_handles"].as_array().unwrap().clone();
        declared.sort_by_key(|x| x["role"].as_str().unwrap().to_owned());
        need(
            declared == expected && handles.len() == expected.len(),
            "handle_mismatch",
        )?;
        let mut observed = vec![];
        let mut inodes = BTreeSet::new();
        for h in handles {
            let raw = read_sealed(&h.file)?;
            let st = rustix::fs::fstat(&h.file)?;
            need(inodes.insert((st.st_dev, st.st_ino)), "handle_alias")?;
            observed.push(json!({"role":h.role,"digest":raw_digest(&raw),"size":raw.len()}));
        }
        observed.sort_by_key(|x| x["role"].as_str().unwrap().to_owned());
        need(observed == expected, "handle_mismatch")?;
        Ok(r)
    }
}
fn ordered(v: &Value, key: Option<&str>) -> Result<()> {
    need(
        v.as_array().unwrap().windows(2).all(|w| {
            let a = key.map_or(&w[0], |k| &w[0][k]);
            let b = key.map_or(&w[1], |k| &w[1][k]);
            a.as_str() < b.as_str()
        }),
        "canonical_mismatch",
    )
}
fn within(b: &Value, c: &Value) -> Result<()> {
    for k in [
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
    ] {
        need(b[k] == c[k], "authority_denied")?;
    }
    for k in [
        "filesystem",
        "network",
        "secrets",
        "effects",
        "required_evidence",
    ] {
        ordered(&b[k], None)?;
        ordered(&c[k], None)?;
        let (small, big) = if k == "required_evidence" {
            (&c[k], &b[k])
        } else {
            (&b[k], &c[k])
        };
        need(
            small
                .as_array()
                .unwrap()
                .iter()
                .all(|x| big.as_array().unwrap().contains(x)),
            "authority_denied",
        )?;
    }
    for (k, v) in c["limits"].as_object().unwrap() {
        need(b["limits"][k].as_u64() <= v.as_u64(), "authority_denied")?;
    }
    Ok(())
}
pub(crate) fn expected_handles(inv: &Value) -> Result<Vec<Value>> {
    let mut out = vec![];
    for c in inv["commands"].as_array().unwrap() {
        if c["kind"] == "script" {
            out.push(json!({"role":c["script_handle_role"],"digest":c["content_digest"],"size":unhex(c["content_hex"].as_str().unwrap())?.len()}));
        }
    }
    let s = &inv["stdin"];
    if s["kind"] == "sealed" {
        out.push(json!({"role":s["handle_role"],"digest":s["content_digest"],"size":s["size"]}));
    }
    out.sort_by_key(|x| x["role"].as_str().unwrap().to_owned());
    need(
        out.windows(2).all(|w| w[0]["role"] != w[1]["role"]),
        "handle_alias",
    )?;
    need(canonical(&json!(out))?.len() <= 32768, "bounds_exceeded")?;
    Ok(out)
}
