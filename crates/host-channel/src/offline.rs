//! Model-2 evidence verification. Policy is evaluated by the same shared core.
//! Nothing here signs a local derivation or grants persistent boot admission.
use crate::{require, verify_native};
use climax_contracts::{Result, authorization as az, canonical::unhex, native as n};
use serde_json::{Value, json};

/// Content commitment prevents issuance-ID reuse with changed payload without
/// retaining an ever-growing ID index. Signature verification remains separate;
/// accepted historical random-ID leases retain their original semantics.
pub fn issuance_id(value: &Value) -> Result<String> {
    let mut value=value.clone();
    value.as_object_mut().ok_or("schema_invalid")?.remove("id");
    let mut bytes=b"climax.policy-lease-issuance/1\0".to_vec();
    bytes.extend(climax_contracts::canonical::canonical(&value)?);
    Ok(format!("lease2-{}",crate::hash(&bytes)))
}
pub fn projection(policy: &az::Policy, target: &Value) -> Result<Value> {
    let v = policy.value();
    let entitlements: Vec<_> = v["entitlements"]
        .as_object()
        .ok_or("schema_invalid")?
        .values()
        .filter(|e| e["revoked"] == false && e["contract"]["target"] == *target)
        .map(|e| e["contract"].clone())
        .collect();
    let mut access = Vec::new();
    for binding in v["access"].as_object().ok_or("schema_invalid")?.values() {
        let r = &binding["resource"];
        if !(r["kind"] == "installation"
            || (r["host_ref"] == target["host_ref"]
                && r["host_generation"] == target["host_generation"])
            || (r["kind"] == "operation"
                && r["owner"]["broker_ref"] == target["broker_ref"]
                && r["owner"]["broker_generation"] == target["broker_generation"]))
        {
            continue;
        }
        let mut b = binding.clone();
        b["entitlement_ids"]
            .as_array_mut()
            .ok_or("schema_invalid")?
            .retain(|id| entitlements.iter().any(|e| e["id"] == *id));
        if b["entitlement_ids"].as_array().unwrap().is_empty() {
            b["actions"]
                .as_array_mut()
                .unwrap()
                .retain(|a| a != "execution.submit");
        }
        if !b["actions"].as_array().unwrap().is_empty() {
            access.push(b);
        }
    }
    // Only principals with host-relevant action bindings belong in this lease.
    // The separately signed caller proof never widens this projection.
    let members: Vec<_> = v["members"]
        .as_object()
        .ok_or("schema_invalid")?
        .values()
        .filter(|m| {
            access
                .iter()
                .any(|a| a["subject"] == m["principal"]["subject"])
                || entitlements
                    .iter()
                    .any(|e| e["subject"] == m["principal"]["subject"])
        })
        .collect();
    let links: Vec<_> = v["links"]
        .as_object()
        .ok_or("schema_invalid")?
        .values()
        .filter(|l| {
            members
                .iter()
                .any(|m| m["principal"]["subject"] == l["subject"])
        })
        .cloned()
        .collect();
    let projection = json!({"principals":members.iter().map(|m|m["principal"].clone()).collect::<Vec<_>>(),
        "memberships":members.iter().map(|m|m["membership"].clone()).collect::<Vec<_>>(),
        "links":links,
        "profiles":v["profiles"].as_object().ok_or("schema_invalid")?.values()
            .filter(|p|links.iter().any(|l|l["profile_ids"].as_array().is_some_and(|ids|ids.contains(&p["contract"]["id"]))))
            .map(|p|p["contract"].clone()).collect::<Vec<_>>(),
        "access":access,"entitlements":entitlements});
    n::validate(&projection, "policy-projection")?;
    Ok(projection)
}
pub fn relationship(trust: &Value) -> Result<String> {
    n::digest_v2(
        "policy-projection",
        &json!({"authority_id":trust["authority_id"],"authority_generation":trust["authority_generation"],
        "target":trust["target"],"host_ceiling_digest":trust["enrollment_ceiling_digest"]}),
    )
}
pub fn lease(view: &Value, envelope: &n::Record, time: az::Time) -> Result<n::Record> {
    let trust = &view["trust"];
    let policy = az::Policy::new(view["selected"]["policy"].clone())?;
    let e = verify_native(
        envelope,
        "policy-lease",
        trust["key_ref"].as_str().ok_or("authentication")?,
        &unhex(trust["public_key_hex"].as_str().ok_or("authentication")?)?,
    )?;
    let l = e.value();
    require(
        view["quarantine"] == false
            && view["selected"]["update"]["maintenance"] == false
            && view["selected"]["update"]["mode"] == "bounded_offline"
            && l["policy"] == *policy.identity()
            && l["target"] == trust["target"]
            && l["host_relationship_digest"] == relationship(trust)?
            && l["host_ceiling_digest"] == trust["enrollment_ceiling_digest"]
            && l["projection"] == projection(&policy, &trust["target"])?
            && l["offline_window_ms"] == policy.value()["installation"]["offline_window_ms"],
        "stale_policy",
    )?;
    interval(l, time)?;
    Ok(e)
}
pub fn interval(value: &Value, time: az::Time) -> Result<()> {
    time.contains(
        value["validity"]["not_before_ms"]
            .as_u64()
            .ok_or("schema_invalid")?,
        value["validity"]["expires_ms"]
            .as_u64()
            .ok_or("schema_invalid")?,
    )
}
pub fn caller(view: &Value, proof: &n::Record, time: az::Time) -> Result<Value> {
    let trust = &view["trust"];
    let policy = az::Policy::new(view["selected"]["policy"].clone())?;
    let e = verify_native(
        proof,
        "identity-attestation",
        trust["key_ref"].as_str().ok_or("authentication")?,
        &unhex(trust["public_key_hex"].as_str().ok_or("authentication")?)?,
    )?;
    let v = e.value();
    require(
        v["policy"] == *policy.identity() && v["target"] == trust["target"],
        "stale_policy",
    )?;
    interval(v, time)?;
    let mut actor = v["actor"].clone();
    actor["credential_expires_ms"] = json!(
        actor["credential_expires_ms"]
            .as_u64()
            .ok_or("schema_invalid")?
            .min(
                v["validity"]["expires_ms"]
                    .as_u64()
                    .ok_or("schema_invalid")?
            )
    );
    policy.actor(&actor, time)?;
    Ok(actor)
}
/// Monotonic, suspend-inclusive elapsed time supplied by the platform clock.
/// Construct only after authenticated online renewal. Never deserialize an anchor.
#[derive(Clone, Debug)]
pub struct TimeAnchor {
    wall: u64,
    boot: u64,
    last_wall: u64,
    last_boot: u64,
    skew: u64,
    poisoned: bool,
}
impl TimeAnchor {
    pub fn renewed(time: az::Time, boot_ms: u64) -> Self {
        Self {
            wall: time.now_ms,
            boot: boot_ms,
            last_wall: time.now_ms,
            last_boot: boot_ms,
            skew: time.skew_ms,
            poisoned: false,
        }
    }
    pub fn check(&mut self, time: az::Time, boot_ms: u64) -> Result<()> {
        let expected = self.wall.checked_add(boot_ms.saturating_sub(self.boot));
        let ok = !self.poisoned
            && time.skew_ms <= self.skew
            && boot_ms >= self.last_boot
            && time.now_ms >= self.last_wall
            && expected.is_some_and(|n| {
                n.abs_diff(time.now_ms) <= self.skew.saturating_add(time.skew_ms).saturating_add(1)
            });
        if !ok {
            self.poisoned = true;
            return Err("untrusted_time");
        }
        self.last_wall = time.now_ms;
        self.last_boot = boot_ms;
        Ok(())
    }
}
