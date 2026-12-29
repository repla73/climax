//! Explicit administrative dispatch through the helper physical owner.
//!
//! This module never grants host administration. Selection comes from an
//! independently installed root policy and the existing native host maximum;
//! request code, connection identity and a missing profile cannot select it.
use crate::{decisions, plan::ResolvedPlan};
use climax_contracts::{
    canonical::{canonical, hex, raw_digest, unhex},
    native as n,
    schema::Record,
    wire::digest,
};
use climax_ipc::{Result, need};
use serde_json::{Value, json};

pub const PROFILE_REF: &str = "climax-linux-host-root-verity-v1";

/// Code-only upgrades retain the original durable physical owner. This is for
/// lifecycle routing only; prepare/start still require every current full pin.
pub(crate) fn same_physical_owner(original:&Value,current:&Value)->bool {
    climax_contracts::schema::validate(original,"component").is_ok()
        && climax_contracts::schema::validate(current,"component").is_ok()
        && ["ref","generation","protocol","store_uuid","store_generation"].iter()
            .all(|field|original[*field]==current[*field])
}


/// Derive the closed existing helper authorization from already committed
/// broker records. The returned bytes are not fresh permission: the helper
/// independently authenticates its OS peer, current policy and installed ceiling.
pub fn authorization(plan: &ResolvedPlan, permit: &Record) -> Result<Record> {
    let p = plan.value();
    let t = permit.value();
    need(p["schema"] == "climax.plan/2" && t["schema"] == "climax.t1/2",
        "administrative_native_required")?;
    need(p["bounds"]["native_privilege"] == "host_root"
        && p["identity"]["profile"]["ref"] == PROFILE_REF
        && p["bounds"]["trust"] == "trusted_host"
        && p["bounds"]["scope"]["kind"] == "host"
        && p["identity"]["workspace"].is_null()
        && !p["components"]["helper"].is_null(), "unsupported_profile")?;
    need(t["endpoint"] == *decisions::endpoint(p)
        && t["owner"] == p["owner"] && t["identity"] == p["identity"]
        && t["plan_digest"] == plan.digest()
        && t["invocation_digest"] == p["invocation_digest"], "binding_mismatch")?;
    let evidence = plan.online_evidence().ok_or("authentication")?;
    let q = json!({
        "schema":"climax.helper-authorization/2", "mechanism":"general_launch",
        "issuer":p["components"]["broker"], "audience":p["components"]["helper"],
        "owner":p["owner"], "attempt_id":t["attempt_id"],
        "plan_hex":hex(plan.record().original_bytes()), "plan_digest":plan.digest(),
        "permit_hex":hex(permit.original_bytes()), "delegation_hex":null,
        "approval_evidence_ref":p["authority"]["approval_evidence_ref"],
        "nonce":t["nonce"], "expires_ms":t["expires_ms"],
        "sealed_handles":sealed_handles(&p["invocation"])?,
        "verification_evidence_ref":format!("broker-helper-{}", raw_digest(permit.original_bytes())),
        "authority_evidence_hex":hex(evidence.original_bytes()),
        "lease_derivation_hex":plan.lease_derivation()?.map(|d|hex(d.original_bytes())),
    });
    Ok(Record::from_native(n::Record::decode(&canonical(&q)?, "helper-authorization", true)?))
}

/// Handle roles are a bijection to committed script/stdin bytes, not an argv or
/// mutable path selected by the caller after the plan has been admitted.
fn sealed_handles(invocation: &Value) -> Result<Value> {
    let mut handles = Vec::new();
    for command in invocation["commands"].as_array().ok_or("schema_invalid")? {
        if command["kind"] == "script" {
            let raw = unhex(command["content_hex"].as_str().ok_or("schema_invalid")?)?;
            need(raw_digest(&raw) == command["content_digest"], "binding_mismatch")?;
            handles.push(json!({"role":command["script_handle_role"],
                "digest":command["content_digest"], "size":raw.len()}));
        }
    }
    let stdin = &invocation["stdin"];
    if stdin["kind"] == "sealed" {
        handles.push(json!({"role":stdin["handle_role"], "digest":stdin["content_digest"], "size":stdin["size"]}));
    }
    handles.sort_by(|a, b| a["role"].as_str().cmp(&b["role"].as_str()));
    need(handles.len() <= 128 && handles.windows(2).all(|w| w[0]["role"] != w[1]["role"]),
        "handle_alias")?;
    let value = json!(handles);
    need(canonical(&value)?.len() <= 32_768, "bounds_exceeded")?;
    Ok(value)
}

/// Bind real helper evidence to the original broker operation. Physical facts
/// cannot be accepted from another component, even if its same-shaped record
/// includes the expected owner or command output.
pub fn bind_evidence(plan: &ResolvedPlan, permit: &Record, evidence: &Value) -> Result<()> {
    let p = plan.value();
    let t = permit.value();
    let helper = &p["components"]["helper"];
    need(!helper.is_null() && t["endpoint"] == *helper, "binding_mismatch")?;
    let consumption = &evidence["consumption"];
    let receipt = &evidence["receipt"];
    for name in ["consumption","receipt"] {
        let record=&evidence[name];
        let encoded=&evidence[format!("{name}_hex")];
        if record.is_null(){need(encoded.is_null(),"admin_raw_evidence")?;}
        else {need(unhex(encoded.as_str().ok_or("admin_raw_evidence")?)?==canonical(record)?,"admin_raw_evidence")?;}
    }
    if receipt.is_null(){need(evidence["receipt_tag_hex"].is_null(),"admin_raw_evidence")?;}
    else {climax_contracts::schema::validate(&evidence["receipt_tag_hex"],"digest")?;}

    if !consumption.is_null() {
        n::validate(consumption, "consumption")?;
        decisions::bind_consumption(t, consumption)?;
    }
    if !receipt.is_null() {
        n::validate(receipt, "receipt")?;
        need(receipt["writer_role"] == "helper" && receipt["writer"] == *helper
            && receipt["owner"] == p["owner"] && receipt["attempt_id"] == t["attempt_id"]
            && receipt["plan_digest"] == plan.digest()
            && receipt["invocation_digest"] == p["invocation_digest"], "binding_mismatch")?;
        if receipt["facts"]["start"] == "not_started" {
            need(consumption.is_null(), "binding_mismatch")?;
            decisions::unconsumed_cancellation(receipt)?;
        } else {
            need(!consumption.is_null()
                && receipt["consumption_digest"] == digest("consumption", consumption)?,
                "binding_mismatch")?;
        }
        for stream in ["stdout", "stderr"] {
            let retained = receipt[stream]["retained_bytes"].as_u64().ok_or("schema_invalid")?;
            need(retained <= p["bounds"]["limits"][format!("{stream}_bytes")]
                .as_u64().ok_or("schema_invalid")?, "bounds_exceeded")?;
        }
    }
    Ok(())
}

#[path = "admin_client.rs"]
mod client;
pub use client::Client;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scripts_commit_exact_roles_and_bytes() {
        let bytes = b"printf root-test";
        let invocation = json!({"commands":[{"kind":"script", "script_handle_role":"script-a",
            "content_hex":hex(bytes), "content_digest":raw_digest(bytes)}], "stdin":{"kind":"none"}});
        let expected = json!([{"role":"script-a","digest":raw_digest(bytes),"size":bytes.len()}]);
        assert_eq!(sealed_handles(&invocation).unwrap(), expected);
        let mut changed = invocation.clone();
        changed["commands"][0]["content_hex"] = json!(hex(b"changed"));
        assert!(sealed_handles(&changed).is_err());
    }
    #[test]
    fn duplicate_roles_and_implicit_stdin_do_not_expand_handles() {
        let empty = json!({"commands":[], "stdin":{"kind":"none"}});
        assert_eq!(sealed_handles(&empty).unwrap(), json!([]));
        let mut repeated = json!({"commands":[{"kind":"script","script_handle_role":"same",
            "content_hex":"", "content_digest":raw_digest(b"")}],
            "stdin":{"kind":"sealed","handle_role":"same","size":0,"content_digest":raw_digest(b"")}});
        assert!(sealed_handles(&repeated).is_err());
        repeated["stdin"]["handle_role"] = json!("stdin-a");
        assert_eq!(sealed_handles(&repeated).unwrap().as_array().unwrap().len(), 2);
    }
    #[test]
    fn lifecycle_preserves_original_owner_but_not_replaced_store(){
        let old=json!({"ref":"helper","generation":"1","protocol":"climax.local/1",
            "store_uuid":"helper-store","store_generation":"1","build_digest":"a".repeat(64)});
        let mut upgraded=old.clone();upgraded["build_digest"]=json!("b".repeat(64));
        climax_contracts::schema::validate(&old,"component").unwrap();
        climax_contracts::schema::validate(&upgraded,"component").unwrap();
        assert!(same_physical_owner(&old,&upgraded));
        for (field,replacement) in [("ref","different-helper"),("generation","2"),
            ("store_uuid","different-store"),("store_generation","2")]{
            let mut foreign=upgraded.clone();foreign[field]=json!(replacement);
            climax_contracts::schema::validate(&foreign,"component").unwrap();
            assert!(!same_physical_owner(&old,&foreign));
        }
        assert!(!same_physical_owner(&Value::Null,&Value::Null));
    }

}
