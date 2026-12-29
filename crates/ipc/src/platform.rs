//! Declared target/profile identity. Declaration never means qualification.
//! Rust, Python and the build frontends consume the same immutable JSON bytes.
use crate::{Result, err, need};
use climax_contracts::canonical::raw_digest;
use serde_json::{Value, json};
use std::path::Path;

pub const REGISTRY: &[u8] = include_bytes!("../../../schemas/climax/v1/linux-targets.json");
pub const CANDIDATE: &str = "native_target_candidate";
#[cfg(target_arch = "aarch64")]
pub const SEPARATED_PROFILE: &[u8] = include_bytes!("../../../schemas/climax/v1/linux-separated-workload-profile.json");
#[cfg(target_arch = "x86_64")]
pub const SEPARATED_PROFILE: &[u8] = include_bytes!("../../../schemas/climax/v1/linux-separated-workload-profile.x86_64.json");
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub const SEPARATED_PROFILE: &[u8] = b"";

pub fn registry() -> Result<Value> {
    let value: Value = serde_json::from_slice(REGISTRY).map_err(err)?;
    need(value["schema"] == "climax.linux-targets/1", "target_registry")?;
    Ok(value)
}
pub fn target(name: &str) -> Result<Value> {
    registry()?["targets"].get(name).cloned().ok_or("unsupported_platform".into())
}
pub fn select(system: &str, machine: &str, libc: &str) -> Result<String> {
    let value = registry()?;
    let mut matches = value["targets"].as_object().ok_or("target_registry")?.iter()
        .filter(|(_, row)| row["system"] == system && row["machine"] == machine && row["libc"] == libc);
    let (name, _) = matches.next().ok_or("unsupported_platform")?;
    need(matches.next().is_none(), "target_registry")?;
    Ok(name.clone())
}
pub fn current() -> Result<String> {
    need(cfg!(all(target_os = "linux", target_env = "gnu")), "unsupported_platform")?;
    select("Linux", std::env::consts::ARCH, "glibc")
}
fn sha(value: &Value) -> Result<&str> {
    let value = value.as_str().ok_or("target_digest")?;
    need(value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "target_digest")?;
    Ok(value)
}
fn bytes(value: &Value) -> Result<Vec<u8>> {
    // Release manifests have their own 16 MiB ceiling; do not weaken the
    // separate 1 MiB IPC canonical parser or silently truncate a release.
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), sorted(v)))
                .collect::<std::collections::BTreeMap<_, _>>().into_iter().collect()),
            Value::Array(rows) => Value::Array(rows.iter().map(sorted).collect()),
            _ => value.clone(),
        }
    }
    let raw = serde_json::to_vec(&sorted(value)).map_err(err)?;
    need(raw.len() <= 16 * 1_048_576, "runtime_manifest_limit")?;
    Ok(raw)
}
fn asset<'a>(manifest: &'a Value, name: &str) -> Result<&'a Value> {
    let rows = manifest["files"].as_array().ok_or("target_build_asset")?;
    let mut matches = rows.iter().filter(|row| row["path"] == name);
    let row = matches.next().ok_or("target_build_asset")?;
    need(matches.next().is_none(), "target_build_asset")?;
    Ok(row)
}
pub fn require_target_build(manifest: &Value) -> Result<()> {
    let selected = target(manifest["platform"].as_str().ok_or("unsupported_platform")?)?;
    let value = &manifest["target_build"];
    crate::keys(value, &["schema", "registry_sha256", "build_lock_sha256", "runtime_lock_sha256", "sqlite_contract_sha256"])?;
    need(value["schema"] == "climax.native-target-build/1"
        && value["registry_sha256"] == raw_digest(REGISTRY)
        && value["runtime_lock_sha256"] == selected["runtime_inputs"]["sha256"], "target_build_contract")?;
    for key in ["registry_sha256", "build_lock_sha256", "runtime_lock_sha256", "sqlite_contract_sha256"] { sha(&value[key])?; }
    for (name, field) in [("provenance/native-target-build-lock.json", "build_lock_sha256"),
                         ("provenance/sqlite-target-contract.json", "sqlite_contract_sha256"),
                         ("provenance/runtime-inputs.json", "runtime_lock_sha256")] {
        need(asset(manifest, name)?["sha256"] == value[field], "target_build_asset")?;
    }
    need(asset(manifest, "linux-targets.json")?["sha256"] == raw_digest(REGISTRY), "target_registry_identity")?;
    let profile = &selected["separated_profile"];
    let suffix = format!("/{}", profile["file"].as_str().ok_or("target_registry")?);
    let profiles = manifest["files"].as_array().ok_or("target_profile_identity")?.iter()
        .filter(|row| row["path"].as_str().is_some_and(|name| name.ends_with(&suffix))).collect::<Vec<_>>();
    need(profiles.len() == 1 && profiles[0]["sha256"] == profile["sha256"]
        && manifest["profile"] == profile["ref"], "target_profile_identity")
}
pub fn require_runtime_manifest(manifest: &Value, expected: &str, purpose: &str) -> Result<()> {
    require_runtime_manifest_with_qualification(manifest,expected,purpose,None)
}
pub fn require_runtime_manifest_with_qualification(manifest: &Value, expected: &str, purpose: &str, qualification: Option<&Value>) -> Result<()> {
    need(["production", "qualification"].contains(&purpose), "installation_purpose")?;
    need(raw_digest(&bytes(manifest)?) == expected && manifest["schema"] == "climax.linux-release/1", "runtime_manifest_identity")?;
    need(manifest["platform"] == current()?, "release_host_target_mismatch")?;
    let selected = target(manifest["platform"].as_str().ok_or("unsupported_platform")?)?;
    need(manifest["qualification"]!= "qualified","immutable_candidate_sidecar_required")?;
    need(manifest["qualification"]==CANDIDATE,"qualified_release_required")?;
    need(manifest["profile"] == selected["separated_profile"]["ref"], "unsupported_profile")?;
    if manifest["qualification"] == CANDIDATE {
        if let Some(record) = qualification {
            if purpose == "production" && !record.as_object().is_some_and(|fields| fields.is_empty())
                || record["schema"] == "climax.native-release-qualification/1" {
                require_qualification_artifact(record, manifest, expected)?;
            }
        }
        need(manifest.get("target_qualification").is_none(), "candidate_claims_qualification")?;
        require_target_build(manifest)?;
    }
    Ok(())
}
/// Exact retained code is available for historical interpretation, not selected
/// for production execution and not falsely covered by another pair's sidecar.
pub fn require_retained_manifest(manifest:&Value, expected:&str) -> Result<()> {
    need(raw_digest(&bytes(manifest)?)==expected&&manifest["schema"]=="climax.linux-release/1","runtime_manifest_identity")?;
    let selected=target(crate::text(&manifest["platform"])?)?;
    need(manifest["qualification"]==CANDIDATE||manifest["qualification"]=="qualified"
        ||manifest.get("qualification").is_none()&&selected["legacy_host_profile"]==true,"retained_artifact_class")?;
    need(manifest["profile"]==selected["separated_profile"]["ref"]
        ||selected["legacy_host_profile"]==true&&manifest["profile"]=="climax-host-user-verity-v1","retained_profile")?;
    if manifest["qualification"]==CANDIDATE {need(manifest.get("target_build").is_some()&&manifest.get("target_qualification").is_none(),"retained_provenance_required")?;}
    Ok(())
}
pub fn require_target_provenance(package: &Path, manifest: &Value) -> Result<()> {
    require_target_build(manifest)?;
    target_provenance(package,manifest,&raw_digest(REGISTRY))
}
pub fn require_retained_provenance(package:&Path, manifest:&Value) -> Result<()> {
    target_provenance(package,manifest,sha(&manifest["target_build"]["registry_sha256"])?)
}
fn target_provenance(package:&Path, manifest:&Value,registry_sha256:&str) -> Result<()> {
    let value = &manifest["target_build"];
    crate::keys(value,&["schema","registry_sha256","build_lock_sha256","runtime_lock_sha256","sqlite_contract_sha256"])?;
    need(value["schema"]=="climax.native-target-build/1","target_build_required")?;
    let read = |name: &str, expected: &Value| -> Result<Value> {
        let raw = std::fs::read(package.join(name)).map_err(err)?;
        need(raw.len() <= 16 * 1_048_576 && raw_digest(&raw) == sha(expected)?, "target_provenance_identity")?;
        serde_json::from_slice(&raw).map_err(err)
    };
    for (name,key) in [("linux-targets.json","registry_sha256"),("provenance/native-target-build-lock.json","build_lock_sha256"),
        ("provenance/runtime-inputs.json","runtime_lock_sha256"),("provenance/sqlite-target-contract.json","sqlite_contract_sha256")] {
        sha(&value[key])?;need(asset(manifest,name)?["sha256"]==value[key],"target_build_asset")?;
    }
    let original=read("linux-targets.json",&value["registry_sha256"])?;
    need(original["schema"]=="climax.linux-targets/1","target_registry")?;
    let target=&original["targets"][crate::text(&manifest["platform"]) ?];
    need(target["runtime_inputs"]["sha256"]==value["runtime_lock_sha256"],"target_build_contract")?;
    let profile=&target["separated_profile"];let suffix=format!("/{}",crate::text(&profile["file"])?);
    let matches=manifest["files"].as_array().ok_or("target_profile_identity")?.iter().filter(|r|r["path"].as_str().is_some_and(|p|p.ends_with(&suffix))).collect::<Vec<_>>();
    need(matches.len()==1&&matches[0]["sha256"]==profile["sha256"]&&manifest["profile"]==profile["ref"],"target_profile_identity")?;
    let lock = read("provenance/native-target-build-lock.json", &value["build_lock_sha256"])?;
    need(lock["schema"] == "climax.native-target-build-inputs/2" && lock["qualification"] == "candidate_inputs_only"
        && lock["target"] == manifest["platform"] && lock["registry_sha256"] == registry_sha256
        && lock["runtime_lock_sha256"] == value["runtime_lock_sha256"], "target_provenance_contract")?;
    let sqlite = read("provenance/sqlite-target-contract.json", &value["sqlite_contract_sha256"])?;
    need(sqlite == lock["sqlite"] && sqlite["schema"] == "climax.sqlite-target-contract/1"
        && sqlite["source_contract_sha256"] == lock["sqlite_source_sha256"], "target_provenance_sqlite")?;
    let proof = read("provenance/build-inputs.json", &asset(manifest, "provenance/build-inputs.json")?["sha256"])?;
    need(proof["schema"] == "climax.native-target-build-proof/1" && proof["build_lock"] == lock
        && proof["source_manifest_sha256"] == asset(manifest, "provenance/source.json")?["sha256"], "target_build_proof_contract")?;
    let runtime = read("provenance/runtime-inputs.json", &value["runtime_lock_sha256"])?;
    need(runtime["target"] == manifest["platform"], "target_provenance_runtime")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_supported_targets_reject_lookalikes_and_future_platforms() {
        assert_eq!(select("Linux", "aarch64", "glibc").unwrap(), "linux-aarch64-glibc");
        assert_eq!(select("Linux", "x86_64", "glibc").unwrap(), "linux-x86_64-glibc");
        for (os, arch, libc) in [("Linux", "x86_64", "musl"), ("Linux", "amd64", "glibc"),
                ("Windows", "x86_64", "glibc"), ("Darwin", "aarch64", "glibc")] {
            assert!(select(os, arch, libc).is_err());
        }
        let selected = target(&current().unwrap()).unwrap();
        assert_eq!(raw_digest(SEPARATED_PROFILE), selected["separated_profile"]["sha256"]);
    }
    #[test]
    fn unqualified_and_relabelled_development_manifests_fail() {
        for state in ["development_only", "candidate_only", "native_target_candidate", "qualified"] {
            let manifest = json!({"schema":"climax.linux-release/1","platform":current().unwrap(),
                "qualification":state,"profile":"climax-separated-workload-verity-v1","files":[]});
            // On x86 even a self-declared qualified label needs a target closure.
            if state != "qualified" || current().unwrap() == "linux-x86_64-glibc" {
                assert!(require_runtime_manifest(&manifest, &raw_digest(&bytes(&manifest).unwrap()), "qualification").is_err());
            }
        }
    }
}

pub fn require_test_qualification(record: &Value, selection: &Value, manifest: &Value) -> Result<()> {
    need(selection["purpose"] == "qualification", "candidate_test_purpose")?;
    need(manifest["qualification"] == CANDIDATE, "candidate_test_record_requires_candidate")?;
    let expected = json!({"schema":"climax.disposable-target-test/1", "current":selection["current"],
        "candidate":selection["candidate"], "fallback":selection["fallback"], "platform":manifest["platform"],
        "purpose":"qualification_in_progress", "result":"not_qualified"});
    need(record == &expected, "candidate_test_selection")?;
    need(raw_digest(&bytes(manifest)?) == selection["current"], "candidate_test_manifest")?;
    require_target_build(manifest)
}


/// A sidecar is root-reviewed local installation consent, not invented publisher
/// authenticity. The immutable candidate payload is never relabelled.
pub fn qualification_shape(record:&Value) -> Result<std::collections::BTreeSet<String>> {
    use std::collections::BTreeSet;
    crate::keys(record,&["schema","current","candidate","fallback","artifacts","checks","interrupted_transition","post_expansion","evidence_sha256"])?;
    need(record["schema"]=="climax.native-release-qualification/1","qualification_record")?;
    let current=sha(&record["current"])?;let candidate=sha(&record["candidate"])?;
    let fallback=if record["fallback"].is_null(){None}else{Some(sha(&record["fallback"])?) };
    need(fallback.map_or(current==candidate,|f|f!=candidate&&[candidate,f].contains(&current)),"qualification_selection")?;
    let mut identities=BTreeSet::from([current.to_owned(),candidate.to_owned()]);
    if let Some(f)=fallback {identities.insert(f.to_owned());}
    let artifacts=record["artifacts"].as_object().ok_or("qualification_artifacts")?;
    need(artifacts.keys().cloned().collect::<BTreeSet<_>>()==identities,"qualification_artifacts")?;
    for row in artifacts.values() {
        crate::keys(row,&["platform","build_lock_sha256","profile_sha256"])?;
        target(crate::text(&row["platform"])?)?;sha(&row["build_lock_sha256"])?;sha(&row["profile_sha256"])?;
    }
    let checks=registry()?["qualification_checks"].as_array().ok_or("target_registry")?.iter()
        .map(|v|Ok((crate::text(v)?.to_owned(),json!("passed")))).collect::<Result<serde_json::Map<_,_>>>()?;
    need(record["checks"]==Value::Object(checks)&&record["interrupted_transition"]=="passed"
        &&record["post_expansion"]==if fallback.is_none(){"not_applicable"}else{"passed"},"qualification_incomplete")?;
    sha(&record["evidence_sha256"])?;Ok(identities)
}
pub fn require_qualification_artifact(record:&Value,manifest:&Value,expected:&str) -> Result<()> {
    need(qualification_shape(record)?.contains(expected)&&raw_digest(&bytes(manifest)?)==expected,"qualification_artifact_identity")?;
    require_target_build(manifest)?;
    let selected=target(crate::text(&manifest["platform"])?)?;
    need(record["artifacts"][expected]==json!({"platform":manifest["platform"],
        "build_lock_sha256":manifest["target_build"]["build_lock_sha256"],
        "profile_sha256":selected["separated_profile"]["sha256"]}),"qualification_artifact_contract")
}
