//! Installer-measured profile import. Existing host consent commits the complete
//! native ceiling list; the established Rust bounds meet is the only derivation.
use super::*;
use configuration::{Configuration, Diagnostics, ExecutionProfile};
use climax_contracts::validity::Validity;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeProfile {
    pub identity: Value,
    pub ceiling: Value,
    pub workspace_ceiling: Value,
    pub run_as_ceiling: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Shell {
    pub path: String,
    pub sha256: String,
    pub material: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub schema: String,
    pub release_sha256: String,
    pub enrollment_sha256: String,
    pub enrollment_path: String,
    pub enrollment: Value,
    pub profiles: Vec<NativeProfile>,
    pub profile_index: usize,
    pub profile: NativeProfile,
    pub target: Value,
    pub workspace: String,
    pub shell: Shell,
    pub timeout_ms: u64,
    pub validity: Validity,
}
fn commitment(value: &impl Serialize) -> Result<String> {
    Ok(hash(&canonical(&serde_json::to_value(value).map_err(|_| "schema_invalid")?)?))
}
fn physical(identity: &Value) -> Result<Value> {
    let fields=["host_ref","host_generation","workspace","run_as","profile","broker"];
    let mut out=serde_json::Map::new();
    for field in fields {out.insert(field.into(),identity.get(field).ok_or("installed_profile_identity")?.clone());}
    Ok(Value::Object(out))
}
fn historical_profiles(enrollment: &Value) -> Result<Vec<NativeProfile>> {
    let rows=if enrollment["schema"]=="climax.host-enrollment/1" {
        vec![json!({"identity":enrollment["identity"],"authority":enrollment["authority"]})]
    } else {enrollment["native_authorities"].as_array().ok_or("installed_profile_source")?.clone()};
    require(!rows.is_empty() && rows.len()<=64,"installed_profile_source")?;
    let mut profiles:Vec<NativeProfile>=Vec::new();
    for row in rows {
        let identity=physical(&row["identity"])?;
        require(identity==physical(&enrollment["identity"])? ,"installed_profile_identity")?;
        let next=NativeProfile{identity,ceiling:row["authority"]["local_ceiling"].clone(),
            workspace_ceiling:row["authority"]["workspace_ceiling"].clone(),run_as_ceiling:row["authority"]["run_as_ceiling"].clone()};
        if let Some(prior)=profiles.iter().find(|p|p.identity==next.identity) {
            require(*prior==next,"installed_profile_ambiguous")?;
        } else {profiles.push(next);}
    }
    Ok(profiles)
}
pub(super) fn derive(state: &State, source: &Source, principal: &str) -> Result<ExecutionProfile> {
    require(source.schema=="climax.installed-profile-source/1" && !source.profiles.is_empty()
        && source.profiles.len()<=64 && source.profiles.get(source.profile_index)==Some(&source.profile),"installed_profile_source")?;
    scalar(&source.release_sha256,"digest")?;scalar(&source.enrollment_sha256,"digest")?;
    require(source.enrollment_path.starts_with('/') && source.enrollment_path.len()<=4096
        && commitment(&source.enrollment)?==source.enrollment_sha256,"installed_enrollment_digest")?;
    native(&source.target,"target")?;
    let selected=&source.profile;
    require(selected.identity==physical(&selected.identity)?
        && selected.identity==physical(&source.enrollment["identity"])?
        && source.target==json!({"host_ref":selected.identity["host_ref"],"host_generation":selected.identity["host_generation"],
            "broker_ref":selected.identity["broker"]["ref"],"broker_generation":selected.identity["broker"]["generation"]}),"installed_profile_identity")?;
    let host=state.hosts.get(string(&source.target["host_ref"])?).ok_or("registered_host_required")?;
    let registered=&host.registration.enrollment;
    require(!host.revoked && registered["target"]==source.target && registered["mode"]=="online"
        && host.registration.supported_modes.contains("online")
        && registered["policy"]["authority_id"]==state.installation.authority_id
        && registered["policy"]["authority_generation"]==state.installation.authority_generation.to_string(),"registered_host_changed")?;
    let schema=string(&source.enrollment["schema"])?;
    let historical=["climax.host-enrollment/1","climax.host-enrollment/2"].contains(&schema);
    let digest=commitment(&source.profiles)?;
    if historical {
        require(historical_profiles(&source.enrollment)?==source.profiles
            && registered["legacy_bootstrap"]==json!({"schema":schema,"raw_digest":source.enrollment_sha256}),"registered_enrollment_changed")?;
        let legacy=schema=="climax.host-enrollment/1" && source.profiles.len()==1
            && registered["local_ceiling_digest"]==commitment(&selected.ceiling)?;
        require(legacy || registered["local_ceiling_digest"]==digest,"registered_enrollment_changed")?;
    } else {
        // Fresh native registration commits the exact maximum, not a historical
        // bootstrap image. Do not fabricate or claim the missing raw-digest link.
        require(["climax.packaged-native-host/1","climax.packaged-native-host/2"].contains(&schema)
            && registered["legacy_bootstrap"].is_null() && registered["local_ceiling_digest"]==digest,"registered_enrollment_changed")?;
    }
    require(source.profiles.iter().all(|p|p.identity==selected.identity),"installed_profile_ambiguous")?;
    let bounds=climax_contracts::authorization::intersect(&selected.ceiling,
        &[selected.workspace_ceiling.clone(),selected.run_as_ceiling.clone()])?;
    scalar(&source.shell.sha256,"digest")?;
    let material=source.shell.material.as_object().ok_or("installed_shell")?;
    require(material.len()==2 && material.contains_key("ref") && material.contains_key("digest"),"installed_shell")?;
    scalar(string(&material["digest"])? ,"digest")?;
    let reference=string(&material["ref"])?;
    require(["climax.execution-binding/1/", "climax.execution-binding/2/"].into_iter().any(|prefix|
        reference.strip_prefix(prefix).is_some_and(|v|v.len()<=10 && v.parse::<u32>().is_ok_and(|n|n.to_string()==v))),"installed_shell")?;
    require(source.enrollment["executables"].as_array().is_some_and(|rows|rows.iter().any(|row|
        row["path"]==source.shell.path && row["sha256"]==source.shell.sha256 && row["material"]==source.shell.material)),"installed_shell")?;
    let member=state.eligible(principal)?;
    let mut identity=selected.identity.clone();
    identity["principal"]=state.subject(principal);identity["principal_generation"]=member.principal["generation"].clone();
    identity["membership_revision"]=member.membership["revision"].clone();
    identity["authority_generation"]=json!(state.installation.authority_generation.to_string());
    identity["policy_epoch"]=json!(state.installation.control_revision.to_string());
    let profile=ExecutionProfile{target:source.target.clone(),identity,bounds,workspace:source.workspace.clone(),
        shell:source.shell.path.clone(),timeout_ms:source.timeout_ms,validity:source.validity.clone()};
    let candidate=Configuration{schema:"climax.configuration/3".into(),connections:BTreeMap::new(),
        profiles:BTreeMap::from([("installed".into(),profile.clone())]),diagnostics:Diagnostics{enabled:true,max_events:100,retention_ms:60000}};
    candidate.validate(state)?;Ok(profile)
}
