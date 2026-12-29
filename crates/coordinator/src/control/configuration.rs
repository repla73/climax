//! Managed settings are part of the existing signed SQLite authority image.
//! They describe desired operation; applying them never grants native permission.
use super::*;
use climax_contracts::validity::Validity;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub schema: String,
    pub connections: BTreeMap<String, Connection>,
    pub profiles: BTreeMap<String, ExecutionProfile>,
    pub diagnostics: Diagnostics,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub instance: Option<super::configuration_v2::Instance>,
    pub enabled: bool,
    pub transport: String,
    pub principal: String,
    pub application: String,
    pub application_generation: u64,
    pub peer_uid: u32,
    pub admission: String,
    pub profile: String,
    pub configuration_ref: String,
    pub settings: Value,
    pub session_ms: u64,
    pub validity: Validity,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionProfile {
    pub target: Value,
    pub identity: Value,
    pub bounds: Value,
    pub workspace: String,
    pub shell: String,
    pub timeout_ms: u64,
    pub validity: Validity,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    pub enabled: bool,
    pub max_events: u64,
    pub retention_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedConfiguration {
    pub desired_revision: u64,
    pub desired: Configuration,
    pub components: BTreeMap<String, ComponentStatus>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ComponentStatus {
    pub desired_revision: u64,
    pub applied_revision: Option<u64>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub apply_requested_revision: Option<u64>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub runtime_digest: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub retained_applied_revision: Option<u64>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub retained_runtime_digest: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    authorization: Option<Projection>,
}
/// References to existing native records, not a second permission store.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Projection {
    admission: String,
    identity: String,
    submit: String,
    read: String,
    entitlement: String,
    owned_entitlement: bool,
    suspended: bool,
}
fn path(p: &str) -> Result<()> {
    let p = Path::new(p);
    require(p.is_absolute() && p.components().all(|c| !matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir)), "config_path")
}
fn reject_secrets(value: &Value) -> Result<()> {
    match value {
        Value::Object(fields) => for (key,value) in fields {
            require(!["api_key","token","password","private_key","cookie","authorization","handle"].contains(&key.as_str()), "config_secret_reference")?;
            reject_secrets(value)?;
        },
        Value::Array(values) => for value in values { reject_secrets(value)?; },
        _ => {},
    }
    Ok(())
}
fn fields(v:&Value, names:&[&str]) -> Result<()> {
    require(v.as_object().is_some_and(|m| m.len()==names.len() && names.iter().all(|n|m.contains_key(*n))),"config_runtime")
}
fn connection_commitment(value:&Value)->Result<String> {
    // Preserve the accepted Python connection_digest encoding (ensure_ascii),
    // including non-ASCII semantic paths. The explicit domain separates the
    // current audit-bound identity context from earlier commitments.
    use std::fmt::Write;
    let raw=String::from_utf8(canonical(value)?).map_err(|_|"config_runtime")?;
    let mut ascii=String::new();
    // Python ensure_ascii also escapes DEL. Preserve prior domains byte-for-byte;
    // the new /4 domain uses the complete Python escaping rule.
    let current=value["schema"]=="climax.openai-connection-context/4";
    for c in raw.chars() {
        if c.is_ascii() && (!current || c!='\u{7f}'){ascii.push(c);}else{
            for unit in c.encode_utf16(&mut [0;2]) {write!(&mut ascii,"\\u{unit:04x}").map_err(|_|"config_runtime")?;}
        }
    }
    Ok(hash(ascii.as_bytes()))
}
// Return a validated, explicit trust identity. Never compare missing association
// fields: null equality cannot establish that two whole-tunnel grants match.
fn openai_trust_context(connection:&Value)->Result<&Value> {
    require(connection["scope"]=="provider_permitted_callers","config_identity")?;
    let context=match connection["schema"].as_str() {
        Some("climax.dedicated-tunnel/1") => {
            fields(connection,&["schema","scope","associations","metadata_credential"])?;
            let context=&connection["associations"];
            fields(context,&["id","organization_ids","workspace_ids","tenant_ids"])?;
            let mut total=0;
            for key in ["organization_ids","workspace_ids","tenant_ids"] {
                let values=context[key].as_array().ok_or("config_identity")?;require(values.len()<=128,"config_limit")?;
                let mut last=None;
                for v in values {let id=string(v)?;scalar(id,"id")?;require(last.is_none_or(|p|p<id),"config_identity")?;last=Some(id);total+=1;}
            }
            require(total>0,"config_identity")?;
            context
        },
        Some("climax.dedicated-tunnel/2") => {
            fields(connection,&["schema","scope","trust_mode","tunnel","metadata_credential"])?;
            require(connection["trust_mode"]=="provider_tunnel_id","config_identity")?;
            let context=&connection["tunnel"];fields(context,&["id","organization_id"])?;
            if !context["organization_id"].is_null() {
                let organization=string(&context["organization_id"])?;
                require((1..=128).contains(&organization.len())
                    && organization.as_bytes()[0].is_ascii_alphanumeric()
                    && organization.bytes().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(&c)),"config_identity")?;
            }
            context
        },
        _ => return Err("config_identity"),
    };
    let tunnel=string(&context["id"])?;
    let tail=tunnel.strip_prefix("tunnel_").ok_or("config_identity")?;
    let valid=|v:&str|v.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit());
    require(tail.is_ascii() && ((tail.len()==32 && valid(tail)) || (tail.len()==37 && tail.as_bytes()[4]==b'_' && valid(&tail[..4]) && valid(&tail[5..]))),"config_identity")?;
    Ok(context)
}
fn same_openai_trust(a:&Value,b:&Value)->bool {
    match (openai_trust_context(a),openai_trust_context(b)) {
        (Ok(a_context),Ok(b_context)) => a["schema"]==b["schema"] && a["scope"]==b["scope"]
            && a.get("trust_mode")==b.get("trust_mode") && a_context==b_context,
        _ => false,
    }
}
fn runtime(c:&Connection,state:&State)->Result<()> {
    let v=&c.settings;
    fields(v,&["authentication","boundary","native","connection","brokers"])?;
    let auth=&v["authentication"];fields(auth,&["schema","mode","owner_principal","carriers"])?;
    require(auth["schema"]=="climax.authentication-config/1" && auth["mode"]=="single_owner","config_identity")?;
    fields(&auth["carriers"],&["chatgpt"])?;
    let chat=&auth["carriers"]["chatgpt"];fields(chat,&["identity","tunnel_id","app_id","boundary_ref"])?;
    require(chat["identity"]=="owner_binding" && chat["app_id"]==c.application,"config_identity")?;
    scalar(string(&chat["boundary_ref"])? ,"id")?;
    let b=&v["boundary"];fields(b,&["transport","uid","context_digest","audit_path"])?;
    let digest = string(&b["context_digest"])?;
    require(digest.len() == 64 && digest.bytes().all(|x| matches!(x, b'0'..=b'9' | b'a'..=b'f')),
        "config_identity")?;
    let mut native_fields=vec!["socket","uid","gid","application","application_generation","session_ms"];
    if let Some(timeout)=v["native"].get("request_timeout_ms") {
        require(timeout.as_u64().is_some_and(|v|(1000..=120000).contains(&v)),"config_runtime")?;
        native_fields.push("request_timeout_ms");
    }
    require(v["native"]["gid"].as_u64().is_some_and(|v|v<=u32::MAX as u64),"config_runtime")?;
    fields(&v["native"],&native_fields)?;
    require(v["native"]["uid"]==state.local_uid,"config_identity")?;
    let connection=&v["connection"];
    let context=openai_trust_context(connection)?;
    require(context["id"]==chat["tunnel_id"],"config_identity")?;
    let brokers=v["brokers"].as_object().ok_or("config_runtime")?;
    require(!brokers.is_empty()&&brokers.len()<=128,"config_limit")?;
    for (host,r) in brokers {
        scalar(host,"id")?;fields(r,&["socket","uid","project_id","host_generation","owner"])?;
        path(string(&r["socket"])?)?;require(r["uid"].as_u64().is_some_and(|u|u<=u32::MAX as u64),"config_identity")?;
        scalar(string(&r["project_id"])? ,"id")?;
        native(&json!({"host_ref":host,"host_generation":r["host_generation"],"broker_ref":r["owner"]["broker_ref"],"broker_generation":r["owner"]["broker_generation"]}),"target")?;
    }
    let commitment=if connection["schema"]=="climax.dedicated-tunnel/2" {
        json!({"schema":"climax.openai-connection-context/4","connection_schema":"climax.dedicated-tunnel/2",
            "scope":"provider_permitted_callers","trust_mode":"provider_tunnel_id","tunnel":context,
            "principal":auth["owner_principal"],"connection":chat,"native":v["native"],"brokers":v["brokers"],
            "audit_path":b["audit_path"],"transport":{"transport":b["transport"],"uid":b["uid"]}})
    } else {
        json!({"schema":"climax.openai-connection-context/3","scope":"provider_permitted_callers","associations":context,"principal":c.principal,
            "connection":chat,"native":v["native"],"brokers":v["brokers"],"audit_path":b["audit_path"],"transport":{
                "transport":b["transport"],"uid":b["uid"]}})
    };
    require(b["context_digest"]==connection_commitment(&commitment)?,"config_identity")
}
impl Configuration {
    pub(super) fn validate(&self, state: &State) -> Result<()> {
        require(self.schema == "climax.configuration/3", "unsupported_schema")?;
        require(self.connections.len() <= 32 && self.profiles.len() <= 64, "config_limit")?;
        require((1..=10000).contains(&self.diagnostics.max_events)
            && (1000..=31_536_000_000).contains(&self.diagnostics.retention_ms), "config_diagnostics")?;
        let mut applications = BTreeSet::new();
        let mut peers = BTreeSet::new();
        let mut refs = BTreeSet::new();
        let mut sockets=BTreeSet::new();
        let mut audits=BTreeSet::new();
        let mut endpoints=BTreeSet::new();
        let mut listeners=BTreeSet::new();
        let mut credentials=BTreeMap::new();
        for (id, c) in &self.connections {
            scalar(id, "id")?;
            require(["openai_tunnel", "cloudflare_tunnel", "tailscale"].contains(&c.transport.as_str()), "unsupported_transport")?;
            require(c.instance.is_some(), "config_instance")?;
            if let Some(instance) = &c.instance {
                super::configuration_v2::validate_instance(id, c, &self.profiles)?;
                for reference in instance.secret_refs.values() {
                    require(credentials.insert(reference.path.as_str(),id).is_none_or(|existing|existing==id), "config_secret_scope")?;
                }
                if c.transport != "openai_tunnel" {
                    require(endpoints.insert(string(&c.settings["connection"]["endpoint"] )?)
                        && listeners.insert(c.settings["connection"]["listen"].to_string()), "config_connection_conflict")?;
                }
            }
            scalar(&c.application, "id")?;
            require(c.application.bytes().all(|c|c.is_ascii_alphanumeric()||b"._-".contains(&c)),"config_identity")?;
            require(sockets.insert(c.settings["native"]["socket"].as_str().ok_or("config_runtime")?)
                && audits.insert(c.settings["boundary"]["audit_path"].as_str().ok_or("config_runtime")?),"config_connection_conflict")?;
            require(c.settings["native"]["socket"].as_str().unwrap().len()<108,"config_path")?;
            scalar(&c.admission, "id")?;
            native(&state.subject(&c.principal), "native-subject")?;
            require(state.members.contains_key(&c.principal), "config_principal")?;
            require(self.profiles.contains_key(&c.profile), "config_profile")?;
            require(self.profiles[&c.profile].identity["principal"] == state.subject(&c.principal), "config_identity")?;
            require(c.peer_uid != 0 && c.peer_uid != state.local_uid
                && c.application_generation > 0 && (1000..=86_400_000).contains(&c.session_ms), "config_identity")?;
            require(applications.insert(&c.application) && peers.insert(c.peer_uid)
                && refs.insert(c.configuration_ref.as_str()), "config_connection_conflict")?;
            path(&c.configuration_ref)?;
            if c.transport == "openai_tunnel" {
            require(c.settings.is_object() && c.settings.as_object().unwrap().keys().all(|k|
                ["authentication","boundary","native","connection","brokers"].contains(&k.as_str())), "config_runtime")?;
            require(c.settings["authentication"]["owner_principal"] == c.principal
                && c.settings["native"]["application"] == c.application
                && c.settings["native"]["application_generation"] == c.application_generation
                && c.settings["native"]["session_ms"] == c.session_ms
                && c.settings["boundary"]["uid"] == c.peer_uid
                && c.settings["boundary"]["transport"] == "tunnel_stdio", "config_identity")?;
            for reference in [ &c.settings["connection"]["metadata_credential"],
                &c.settings["boundary"]["audit_path"], &c.settings["native"]["socket"] ] {
                path(reference.as_str().ok_or("config_secret_reference")?)?;
            }
            runtime(c,state)?;
            } else {
                super::configuration_v2::validate_runtime(id,c,state)?;
            }
            reject_secrets(&c.settings)?;
            c.validity.validate()?;
        }
        for (id, p) in &self.profiles {
            scalar(id, "id")?;
            native(&p.target, "target")?;
            // The identity is exact host-owned inventory, never inferred from labels.
            native(&p.identity, "identity")?;
            climax_contracts::authorization::check_bounds(&p.bounds)?;
            require(p.bounds["native_privilege"] == "host_user"
                && p.bounds["run_as"] != "uid-0"
                && p.bounds["scope"]["host_ref"] == p.target["host_ref"]
                && p.identity["host_ref"] == p.target["host_ref"]
                && p.identity["host_generation"] == p.target["host_generation"]
                && p.identity["run_as"]["ref"] == p.bounds["run_as"]
                && p.timeout_ms > 0
                && p.timeout_ms <= p.bounds["limits"]["wall_ms"].as_u64().unwrap_or(0), "config_execution_profile")?;
            require(p.identity["broker"]["ref"] == p.target["broker_ref"]
                && p.identity["broker"]["generation"] == p.target["broker_generation"], "config_execution_profile")?;
            path(&p.workspace)?; path(&p.shell)?; p.validity.validate()?;
        }
        // Secret references never alias another worker or a writable projection,
        // audit, or native endpoint. No credential bytes are read by management.
        require(credentials.keys().all(|path| !refs.contains(path) && !sockets.contains(path)
            && !audits.contains(path)), "config_secret_scope")?;
        let connections:Vec<_>=self.connections.values().filter(|c|c.enabled).collect();
        for (index,a) in connections.iter().enumerate() {
            for b in &connections[index+1..] {
                let p=&self.profiles[&a.profile];let q=&self.profiles[&b.profile];
                if a.principal==b.principal && p.target==q.target && resource(p)==resource(q) && overlap(&p.bounds,&q.bounds) {
                    require(p.bounds==q.bounds && validity(a,p)==validity(b,q),"config_authorization_conflict")?;
                }
            }
        }
        require(encode(self)?.len() <= 131072, "config_limit")
    }
}
fn overlap(a:&Value,b:&Value)->bool {
    climax_contracts::authorization::intersect(a,&[b.clone()]).is_ok()
        || climax_contracts::authorization::intersect(b,&[a.clone()]).is_ok()
}
fn validity(c:&Connection,p:&ExecutionProfile)->Validity {
    if c.validity.narrows(&p.validity) {c.validity.clone()} else {p.validity.clone()}
}
fn resource(p:&ExecutionProfile)->Value {
    if p.identity["workspace"].is_null() {
        json!({"kind":"host","host_ref":p.target["host_ref"],"host_generation":p.target["host_generation"],"include_descendants":false})
    } else {
        json!({"kind":"workspace","host_ref":p.target["host_ref"],"host_generation":p.target["host_generation"],
            "workspace_ref":p.identity["workspace"]["ref"],"workspace_generation":p.identity["workspace"]["generation"]})
    }
}
pub(super) fn same_identity(a:&Connection,b:&Connection,p:&ExecutionProfile,q:&ExecutionProfile)->bool {
    // Credentials/lifecycle may rotate, but a provider/instance generation,
    // trust root, authenticated caller scope, endpoint or exact route change
    // cannot silently inherit a whole-connection admission.
    let instance_identity = match (&a.instance, &b.instance) {
        (Some(a), Some(b)) => a.generation == b.generation && a.exposure == b.exposure && a.routes == b.routes,
        _ => false,
    };
    let provider_identity = if a.transport == "openai_tunnel" && b.transport == "openai_tunnel" {
        same_openai_trust(&a.settings["connection"],&b.settings["connection"])
    } else {
        a.settings["connection"] == b.settings["connection"]
            && a.settings["boundary"]["boundary_ref"] == b.settings["boundary"]["boundary_ref"]
    };
    instance_identity && provider_identity && a.transport==b.transport && a.principal==b.principal && a.application==b.application
        && a.application_generation==b.application_generation && a.peer_uid==b.peer_uid && a.admission==b.admission
        // Retained consent permits only the existing native bounds relation
        // and monotonic duration reductions, never inferred profile ordering.
        && p.target==q.target && p.identity==q.identity && p.workspace==q.workspace && p.shell==q.shell
        && climax_contracts::authorization::within(&q.bounds,&p.bounds).is_ok()
        && q.timeout_ms<=p.timeout_ms && b.session_ms<=a.session_ms
        && b.validity.narrows(&a.validity) && q.validity.narrows(&p.validity)
        && super::configuration_v2::same_authentication(a,b)
        && a.settings["brokers"]==b.settings["brokers"]
        && ["transport","uid","audit_path"].iter().all(|k|a.settings["boundary"][k]==b.settings["boundary"][k])
        && ["socket","uid","gid","application","application_generation"].iter().all(|k|a.settings["native"][k]==b.settings["native"][k])
}
fn prefix(id:&str,revision:u64)->String {
    hash(format!("climax.config-grant/1\0{id}\0{revision}").as_bytes())
}
fn projection(s:&State,id:&str,config:&ManagedConfiguration)->Option<Projection> {
    let status=config.components.get(id)?;
    if let Some(p)=&status.authorization { return Some(p.clone()); }
    // Recognize only this implementation's exact original native projection.
    // Never claim ownership of an unrelated admission or manually created grant.
    let c=config.desired.connections.get(id)?;
    let a=s.local_admissions.get(&c.admission)?;
    let pre=prefix(id,a.creation_revision);
    if a.request.access_binding!=format!("{pre}-identity") {return None;}
    let submit=format!("{pre}-submit");
    let entitlement=s.access.get(&submit)?["entitlement_ids"].as_array()?.first()?.as_str()?.to_owned();
    let owned=config.desired.connections.iter().any(|(id,c)|
        s.local_admissions.get(&c.admission).is_some_and(|a| {
            let pre=prefix(id,a.creation_revision);
            a.request.access_binding==format!("{pre}-identity") && entitlement==format!("{pre}-execute")
        }));
    Some(Projection{admission:c.admission.clone(),identity:a.request.access_binding.clone(),submit,
        read:format!("{pre}-read"),entitlement,owned_entitlement:owned,suspended:false})
}
fn standing(s:&State,p:&Projection,time:Time)->bool {
    s.local_admissions.get(&p.admission).is_some_and(|a| a.revocation_revision.is_none()
        && a.authority_generation==s.installation.authority_generation && a.credential_generation==s.recovery_generation
        && a.request.lifetime().is_ok_and(|v|v.contains(a.issued_ms,time.now_ms,time.uncertainty_ms).is_ok())
        && s.applications.get(&a.request.application)==Some(&a.request.application_generation)
        && s.eligible(&a.request.principal).is_ok_and(|m|m.principal["generation"]==a.principal_generation && m.membership["revision"]==a.membership_revision)
        && s.links.get(&a.link_id).is_some_and(|l|l["status"]=="active" && l["generation"]==a.link_generation))
        && !s.revoked_access.contains(&p.identity) && !s.revalidation_required.contains(&p.identity)
        && (p.suspended || (s.access.contains_key(&p.read)
            && !s.revoked_access.contains(&p.read) && !s.revalidation_required.contains(&p.read)
            && !s.revoked_access.contains(&p.submit)
            && !s.revalidation_required.contains(&p.submit)
            && s.entitlements.get(&p.entitlement).is_some_and(|e|!e.revoked)))
}
// A matching manual grant is independent consent. The signed management result
// must identify both the original authorize_connection and its generated row.
fn reusable_control(s: &State, control: &Value) -> Result<bool> {
    let config = s.configuration.as_ref().ok_or("config_missing")?;
    // Removing the creating connection preserves the control grant for
    // operations already owned. Its receipt still identifies the same grant.
    for id in config.components.keys() {
        let digest = ControlAuthority::body("mutation", &Mutation::AuthorizeConnection { connection: id.clone() })?;
        for receipt in s.results.values().filter(|r| r.change_digest == digest) {
            let binding_id = format!("{}-control", prefix(id, receipt.committed_revision));
            if !receipt.object_ids.contains(&binding_id) || s.revoked_access.contains(&binding_id)
                || s.revalidation_required.contains(&binding_id) { continue; }
            let Some(binding) = s.access.get(&binding_id) else { continue; };
            let mut expected = control.clone();
            expected["id"] = json!(binding_id);
            expected["revision"] = json!(receipt.committed_revision.to_string());
            if *binding == expected { return Ok(true); }
        }
    }
    Ok(false)
}
fn retire(s:&mut State,p:&Projection,admission:bool) {
    s.revoked_access.insert(p.submit.clone());s.revoked_access.insert(p.read.clone());
    if admission {
        s.revoked_access.insert(p.identity.clone());
        if let Some(a)=s.local_admissions.get_mut(&p.admission) {
            a.revocation_revision.get_or_insert(s.installation.control_revision);
        }
        for session in s.sessions.values_mut().filter(|v|v.local_admission.as_ref()==Some(&p.admission)) {
            session.revocation_revision.get_or_insert(s.installation.control_revision);
        }
    }
    // Original-self operation control bindings survive: receipts and running
    // operations keep their original principal/owner even after reconfiguration.
}
fn retire_unused_entitlement(s:&mut State,p:&Projection) {
    if p.owned_entitlement && !s.access.iter().any(|(id,b)| !s.revoked_access.contains(id)
        && b["entitlement_ids"].as_array().is_some_and(|ids|ids.contains(&json!(p.entitlement)))) {
        if let Some(e)=s.entitlements.get_mut(&p.entitlement) {e.revoked=true;}
    }
}
// The journal holds durable generation fences. Its location is native identity,
// independent of the configurable connection ID or provider. Historical native
// admissions can prove an exact prior commitment; they never restore authority.
fn audit_bindings(state:&State,desired:&Configuration)->Result<()> {
    for (id,c) in &desired.connections {
        let previous=state.configuration.as_ref().and_then(|config|
            config.desired.connections.values().find(|before|before.application==c.application
                && before.application_generation==c.application_generation));
        if let Some(before)=previous {
            require(before.settings["boundary"]["audit_path"]==c.settings["boundary"]["audit_path"],
                "config_audit_binding")?;
        } else {
            require(state.applications.get(&c.application).is_none_or(|g| *g <= c.application_generation),
                "stale_generation")?;
            let historical:Vec<_>=state.local_admissions.values().filter(|a|
                a.request.application==c.application
                    && a.request.application_generation==c.application_generation).collect();
            if !historical.is_empty() {
                let expected=owner_connection(id,c)?;
                require(historical.iter().any(|a|a.request.owner_connection.as_ref()==Some(&expected)),
                    "config_audit_binding")?;
            }
        }
    }
    Ok(())
}
pub(super) fn replace(state:&mut State,desired:&Configuration,actor:&CurrentActor,
    verifier:&dyn ProviderVerifier,time:Time)->Result<Vec<String>> {
    desired.validate(state)?;
    let revision=state.installation.control_revision;
    let old=state.configuration.clone();
    audit_bindings(state, desired)?;
    let mut components=BTreeMap::new();let mut retired=Vec::new();let mut renew=Vec::new();
    for (id,c) in &desired.connections {
        let previous=old.as_ref().and_then(|o|o.desired.connections.get(id));
        let unchanged=previous==Some(c) && old.as_ref().is_some_and(|o|
            o.desired.profiles.get(&c.profile)==desired.profiles.get(&c.profile) && o.desired.diagnostics==desired.diagnostics);
        let mut status=if unchanged {old.as_ref().unwrap().components[id].clone()} else {
            ComponentStatus{desired_revision:revision,applied_revision:None,error:None,authorization:None,apply_requested_revision:None,runtime_digest:None,retained_applied_revision:None,retained_runtime_digest:None}
        };
        if !unchanged && c.instance.is_some() {
            if let Some(prior)=old.as_ref().and_then(|configuration|configuration.components.get(id)) {
                status.retained_applied_revision=prior.applied_revision.or(prior.retained_applied_revision);
                status.retained_runtime_digest=prior.runtime_digest.clone().or_else(||prior.retained_runtime_digest.clone());
                if status.retained_runtime_digest.is_none() {status.retained_applied_revision=None;}
            }
        }
        if let Some(o)=&old && let Some(before)=previous && let Some(mut proj)=projection(state,id,o) {
            let p=&o.desired.profiles[&before.profile];let q=&desired.profiles[&c.profile];
            let compatible=same_identity(before,c,p,q);
            let changed=before!=c || p!=q;
            if !changed {
                status.authorization=Some(proj);
            } else {
                let approved=compatible && standing(state,&proj,time);
                let suspend=approved && !c.enabled;
                let keep=approved && state.local_admissions.get(&proj.admission).is_some_and(|a|
                    a.request.max_session_ms==c.session_ms && a.request.lifetime().is_ok_and(|v|v==validity(c,q))
                    && a.request.owner_connection.as_ref().is_some_and(|o|c.settings["boundary"]["context_digest"]==o.context_digest));
                retire(state,&proj,!(suspend||keep));retired.push(proj.clone());
                if suspend {
                    proj.suspended=true;status.authorization=Some(proj);
                } else if approved && c.enabled && validity(c,q).contains(0,time.now_ms,time.uncertainty_ms).is_ok() {
                    renew.push((id.clone(),if keep {Some(proj)} else {None}));
                }
            }
        }
        components.insert(id.clone(),status);
    }
    if let Some(o)=&old {
        for (id,previous) in o.components.iter().filter(|(id,_)|!desired.connections.contains_key(*id)) {
            if let Some(proj)=projection(state,id,o) {retire(state,&proj,true);retired.push(proj);}
            components.insert(id.clone(),if o.desired.connections.contains_key(id) {
                ComponentStatus{desired_revision:revision,applied_revision:None,error:None,authorization:None,apply_requested_revision:None,runtime_digest:None,retained_applied_revision:None,retained_runtime_digest:None}
            } else {previous.clone()});
        }
    }
    for p in &retired {retire_unused_entitlement(state,p);}
    state.configuration=Some(ManagedConfiguration{desired_revision:revision,desired:desired.clone(),components});
    // All obsolete submit grants are retired before creating any successors.
    // Existing native validation/delegation/receipts own this one CAS transaction.
    for (id,anchor) in renew {project_connection(state,actor,&id,verifier,time,anchor,false)?;}
    Ok(vec!["configuration".into()])
}
const RETIRED: &str = "application_generation_retired";

fn retired(state: &State, connection: &Connection) -> bool {
    connection.enabled && state.applications.get(&connection.application)
        .is_some_and(|current| *current > connection.application_generation)
}

pub(super) fn project_retirement(state: &State, connection: &Connection, status: &mut ComponentStatus) {
    if retired(state, connection) {
        status.error = Some(RETIRED.into());
        status.applied_revision = None;
        status.runtime_digest = None;
        status.authorization = None;
    }
}

pub(super) fn applied(state: &mut State, component: &str, revision: u64, error: &Option<String>) -> Result<Vec<String>> {
    if let Some(code) = error {
        require(["connection_unavailable", "authentication", "config_identity", "config_path", "apply_failed"].contains(&code.as_str()), "config_error_code")?;
    }
    // A still-enabled but superseded peer can never adopt its projection.
    // Do not let a delayed apply request commit after that durable fence.
    if let Some(c) = state.configuration.as_ref().and_then(|v| v.desired.connections.get(component)) {
        require(!retired(state, c), RETIRED)?;
    }
    let config = state.configuration.as_mut().ok_or("config_missing")?;
    let enabled=config.desired.connections.get(component).is_some_and(|c|c.enabled);
    let status = config.components.get_mut(component).ok_or("config_component")?;
    require(status.desired_revision == revision, "config_conflict")?;
    if status.runtime_digest.is_some() {
        status.retained_applied_revision=status.applied_revision;
        status.retained_runtime_digest=status.runtime_digest.clone();
    }
    status.error = error.clone();
    status.runtime_digest=None;
    status.applied_revision=None;
    status.apply_requested_revision=if error.is_none(){Some(revision)}else{None};
    // Disabled/removed native listeners and admissions are already fenced.
    // Enabled carriers must acknowledge actual adoption through their OS lane.
    if !enabled && error.is_none(){status.applied_revision=Some(revision);}
    Ok(vec![component.to_owned()])
}
pub(super) fn runtime_projection(c:&Connection)->Value {
    json!({"schema":"climax.connection-projection/3","settings":c.settings,"instance":c.instance})
}
fn runtime_digest(c:&Connection)->Result<String> {Ok(hash(&canonical(&runtime_projection(c))?))}
fn owner_connection(id:&str,c:&Connection)->Result<OwnerConnection> {
    if c.transport != "openai_tunnel" { return super::configuration_v2::owner_connection(id,c); }
    let connection=&c.settings["authentication"]["carriers"]["chatgpt"];
    require(connection["identity"]=="owner_binding", "config_identity")?;
    Ok(OwnerConnection {schema:"climax.owner-connection/3".into(),
        tunnel_id:string(&connection["tunnel_id"])?.into(),app_id:c.application.clone(),
        boundary_ref:string(&connection["boundary_ref"])?.into(),
        context_digest:string(&c.settings["boundary"]["context_digest"])?.into(),
        provider:None,connection_id:None,generation:None})
}
fn adopted(status:&ComponentStatus,c:&Connection)->bool {
    status.applied_revision==Some(status.desired_revision) && status.error.is_none()
        && status.runtime_digest.as_ref().is_some_and(|d|runtime_digest(c).is_ok_and(|v|v==*d))
}
impl ControlAuthority {
    pub(super) fn preparation_profile(&self, actor: &Actor, current: &CurrentActor, revision: u64,
        target: &Value) -> Result<Value> {
        let state = &self.store.state;
        require(revision == state.installation.control_revision, "stale_policy")?;
        let session = self.local_session_record(actor).ok_or("authentication")?;
        let config = state.configuration.as_ref().ok_or("config_missing")?;
        let (id, c) = config.desired.connections.iter().find(|(_, c)| c.application == session.application)
            .ok_or("config_connection_denied")?;
        require(c.enabled && c.principal == current.principal && c.application_generation == session.application_generation
            && !retired(state, c), "config_connection_denied")?;
        let status = config.components.get(id).ok_or("config_missing")?;
        require(adopted(status, c), "config_apply_pending")?;
        let profile = config.desired.profiles.get(&c.profile).ok_or("config_missing")?;
        require(&profile.target == target, "binding_mismatch")?;
        Ok(json!({"connection":id, "profile_id":c.profile, "profile":profile,
            "settings_digest":status.runtime_digest, "control_revision":revision}))
    }

    /// Only the configured application's kernel-authenticated peer can observe
    /// or acknowledge its projection. This grants no session or execution right.
    pub(super) fn runtime_configuration(&mut self,peer:&LocalPeer,application:&str,generation:u64,
        adoption:Option<(u64,&str,Option<&str>)>,time:Time)->Result<Value> {
        self.time(time)?;
        let config=self.store.state.configuration.as_ref().ok_or("config_missing")?;
        let (id,c)=config.desired.connections.iter().find(|(_,c)|c.application==application).ok_or("config_connection_denied")?;
        require(c.peer_uid==peer.uid && c.application_generation==generation,"authentication")?;
        require(self.store.state.applications.get(application).is_none_or(|g| *g <= generation),
            "config_connection_denied")?;
        let id=id.clone();let settings=c.settings.clone();let projection=runtime_projection(c);let instance=c.instance.clone();
        let status=&config.components[&id];
        let revision=status.desired_revision;
        // Legacy applied metadata is an adoption request, never runtime proof.
        let requested=status.apply_requested_revision==Some(revision)
            || (status.runtime_digest.is_none() && status.applied_revision==Some(revision));
        let digest=runtime_digest(c)?;
        if let Some((expected,actual,error))=adoption {
            require(c.enabled, "config_connection_denied")?;
            require(requested && expected==revision && actual==digest,"config_conflict")?;
            if let Some(code)=error {require(["runtime_projection_differs","runtime_reload_failed","runtime_boundary_failed"].contains(&code),"config_error_code")?;}
            let mut next=self.store.state.clone();
            let row=next.configuration.as_mut().unwrap().components.get_mut(&id).unwrap();
            let wanted_error=error.map(str::to_owned);
            let wanted_revision=if error.is_none(){Some(revision)}else{None};
            let wanted_digest=if error.is_none(){Some(digest.clone())}else{None};
            if row.error!=wanted_error || row.applied_revision!=wanted_revision || row.runtime_digest!=wanted_digest {
                row.error=wanted_error;row.applied_revision=wanted_revision;row.runtime_digest=wanted_digest;
                if error.is_none() {row.retained_applied_revision=None;row.retained_runtime_digest=None;}
                next.last_now_ms=time.now_ms;
                self.store.commit(next,&self.signing)?;
            }
        }
        let config=self.store.state.configuration.as_ref().unwrap();
        let c=&config.desired.connections[&id];let status=&config.components[&id];
        Ok(json!({"connection":id,"revision":revision,"enabled":c.enabled,"apply_requested":requested,
            "applied":adopted(status,c),"error":status.error,"settings_digest":digest,
            "settings":settings,"instance":instance,"projection":projection,"configuration_ref":c.configuration_ref,"diagnostics":config.desired.diagnostics}))
    }
}
pub(super) fn validate(state: &State) -> Result<()> {
    if let Some(c) = &state.configuration {
        c.desired.validate(state)?;
        require(c.desired_revision <= state.installation.control_revision, "recovery_required")?;
        for (id,row) in &c.components {
            if let Some(p)=&row.authorization {
                let connection=c.desired.connections.get(id).ok_or("recovery_required")?;
                let a=state.local_admissions.get(&p.admission).ok_or("recovery_required")?;
                require(a.request.access_binding==p.identity && a.request.application==connection.application
                    && a.request.principal==connection.principal
                    && state.access.get(&p.submit).is_some_and(|b|b["entitlement_ids"]==json!([p.entitlement]))
                    && state.access.contains_key(&p.read) && state.entitlements.contains_key(&p.entitlement),"recovery_required")?;
            }
            require(row.retained_applied_revision.is_some()==row.retained_runtime_digest.is_some()
                && row.retained_applied_revision.is_none_or(|revision|revision<=row.desired_revision), "recovery_required")?;
            if let Some(digest)=&row.retained_runtime_digest {scalar(digest,"digest")?;}
            require(row.apply_requested_revision.is_none_or(|r|r==row.desired_revision), "recovery_required")?;
            if let Some(digest)=&row.runtime_digest {
                let connection=c.desired.connections.get(id).ok_or("recovery_required")?;
                require(row.applied_revision==Some(row.desired_revision) && row.error.is_none()
                    && *digest==runtime_digest(connection)?,"recovery_required")?;
            }
            require(row.desired_revision <= c.desired_revision
                && row.applied_revision.is_none_or(|r| r <= row.desired_revision), "recovery_required")?;
        }
    }
    Ok(())
}

pub(super) fn admission(state: &State, r: &LocalAdmissionRequest, time: Time) -> Result<()> {
    let Some(config) = &state.configuration else { return Ok(()); };
    let Some((id,c)) = config.desired.connections.iter().find(|(_,c)| c.application == r.application) else { return Ok(()); };
    require(c.enabled && c.principal == r.principal && c.peer_uid == r.peer_uid
        && c.application_generation == r.application_generation
        && config.components.get(id).and_then(|s|s.authorization.as_ref()).map_or(c.admission.as_str(),|p|p.admission.as_str()) == r.id
        && r.max_session_ms <= c.session_ms
        && r.owner_connection.as_ref().is_some_and(|o|owner_connection(id,c).is_ok_and(|expected|*o==expected)), "config_connection_denied")?;
    if let Some(profile) = super::configuration_v2::active_profile(state,c)? {
        profile.valid_until(0, u64::MAX, time)?;
    }
    c.validity.contains(0,time.now_ms,time.uncertainty_ms)?;
    config.desired.profiles.get(&c.profile).ok_or("config_profile")?.validity.contains(0,time.now_ms,time.uncertainty_ms)?;
    let status = config.components.get(id).ok_or("config_component")?;
    require(adopted(status,c), "config_apply_pending")
}

/// The connection and direct-local projections use precisely the same existing
/// entitlement selection and ambiguity checks. No new authority record exists.
fn matching_entitlements(s:&State,subject:&Value,p:&ExecutionProfile,validity:&Validity,time:Time)->Result<Vec<String>> {
    let resource=resource(p);
    // Identical same-principal/profile grants are shared; two independent
    // connections must not manufacture ambiguous parallel entitlements.
    let matching:Vec<_>=s.entitlements.iter().filter(|(_,e)| !e.revoked
        && e.contract["schema"]=="climax.execution-entitlement/2"
        && e.contract["subject"]==*subject && e.contract["target"]==p.target
        && e.contract["resource"]==resource && e.contract["bounds"]==p.bounds
        && e.contract["approval"]=="standing"
        && e.contract["validity"]==serde_json::to_value(&validity).unwrap()
        && e.contract["not_before_ms"].as_u64().is_some_and(|n|n<=time.now_ms-time.uncertainty_ms))
        .map(|(id,_)|id.clone()).collect();
    // Group-owned consent cannot be borrowed by an independently revocable projection.
    require(!matching.iter().any(|id| super::groups::owns_entitlement(s,id)),"group_authorization_conflict")?;
    require(matching.len()<=1,"ambiguous_entitlement")?;
    require(!s.entitlements.iter().any(|(id,e)| !e.revoked && !matching.contains(id)
        && e.contract["subject"]==*subject && e.contract["target"]==p.target && e.contract["resource"]==resource
        && overlap(&e.contract["bounds"],&p.bounds)
        && climax_contracts::validity::entitlement(&e.contract).is_ok_and(|v|
            v.contains(e.contract["not_before_ms"].as_u64().unwrap_or(0),time.now_ms,time.uncertainty_ms).is_ok())
        && s.access.iter().any(|(bid,b)|!s.revoked_access.contains(bid)
            && b["entitlement_ids"].as_array().is_some_and(|ids|ids.contains(&json!(id))))),"config_authorization_conflict")?;
    Ok(matching)
}

/// One explicit operator action projects configured normal-user rights into the
/// existing admissions/access/entitlement records, in one native transaction.
pub(super) fn authorize_connection(s: &mut State, actor: &CurrentActor, id: &str,
    verifier: &dyn ProviderVerifier, time: Time) -> Result<Vec<String>> {
    project_connection(s,actor,id,verifier,time,None,true)
}
fn local_profile_prefix(id:&str,profile_sha256:&str,revision:u64)->String {
    hash(format!("climax.local-profile-grant/1\0{id}\0{profile_sha256}\0{revision}").as_bytes())
}
/// Explicit, reviewed direct-local permission. Authentication is the existing
/// kernel-authenticated native operator login, never a provider or local session.
pub(super) fn authorize_profile(s:&mut State,actor:&CurrentActor,id:&str,profile_sha256:&str,
    verifier:&dyn ProviderVerifier,time:Time)->Result<Vec<String>> {
    scalar(id,"id")?;scalar(profile_sha256,"digest")?;
    let config=s.configuration.as_ref().ok_or("config_missing")?;
    let p=config.desired.profiles.get(id).ok_or("config_profile")?.clone();
    require(hash(&canonical(&serde_json::to_value(&p).map_err(|_|"schema_invalid")?)?)==profile_sha256,"config_conflict")?;
    let subject=s.subject(&actor.principal);
    let member=s.eligible(&actor.principal)?;
    require(p.identity["principal"]==subject
        && p.identity["principal_generation"]==member.principal["generation"]
        && p.identity["membership_revision"]==member.membership["revision"]
        && p.identity["authority_generation"]==s.installation.authority_generation.to_string(),"config_identity")?;
    let host=s.hosts.get(string(&p.target["host_ref"])?).ok_or("registered_host_required")?;
    require(!host.revoked && host.registration.enrollment["target"]==p.target
        && host.registration.enrollment["mode"]=="online"
        && host.registration.supported_modes.contains("online")
        && host.registration.enrollment["policy"]["authority_id"]==s.installation.authority_id
        && host.registration.enrollment["policy"]["authority_generation"]==s.installation.authority_generation.to_string(),"registered_host_changed")?;
    p.validity.contains(0,time.now_ms,time.uncertainty_ms)?;
    let matching=matching_entitlements(s,&subject,&p,&p.validity,time)?;
    let rev=s.installation.control_revision;
    let prefix=local_profile_prefix(id,profile_sha256,rev);
    let entitlement_id=matching.first().cloned().unwrap_or_else(||format!("{prefix}-execute"));
    let resource=resource(&p);
    let host=json!({"kind":"host","host_ref":p.target["host_ref"],"host_generation":p.target["host_generation"],"include_descendants":true});
    if matching.is_empty() {
        super::management::apply(s,actor,&Mutation::CreateEntitlement{entitlement:json!({"schema":"climax.execution-entitlement/2",
            "id":entitlement_id,"subject":subject,"revision":rev.to_string(),"target":p.target,"resource":resource,
            "bounds":p.bounds,"approval":"standing","not_before_ms":time.now_ms-time.uncertainty_ms,"validity":p.validity})},verifier,time)?;
    }
    let binding=|suffix:&str,resource:Value,actions:Value,initiator:&str,entitlements:Value|json!({
        "schema":"climax.access-binding/1","id":format!("{prefix}-{suffix}"),"subject":subject,"revision":rev.to_string(),
        "resource":resource,"actions":actions,"initiator":initiator,"entitlement_ids":entitlements,"assignable_actions":[]});
    let bindings=[
        ("identity",binding("identity",json!({"kind":"installation","authority_id":s.installation.authority_id}),json!(["identity.self"]),"any",json!([]))),
        ("submit",binding("submit",resource,json!(["execution.submit"]),"any",json!([entitlement_id]))),
        ("read",binding("read",host.clone(),json!(["identity.self","inventory.read"]),"any",json!([]))),
        ("control",binding("control",host,json!(["operation.read","operation.output.read","operation.cancel"]),"self",json!([]))),
    ];
    let mut result=vec![entitlement_id];
    for (suffix,binding) in bindings {
        // Reuse only this exact local profile's independently owned rows.
        // Connection projections can retire their own identical bindings later;
        // their current or historical rows must never stand in for local consent.
        // The derived ID/revision proves provenance, not additional authority.
        let existing=s.access.iter().find(|(binding_id,b)|!s.revoked_access.contains(*binding_id)
            && !s.revalidation_required.contains(*binding_id)
            && number(&b["revision"]).is_ok_and(|revision|b["revision"]==revision.to_string()
                && binding_id.as_str()==format!("{}-{suffix}",local_profile_prefix(id,profile_sha256,revision)))
            && ["schema","subject","resource","actions","initiator","entitlement_ids","assignable_actions"].iter()
                .all(|field|b[*field]==binding[*field])).map(|(id,_)|id.clone());
        if let Some(id)=existing {result.push(id);} else {
            result.extend(super::management::apply(s,actor,&Mutation::AssignAccess{binding},verifier,time)?);
        }
    }
    Ok(result)
}
fn project_connection(s:&mut State,actor:&CurrentActor,id:&str,verifier:&dyn ProviderVerifier,time:Time,
    anchor:Option<Projection>,explicit_consent:bool)->Result<Vec<String>> {
    let config=s.configuration.as_ref().ok_or("config_missing")?;
    let c=config.desired.connections.get(id).ok_or("config_component")?.clone();
    let p=config.desired.profiles[&c.profile].clone();
    require(c.enabled, "config_connection_denied")?;
    if let Some(profile) = super::configuration_v2::active_profile(s,&c)? {
        profile.valid_until(0, u64::MAX, time)?;
    }
    c.validity.contains(0,time.now_ms,time.uncertainty_ms)?;
    p.validity.contains(0,time.now_ms,time.uncertainty_ms)?;
    let rev=s.installation.control_revision;
    let prefix=prefix(id,rev);
    let subject=s.subject(&c.principal);
    let host=json!({"kind":"host","host_ref":p.target["host_ref"],"host_generation":p.target["host_generation"],"include_descendants":true});
    let control=json!({"schema":"climax.access-binding/1","id":format!("{prefix}-control"),
        "subject":subject,"revision":rev.to_string(),"resource":host,
        "actions":["operation.read","operation.output.read","operation.cancel"],"initiator":"self",
        "entitlement_ids":[],"assignable_actions":[]});
    let grant_control = explicit_consent && !reusable_control(s, &control)?;
    if anchor.is_none() && let Some(existing)=projection(s,id,config) {
        if !existing.suspended && standing(s,&existing,time) {
            if grant_control {
                return super::management::apply(s,actor,&Mutation::AssignAccess{binding:control},verifier,time);
            }
            return Ok(vec![existing.admission,existing.entitlement]);
        }
        retire(s,&existing,true);retire_unused_entitlement(s,&existing);
    }
    let validity=validity(&c,&p);
    let resource=resource(&p);
    let identity_id=anchor.as_ref().map(|p|p.identity.clone()).unwrap_or_else(||format!("{prefix}-identity"));
    let matching=matching_entitlements(s,&subject,&p,&validity,time)?;
    let entitlement_id=matching.first().cloned().unwrap_or_else(||format!("{prefix}-execute"));
    let owned_entitlement=matching.is_empty() || s.configuration.as_ref().is_some_and(|config|
        config.components.values().any(|r|r.authorization.as_ref().is_some_and(|p|p.entitlement==entitlement_id && p.owned_entitlement)));
    let admission_id=anchor.as_ref().map(|p|p.admission.clone()).unwrap_or_else(||if s.local_admissions.contains_key(&c.admission) {format!("{prefix}-admission")} else {c.admission.clone()});
    let owner_connection=owner_connection(id,&c)?;
    let mut changes=Vec::new();
    match s.applications.get(&c.application) {
        None=>changes.push(Mutation::ApplicationGeneration{application:c.application.clone(),generation:c.application_generation}),
        Some(g)=>require(*g==c.application_generation,"stale_generation")?,
    }
    let binding=|id:String,resource:Value,actions:Value,entitlements:Value|json!({
        "schema":"climax.access-binding/1","id":id,"subject":subject,"revision":rev.to_string(),
        "resource":resource,"actions":actions,"initiator":"any","entitlement_ids":entitlements,"assignable_actions":[]});
    if anchor.is_none() { changes.push(Mutation::AssignAccess{binding:binding(identity_id.clone(),
        json!({"kind":"installation","authority_id":s.installation.authority_id}),json!(["identity.self"]),json!([]))}); }
    if matching.is_empty() { changes.push(Mutation::CreateEntitlement{entitlement:json!({"schema":"climax.execution-entitlement/2",
        "id":entitlement_id,"subject":subject,"revision":rev.to_string(),"target":p.target,"resource":resource,
        "bounds":p.bounds,"approval":"standing","not_before_ms":time.now_ms-time.uncertainty_ms,"validity":validity})}); }
    changes.push(Mutation::AssignAccess{binding:binding(format!("{prefix}-submit"),resource,
        json!(["execution.submit"]),json!([entitlement_id]))});
    changes.push(Mutation::AssignAccess{binding:binding(format!("{prefix}-read"),host,
        json!(["identity.self","inventory.read"]),json!([]))});
    // Even a context change that requires replacing the admission is not
    // consent to recreate a withdrawn (possibly shared) control grant.
    if grant_control {
        changes.push(Mutation::AssignAccess{binding:control});
    }
    if anchor.is_none() { changes.push(Mutation::AdmitLocalApplication{admission:LocalAdmissionRequest{
        id:admission_id.clone(),application:c.application,application_generation:c.application_generation,peer_uid:c.peer_uid,
        principal:c.principal,access_binding:identity_id.clone(),expires_ms:None,validity:Some(validity),
        max_session_ms:c.session_ms,owner_connection:Some(owner_connection)}}); }
    let mut result=Vec::new();
    for change in changes {result.extend(super::management::apply(s,actor,&change,verifier,time)?);}
    s.configuration.as_mut().unwrap().components.get_mut(id).unwrap().authorization=Some(Projection {
        admission:admission_id,identity:identity_id,submit:format!("{prefix}-submit"),read:format!("{prefix}-read"),
        entitlement:entitlement_id,owned_entitlement,suspended:false,
    });
    Ok(result)
}

impl ControlAuthority {
    /// Runtime routing from already validated managed data. The caller must
    /// still bind a protected operator-owned socket; no admission is implied.
    pub fn configured_listeners(&self) -> Vec<(String,u32,String)> {
        self.store.state.configuration.as_ref().map(|c| c.desired.connections.values()
            .filter(|c|c.enabled).map(|c|(c.settings["native"]["socket"].as_str().unwrap().to_owned(),c.peer_uid,c.application.clone())).collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod commitment_tests {
    use super::*;
    #[test]
    fn pure_openai_current_context_matches_python_ensure_ascii_golden() {
        // Generated independently with Python json.dumps(sort_keys=True,
        // separators=(",", ":"), ensure_ascii=True), then SHA-256.
        let context=json!({"schema":"climax.openai-connection-context/3",
            "scope":"provider_permitted_callers","audit_path":"/private/é/🚀"});
        assert_eq!(connection_commitment(&context).unwrap(),
            "71fc5d3a19c8440e59d70f8ec2ca51ca14a53cb5215f61025af62cb17ed7b41b");
        let mut prior=context.clone();prior.as_object_mut().unwrap().remove("schema");
        assert_ne!(connection_commitment(&context).unwrap(),connection_commitment(&prior).unwrap());
    }

    #[test]
    fn whole_tunnel_context_matches_complete_python_ensure_ascii_vectors() {
        let mut context=json!({"schema":"climax.openai-connection-context/4","connection_schema":"climax.dedicated-tunnel/2",
            "scope":"provider_permitted_callers","trust_mode":"provider_tunnel_id",
            "tunnel":{"id":"tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","organization_id":null},
            "audit_path":"/private/é/🚀\u{7f}","principal":"owner",
            "connection":{"identity":"owner_binding","tunnel_id":"tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","app_id":"app","boundary_ref":"stdio"},
            "native":{"socket":"/private/é/app","uid":501,"gid":20,"application":"app","application_generation":1,"session_ms":30000},
            "brokers":{"host":{"socket":"/private/🚀/broker","uid":501,"project_id":"project","host_generation":"1","owner":{"broker_ref":"broker","broker_generation":"1"}}},
            "transport":{"transport":"tunnel_stdio","uid":502}});
        assert_eq!(connection_commitment(&context).unwrap(),"c4bb378fb510aa2d6caa574c28206699ab4997fee817338df78864fdb54d9644");
        context["tunnel"]["organization_id"]=json!("Org_123-abc");
        assert_eq!(connection_commitment(&context).unwrap(),"6e32a121469895235a5dacfafe6254d6e85f3e5f613f2d37435e8a4a0bb54a42");
    }
    #[test]
    fn whole_tunnel_trust_is_closed_strict_and_never_missing_association_equality() {
        let base=json!({"schema":"climax.dedicated-tunnel/2","scope":"provider_permitted_callers",
            "trust_mode":"provider_tunnel_id","tunnel":{"id":"tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","organization_id":null},
            "metadata_credential":"/private/key"});
        assert!(openai_trust_context(&base).is_ok());
        assert!(same_openai_trust(&base,&base));
        let mut rotated=base.clone();rotated["metadata_credential"]=json!("/private/rotated");
        assert!(same_openai_trust(&base,&rotated));
        for key in ["schema","scope","trust_mode","tunnel"] {
            let mut missing=base.clone();missing.as_object_mut().unwrap().remove(key);
            assert!(openai_trust_context(&missing).is_err());assert!(!same_openai_trust(&missing,&missing));
        }
        let mut extra=base.clone();extra["associations"]=Value::Null;
        assert!(openai_trust_context(&extra).is_err());
        let mut changed=base.clone();changed["trust_mode"]=json!("association_metadata");
        assert!(openai_trust_context(&changed).is_err());
        for id in ["tunnel_legacy","tunnel_AB12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "tunnel_ab1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            "tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaA","tunnel_éééé_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
            let mut invalid=base.clone();invalid["tunnel"]["id"]=json!(id);
            assert!(openai_trust_context(&invalid).is_err(),"{id:?}");
        }
        for organization in [json!(""),json!(" org"),json!("org\n"),json!("é"),json!("a".repeat(129)),json!(5),json!(false),json!("_org")] {
            let mut invalid=base.clone();invalid["tunnel"]["organization_id"]=organization;
            assert!(openai_trust_context(&invalid).is_err());
        }
        let mut absent=base.clone();absent["tunnel"].as_object_mut().unwrap().remove("organization_id");
        assert!(openai_trust_context(&absent).is_err());
        let mut changed=base.clone();changed["tunnel"]["organization_id"]=json!("Org_123-abc");
        assert!(openai_trust_context(&changed).is_ok());assert!(!same_openai_trust(&base,&changed));
        changed=base.clone();changed["tunnel"]["id"]=json!("tunnel_ab12_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert!(openai_trust_context(&changed).is_ok());assert!(!same_openai_trust(&base,&changed));
        let legacy=json!({"schema":"climax.dedicated-tunnel/1","scope":"provider_permitted_callers",
            "associations":{"id":base["tunnel"]["id"],"organization_ids":["org"],"workspace_ids":[],"tenant_ids":[]},
            "metadata_credential":"/private/key"});
        assert!(same_openai_trust(&legacy,&legacy));
        assert!(!same_openai_trust(&base,&legacy));assert!(!same_openai_trust(&legacy,&base));
        let mut missing=legacy.clone();missing.as_object_mut().unwrap().remove("associations");
        assert!(!same_openai_trust(&missing,&missing));
    }
}
