//! Current provider-neutral managed connection metadata and semantic identity.
//! This module validates desired data only; credentials remain protected references
//! and provider evidence is verified by the native authority at session issuance.
use super::*;
use super::configuration::{Connection, ExecutionProfile};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub generation: u64,
    pub exposure: String,
    pub routes: BTreeMap<String, Route>,
    pub lifecycle: InstanceLifecycle,
    pub health: HealthPolicy,
    pub secret_refs: BTreeMap<String, SecretReference>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub project_id: String,
    pub target: Value,
    pub protocol: String,
    pub profile: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstanceLifecycle {
    pub on_disable: String,
    pub drain_timeout_ms: u64,
    pub reconnect_backoff_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HealthPolicy {
    pub interval_ms: u64,
    pub timeout_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretReference {
    pub provider: String,
    pub instance: String,
    pub operation: String,
    pub path: String,
}
fn fields(value: &Value, names: &[&str]) -> Result<()> {
    require(value.as_object().is_some_and(|map| map.len() == names.len()
        && names.iter().all(|name| map.contains_key(*name))), "config_runtime")
}
fn path(value: &str) -> Result<()> {
    let path = Path::new(value);
    require(!value.is_empty() && value.len() <= 4096 && !value.contains('\0') && path.is_absolute() && path.components().all(|part|
        !matches!(part, std::path::Component::ParentDir | std::path::Component::CurDir)), "config_path")
}
fn nonempty_sorted(value: &Value) -> Result<Vec<&str>> {
    let values = strings(value)?;
    require(!values.is_empty() && values.len() <= 128
        && values.windows(2).all(|pair| pair[0] < pair[1]), "config_identity")?;
    for value in &values { scalar(value, "id")?; }
    Ok(values)
}
fn endpoint(value: &Value) -> Result<()> {
    let value = string(value)?;
    let (authority, path) = value.strip_prefix("https://").ok_or("config_endpoint")?
        .split_once('/').ok_or("config_endpoint")?;
    let (hostname, port)=authority.split_once(':').map_or((authority,None),|(host,port)|(host,Some(port)));
    require(!hostname.is_empty() && hostname.len() <= 253 && !path.is_empty() && path.len()<=2048
        && hostname.split('.').all(|label| !label.is_empty() && label.len()<=63
            && label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c==b'-')
            && label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric))
        && port.is_none_or(|port|port.parse::<u16>().is_ok_and(|number|number>0 && number.to_string()==port))
        && !value.bytes().any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
        && !value.contains(['?', '#', '@', '\\']), "config_endpoint")
}

/// Provider commitments use the established native canonical encoder. OpenAI
/// retains its separate ensure_ascii encoding under its own current domain.
pub(super) fn context_digest(settings: &Value) -> Result<String> {
    let mut committed = settings.clone();
    committed["boundary"].as_object_mut().ok_or("config_runtime")?.remove("context_digest");
    Ok(hash(&canonical(&json!({"schema":"climax.provider-connection-context/2", "settings":committed}))?))
}
pub(super) fn validate_instance(id: &str, c: &Connection, profiles: &BTreeMap<String, ExecutionProfile>) -> Result<()> {
    let instance = c.instance.as_ref().ok_or("config_instance")?;
    require(instance.generation > 0 && instance.generation <= 9_007_199_254_740_991,
        "config_identity")?;
    require(instance.lifecycle.on_disable == "finish"
        && (100..=300_000).contains(&instance.lifecycle.drain_timeout_ms)
        && (100..=60_000).contains(&instance.lifecycle.reconnect_backoff_ms)
        && (1000..=300_000).contains(&instance.health.interval_ms)
        && (100..=30_000).contains(&instance.health.timeout_ms)
        && instance.health.timeout_ms <= instance.health.interval_ms, "config_lifecycle")?;
    let brokers = c.settings["brokers"].as_object().ok_or("config_runtime")?;
    require(instance.routes.len() == 1
        && instance.routes.len() == brokers.len(), "config_route")?;
    let mut targets = BTreeSet::new();
    for (name, route) in &instance.routes {
        scalar(name, "id")?;
        scalar(&route.project_id, "id")?;
        native(&route.target, "target")?;
        let profile = profiles.get(&route.profile).ok_or("config_profile")?;
        let host = string(&route.target["host_ref"])?;
        let broker = brokers.get(host).ok_or("config_route")?;
        require(["climax.native/1", "climax.native/2"].contains(&route.protocol.as_str()) && route.profile == c.profile
            && route.target == profile.target && broker["project_id"] == route.project_id
            && broker["host_generation"] == route.target["host_generation"]
            && broker["owner"]["broker_ref"] == route.target["broker_ref"]
            && broker["owner"]["broker_generation"] == route.target["broker_generation"]
            && targets.insert(host), "config_route")?;
    }
    let expected_operations: &[&str] = match c.transport.as_str() {
        "openai_tunnel" => &["metadata", "tunnel"],
        "cloudflare_tunnel" => &["tunnel"],
        "tailscale" => &["tls_cert", "tls_key"],
        _ => return Err("unsupported_transport"),
    };
    require(instance.secret_refs.len() == expected_operations.len(), "config_secret_reference")?;
    for operation in expected_operations {
        let reference = instance.secret_refs.get(*operation).ok_or("config_secret_reference")?;
        require(reference.provider == c.transport && reference.instance == id
            && reference.operation == *operation, "config_secret_scope")?;
        path(&reference.path)?;
    }
    match c.transport.as_str() {
        "openai_tunnel" => require(instance.exposure == "provider_permitted_callers"
            && c.settings["connection"]["metadata_credential"] == instance.secret_refs["metadata"].path,
            "config_identity"),
        "cloudflare_tunnel" => require(instance.exposure == "public", "config_exposure"),
        "tailscale" => require(instance.exposure == "private_tailnet", "config_exposure"),
        _ => Err("unsupported_transport"),
    }
}
pub(super) fn validate_runtime(id: &str, c: &Connection, state: &State) -> Result<()> {
    let instance = c.instance.as_ref().ok_or("config_instance")?;
    let settings = &c.settings;
    fields(settings, &["schema", "authentication", "boundary", "native", "connection", "brokers"])?;
    require(settings["schema"] == "climax.connection-settings/3", "unsupported_schema")?;
    let auth = &settings["authentication"];
    let mut auth_fields = vec!["schema", "mode", "owner_principal", "profile", "rules", "context", "subjects"];
    if c.transport == "tailscale" { auth_fields.extend(["local_api", "nodes"]); }
    fields(auth, &auth_fields)?;
    require(auth["schema"] == "climax.authentication-config/2" && auth["mode"] == "single_owner"
        && auth["owner_principal"] == c.principal, "config_identity")?;
    nonempty_sorted(&auth["subjects"])?;
    let profile = &auth["profile"];
    let rules: providers::ProviderContext = serde_json::from_value(auth["rules"].clone()).map_err(|_| "config_identity")?;
    let context: LoginContext = serde_json::from_value(auth["context"].clone()).map_err(|_| "config_identity")?;
    require(rules.digest()? == profile["required_context_digest"]
        && context.context_digest == profile["required_context_digest"]
        && context.frontend == c.application
        && profile["frontend_ids"] == json!([c.application])
        && profile["audiences"] == json!([context.audience])
        && profile["resources"] == json!([context.resource])
        && profile["clients"] == json!([context.client])
        && rules.adapter == profile["token_type"]
        && rules.client_claim.is_none() && rules.required_claims.is_empty() && rules.action_scopes.is_empty()
        && strings(&profile["credential_ceiling"] )?.iter().all(|action|
            ["identity.self", "inventory.read", "execution.submit", "operation.read", "operation.output.read", "operation.cancel"].contains(action)),
        "config_identity")?;
    match c.transport.as_str() {
        "cloudflare_tunnel" => {
            require(["cloudflare-access-human/1", "cloudflare-access-service/1"].contains(&string(&profile["token_type"])?), "config_identity")?;
            providers::ReleasedProviders.validate_profile(profile)?;
        }
        "tailscale" => {
            require(profile["token_type"] == "tailscale-whois/1", "config_identity")?;
            nonempty_sorted(&auth["nodes"])?;
            let local: tailscale::Configuration = serde_json::from_value(auth["local_api"].clone()).map_err(|_| "config_identity")?;
            tailscale::Providers(local).validate_profile(profile)?;
        }
        _ => return Err("unsupported_transport"),
    }
    let boundary = &settings["boundary"];
    fields(boundary, &["transport", "uid", "context_digest", "audit_path", "boundary_ref"])?;
    require(boundary["transport"] == if c.transport == "tailscale" {"tailnet_direct_tls"} else {"protected_http"}
        && boundary["uid"] == c.peer_uid, "config_identity")?;
    scalar(string(&boundary["boundary_ref"] )?, "id")?;
    path(string(&boundary["audit_path"] )?)?;
    let native = &settings["native"];
    fields(native, &["socket", "uid", "gid", "application", "application_generation", "session_ms", "request_timeout_ms"])?;
    require(native["uid"] == state.local_uid && native["application"] == c.application
        && native["application_generation"] == c.application_generation && native["session_ms"] == c.session_ms
        && native["gid"].as_u64().is_some_and(|v| v <= u32::MAX as u64)
        && native["request_timeout_ms"].as_u64().is_some_and(|v| (1000..=120_000).contains(&v)), "config_identity")?;
    path(string(&native["socket"] )?)?;
    let connection = &settings["connection"];
    let mut connection_fields = vec!["schema", "provider", "instance", "generation", "endpoint", "listen"];
    if c.transport == "cloudflare_tunnel" { connection_fields.push("tunnel_id"); }
    fields(connection, &connection_fields)?;
    require(connection["schema"] == "climax.provider-connection/1" && connection["provider"] == c.transport
        && connection["instance"] == id && connection["generation"] == instance.generation, "config_identity")?;
    endpoint(&connection["endpoint"])?;
    fields(&connection["listen"], &["host", "port"])?;
    require(connection["listen"]["port"].as_u64().is_some_and(|port| (1024..=65535).contains(&port)), "config_endpoint")?;
    if c.transport == "tailscale" {
        let address: std::net::IpAddr = string(&connection["listen"]["host"] )?.parse().map_err(|_| "config_endpoint")?;
        require(match address {
            std::net::IpAddr::V4(address) => {let octets=address.octets();octets[0]==100 && (64..=127).contains(&octets[1])},
            std::net::IpAddr::V6(address) => address.segments()[..3] == [0xfd7a,0x115c,0xa1e0],
        }, "config_exposure")?;
        let authority=string(&connection["endpoint"] )?.strip_prefix("https://").unwrap().split('/').next().unwrap();
        let (hostname,port)=authority.rsplit_once(':').ok_or("config_endpoint")?;
        require(hostname.ends_with(".ts.net") && port.parse::<u64>().ok()==connection["listen"]["port"].as_u64(), "config_endpoint")?;
    } else {require(connection["listen"]["host"] == "127.0.0.1", "config_endpoint")?;}
    if c.transport == "cloudflare_tunnel" { scalar(string(&connection["tunnel_id"] )?, "id")?; }
    let brokers = settings["brokers"].as_object().ok_or("config_runtime")?;
    for (host, broker) in brokers {
        scalar(host, "id")?;
        fields(broker, &["socket", "uid", "project_id", "host_generation", "owner"])?;
        path(string(&broker["socket"] )?)?;
        require(broker["uid"].as_u64().is_some_and(|v| v <= u32::MAX as u64), "config_identity")?;
        fields(&broker["owner"], &["broker_ref", "broker_generation"])?;
    }
    require(boundary["context_digest"] == context_digest(settings)?, "config_identity")
}

pub(super) fn active_profile<'a>(state:&'a State,c:&Connection)->Result<Option<&'a Profile>> {
    if c.transport=="openai_tunnel" {return Ok(None);}
    let profile=&c.settings["authentication"]["profile"];
    let installed=state.profiles.get(string(&profile["id"] )?).ok_or("config_authentication_profile")?;
    require(!installed.retired && installed.contract==*profile,"config_authentication_profile")?;
    Ok(Some(installed))
}
pub(super) fn same_authentication(a:&Connection,b:&Connection)->bool {
    if a.transport=="openai_tunnel" {return a.settings["authentication"]==b.settings["authentication"];}
    let mut first=a.settings["authentication"].clone();let mut second=b.settings["authentication"].clone();
    let first_generation=number(&first["profile"]["generation"]);let second_generation=number(&second["profile"]["generation"]);
    if !matches!((first_generation,second_generation),(Ok(a),Ok(b)) if b>=a) {return false;}
    for auth in [&mut first,&mut second] {
        if let Some(profile)=auth["profile"].as_object_mut() {
            for field in ["public_keys","verification_expires_ms","generation"] {profile.remove(field);}
        }
    }
    first==second
}
pub(super) fn owner_connection(id: &str, c: &Connection) -> Result<OwnerConnection> {
    let instance = c.instance.as_ref().ok_or("config_instance")?;
    Ok(OwnerConnection { schema:"climax.owner-connection/4".into(), tunnel_id:String::new(),
        app_id:c.application.clone(), boundary_ref:string(&c.settings["boundary"]["boundary_ref"] )?.into(),
        context_digest:string(&c.settings["boundary"]["context_digest"] )?.into(),
        provider:Some(c.transport.clone()), connection_id:Some(id.into()), generation:Some(instance.generation) })
}

    /// The worker proves its protected application lane and forwards the original
    /// provider evidence. It cannot select a principal or bypass native proof
    /// verification by relabeling a request as an owner connection.
    pub(super) fn verify_provider_connection(state:&State, peer: &LocalPeer, application: &str,
        generation: u64, connection: &OwnerConnection, evidence: &providers::ProviderEvidence,
        context: &LoginContext, time: Time) -> Result<VerifiedLogin> {
        let configuration = state.configuration.as_ref().ok_or("config_missing")?;
        let (id, c) = configuration.desired.connections.iter().find(|(_, c)|
            c.application == application).ok_or("config_connection_denied")?;
        require(c.enabled && c.peer_uid == peer.uid && c.application_generation == generation
            && connection == &owner_connection(id,c)?, "authentication")?;
        let installed = active_profile(state,c)?.ok_or("config_authentication_profile")?;
        let auth = &c.settings["authentication"];
        require(serde_json::to_value(context).map_err(|_| "authentication")? == auth["context"]
            && serde_json::to_value(&evidence.rules).map_err(|_| "authentication")? == auth["rules"], "authentication")?;
        let raw = canonical(&serde_json::to_value(evidence).map_err(|_| "authentication")?)?;
        let mut login = match c.transport.as_str() {
            "cloudflare_tunnel" => providers::ReleasedProviders.verify(&auth["profile"], &raw, context, time)?,
            "tailscale" => {
                let claimed = climax_contracts::canonical::parse(evidence.token.as_bytes())?;
                require(contains(&auth["nodes"], string(&claimed["node"])?), "authentication")?;
                let local: tailscale::Configuration = serde_json::from_value(auth["local_api"].clone()).map_err(|_| "authentication")?;
                tailscale::Providers(local).verify(&auth["profile"], &raw, context, time)?
            }
            _ => return Err("authentication"),
        };
        require(contains(&auth["subjects"], &login.subject), "authentication")?;
        login.expires_ms = installed.valid_until(login.issued_ms, login.expires_ms, time)?;
        Ok(login)
    }
