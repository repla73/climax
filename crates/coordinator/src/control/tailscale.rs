//! Authentication from the existing protected Tailscale LocalAPI. This adapter
//! issues the same native LoginProof/ApplicationSession as other login sources;
//! it never creates a principal, login link, permission or entitlement.
use super::*;
use super::providers::{ProviderEvidence, ReleasedProviders};
use std::{fs, io::{Read, Write}, net::IpAddr, os::unix::{fs::{FileTypeExt, MetadataExt}, net::UnixStream}, path::Path, time::Duration};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub socket_path: String,
    pub owner_uid: u32,
    pub issuer: String,
    pub client: String,
    pub application: String,
    pub max_session_ms: u64,
}
impl Configuration {
    pub fn validate(&self) -> Result<()> {
        scalar(&self.issuer, "id")?; scalar(&self.client, "id")?; scalar(&self.application, "id")?;
        let path = Path::new(&self.socket_path);
        require(path.is_absolute() && path.as_os_str().len() < 108
            && (1000..=300_000).contains(&self.max_session_ms), "authentication")?;
        Ok(())
    }
    fn connect(&self) -> Result<UnixStream> {
        self.validate()?;
        let path = Path::new(&self.socket_path);
        for parent in path.parent().ok_or("authentication")?.ancestors() {
            let m = fs::symlink_metadata(parent).map_err(|_| "authentication")?;
            require(m.is_dir() && !m.file_type().is_symlink() && m.mode() & 0o022 == 0
                && [0, self.owner_uid].contains(&m.uid())
                && fs::canonicalize(parent).map_err(|_| "authentication")? == parent, "authentication")?;
        }
        let m = fs::symlink_metadata(path).map_err(|_| "authentication")?;
        require(m.file_type().is_socket() && !m.file_type().is_symlink() && m.uid() == self.owner_uid, "authentication")?;
        let stream = UnixStream::connect(path).map_err(|_| "authentication")?;
        let stream = verified_stream(stream, self.owner_uid).map_err(|_| "authentication")?;
        stream.set_read_timeout(Some(Duration::from_secs(2))).map_err(|_| "authentication")?;
        stream.set_write_timeout(Some(Duration::from_secs(2))).map_err(|_| "authentication")?;
        Ok(stream)
    }
}
// LocalAPI authenticates the socket owner, not a process ID. Linux reports
// PID 0 for a peer outside the caller's PID namespace. Tokio reads the full
// kernel ucred without constructing a NonZero PID. Keep the same connection.
fn verified_stream(stream: UnixStream, owner_uid: u32) -> std::io::Result<UnixStream> {
    // Authority already has an I/O driver. Standalone synchronous verifiers
    // can also run without an enclosing Tokio runtime.
    let runtime = if tokio::runtime::Handle::try_current().is_err() {
        Some(tokio::runtime::Builder::new_current_thread().enable_io().build()?)
    } else {
        None
    };
    let _entered = runtime.as_ref().map(|rt| rt.enter());
    stream.set_nonblocking(true)?;
    let socket = tokio::net::UnixStream::from_std(stream)?;
    if socket.peer_cred()?.uid() != owner_uid {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let stream = socket.into_std()?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence { address: IpAddr, node: String }

/// Optional installed verifier. Without its protected configuration, even a
/// well-shaped Tailscale profile is unsupported. JWT providers stay unchanged.
pub struct Providers(pub Configuration);
impl ProviderVerifier for Providers {
    fn validate_profile(&self, p: &Value) -> Result<()> {
        if p["token_type"] != "tailscale-whois/1" { return ReleasedProviders.validate_profile(p); }
        self.0.validate()?; native(p, "provider-profile")?;
        require(p["mechanism"] == "access" && p["issuer"] == self.0.issuer
            && p["audiences"] == json!([self.0.issuer]) && p["resources"] == json!([self.0.issuer])
            && p["clients"] == json!([self.0.client]) && p["frontend_ids"] == json!([self.0.application])
            && p["public_keys"] == json!([])
            && number(&p["max_lifetime_ms"])? <= self.0.max_session_ms
            && strings(&p["credential_ceiling"] )?.iter().all(|a|
                ["identity.self", "inventory.read", "execution.submit", "operation.read", "operation.output.read", "operation.cancel"].contains(a)), "authentication")
    }
    fn verify(&self, p: &Value, raw: &[u8], context: &LoginContext, time: Time) -> Result<VerifiedLogin> {
        if p["token_type"] != "tailscale-whois/1" { return ReleasedProviders.verify(p, raw, context, time); }
        self.validate_profile(p)?;
        let evidence: ProviderEvidence = serde_json::from_value(climax_contracts::canonical::parse(raw)?).map_err(|_| "authentication")?;
        require(evidence.rules.schema == "climax.provider-context/1"
            && evidence.rules.adapter == "tailscale-whois/1" && evidence.rules.client_claim.is_none()
            && evidence.rules.required_claims.is_empty() && evidence.rules.action_scopes.is_empty()
            && evidence.rules.digest()? == p["required_context_digest"]
            && context.context_digest == p["required_context_digest"]
            && context.audience == self.0.issuer && context.resource == self.0.issuer
            && context.client == self.0.client && context.frontend == self.0.application
            && evidence.token.len() <= 1024, "authentication")?;
        let e: Evidence = serde_json::from_value(climax_contracts::canonical::parse(evidence.token.as_bytes())?).map_err(|_| "authentication")?;
        scalar(&e.node, "id")?;
        let address = match e.address { IpAddr::V4(v) => format!("{v}:0"), IpAddr::V6(v) => format!("[{v}]:0") };
        let escaped: String = address.bytes().map(|c| if c.is_ascii_alphanumeric() || b".-".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect();
        let mut stream = self.0.connect()?;
        write!(stream, "GET /localapi/v0/whois?addr={escaped} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\nAccept: application/json\r\n\r\n").map_err(|_| "authentication")?;
        let mut reply = Vec::new(); stream.take(24_577).read_to_end(&mut reply).map_err(|_| "authentication")?;
        require(reply.len() <= 24_576, "authentication")?;
        let who = climax_contracts::canonical::parse_localapi(&http_body(&reply)?)?;
        let user = who["UserProfile"]["ID"].as_i64().filter(|n| *n > 0).ok_or("authentication")?;
        require(who["Node"]["User"] == json!(user) && who["Node"]["StableID"] == e.node
            && who["Node"]["ID"].as_i64().is_some_and(|n| n > 0)
            && who["Node"]["Addresses"].as_array().is_some_and(|a| a.iter().any(|v|
                v.as_str().and_then(|s| s.split('/').next()).and_then(|s| s.parse::<IpAddr>().ok()) == Some(e.address))), "authentication")?;
        let issued = time.now_ms.checked_sub(time.uncertainty_ms).ok_or("untrusted_time")?;
        let expires = issued.checked_add(number(&p["max_lifetime_ms"])?).ok_or("untrusted_time")?
            .min(number(&p["verification_expires_ms"])?);
        time.interval(issued, expires)?;
        Ok(VerifiedLogin { issuer: self.0.issuer.clone(), subject: format!("user:{user}"), token_type: "tailscale-whois/1".into(),
            context: context.clone(), issued_ms: issued, expires_ms: expires,
            ceiling: strings(&p["credential_ceiling"] )?.iter().map(|s| (*s).to_owned()).collect() })
    }
}
// Bounded HTTP/1 response decoding for the local, peer-pinned API only.
fn http_body(raw: &[u8]) -> Result<Vec<u8>> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("authentication")?;
    require(end <= 4096, "authentication")?;
    let header = std::str::from_utf8(&raw[..end]).map_err(|_| "authentication")?;
    let mut lines = header.split("\r\n");
    require(matches!(lines.next(), Some("HTTP/1.1 200 OK" | "HTTP/1.0 200 OK")), "authentication")?;
    let mut fields = BTreeMap::new();
    for line in lines { let (k,v) = line.split_once(':').ok_or("authentication")?;
        require(fields.insert(k.to_ascii_lowercase(), v.trim()).is_none(), "authentication")?; }
    require(fields.get("content-type").is_some_and(|s| s.split(';').next() == Some("application/json")), "authentication")?;
    let body = &raw[end+4..];
    if fields.get("transfer-encoding") == Some(&"chunked") {
        require(!fields.contains_key("content-length"), "authentication")?;
        let mut remaining = body; let mut out = Vec::new();
        loop { let split = remaining.windows(2).position(|w| w == b"\r\n").ok_or("authentication")?;
            require(split <= 8, "authentication")?;
            let size = usize::from_str_radix(std::str::from_utf8(&remaining[..split]).map_err(|_| "authentication")?, 16).map_err(|_| "authentication")?;
            remaining = &remaining[split+2..];
            if size == 0 { require(remaining == b"\r\n", "authentication")?; return Ok(out); }
            require(size <= 16384 - out.len() && remaining.len() >= size+2 && &remaining[size..size+2] == b"\r\n", "authentication")?;
            out.extend_from_slice(&remaining[..size]); remaining = &remaining[size+2..];
        }
    }
    require(!fields.contains_key("transfer-encoding") && body.len() <= 16384
        && fields.get("content-length").is_some_and(|s| s.parse::<usize>().ok() == Some(body.len())), "authentication")?;
    Ok(body.to_vec())
}

/// Named verifier installations. Selection is pinned to the native provider
/// profile's issuer/client/application, never a caller-supplied instance label.
/// Legacy single-verifier configuration and proof bytes remain unchanged.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configurations {
    pub schema: String,
    pub instances: BTreeMap<String, Configuration>,
}
impl Configurations {
    pub fn validate(&self) -> Result<()> {
        require(self.schema == "climax.tailscale-verifiers/1" && self.instances.len() <= 32,
            "unsupported_verifier")?;
        let mut contexts = BTreeSet::new();
        for (id, configuration) in &self.instances {
            scalar(id, "id")?;
            configuration.validate()?;
            require(contexts.insert((&configuration.issuer, &configuration.client,
                &configuration.application)), "config_connection_conflict")?;
        }
        Ok(())
    }
    fn selected(&self, profile: &Value) -> Result<Providers> {
        self.validate()?;
        let mut candidates = self.instances.values().filter(|configuration|
            profile["issuer"] == configuration.issuer
                && profile["clients"] == json!([configuration.client])
                && profile["frontend_ids"] == json!([configuration.application]));
        let configuration = candidates.next().ok_or("unsupported_verifier")?;
        require(candidates.next().is_none(), "config_connection_conflict")?;
        Ok(Providers(configuration.clone()))
    }
}
impl ProviderVerifier for Configurations {
    fn validate_profile(&self, profile: &Value) -> Result<()> {
        if profile["token_type"] != "tailscale-whois/1" {
            return ReleasedProviders.validate_profile(profile);
        }
        self.selected(profile)?.validate_profile(profile)
    }
    fn verify(&self, profile: &Value, raw: &[u8], context: &LoginContext, time: Time) -> Result<VerifiedLogin> {
        if profile["token_type"] != "tailscale-whois/1" {
            return ReleasedProviders.verify(profile, raw, context, time);
        }
        self.selected(profile)?.verify(profile, raw, context, time)
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    #[tokio::test]
    async fn localapi_checks_connected_uid_and_restores_blocking_io() {
        let uid = rustix::process::getuid().as_raw();
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let mut stream = verified_stream(stream, uid).unwrap();
        assert!(!rustix::fs::fcntl_getfl(&stream).unwrap().contains(rustix::fs::OFlags::NONBLOCK));
        peer.write_all(b"ok").unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok");
        assert_eq!(verified_stream(stream, uid ^ 1).unwrap_err().kind(),
                   std::io::ErrorKind::PermissionDenied);
    }
}
