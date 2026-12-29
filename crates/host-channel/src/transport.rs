//! TLS 1.3 mTLS + WebSocket over caller-owned async byte streams. No DNS, socket,
//! listener, credential discovery, trust-store access or unverified-peer constructor.
use crate::{MAX_MESSAGE, Message, Result, decode, encode, hash, require};
use crate::snapshot::{SnapshotBuffer, check_snapshot_size};
use futures_util::{SinkExt, StreamExt};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore,
    ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{ServerName, UnixTime},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message as WsMessage, protocol::WebSocketConfig},
};
const DEADLINE: Duration = Duration::from_secs(5);
/// Private in-memory credentials supplied by an authorized enrollment adapter.
/// There is intentionally no path/env/keychain/PEM-discovery API.
pub struct Credentials {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub roots: Vec<CertificateDer<'static>>,
}
/// Deployment-owned DNS identity expected in the Authority server certificate.
/// The caller supplies only this name; scheme, port, path, credentials, query and
/// fragment remain fixed by the host-channel implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityServerName(String);
impl AuthorityServerName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    fn tls_name(&self) -> Result<ServerName<'static>> {
        ServerName::try_from(self.0.clone()).map_err(|_| "authority_server_name")
    }
    fn websocket_url(&self) -> String {
        format!("wss://{}/climax/host/v1", self.0)
    }
    fn websocket_url_v2(&self) -> String {
        format!("wss://{}/climax/host/v2", self.0)
    }
    fn websocket_url_v3(&self) -> String { format!("wss://{}/climax/host/v3", self.0) }
}
impl TryFrom<&str> for AuthorityServerName {
    type Error = &'static str;
    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        require(
            !value.is_empty() && value.len() <= 253 && value.is_ascii(),
            "authority_server_name",
        )?;
        require(value.parse::<IpAddr>().is_err(), "authority_server_name")?;
        for label in value.split('.') {
            require(
                !label.is_empty() && label.len() <= 63,
                "authority_server_name",
            )?;
            let bytes = label.as_bytes();
            let alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
            require(
                alnum(bytes[0])
                    && alnum(*bytes.last().ok_or("authority_server_name")?)
                    && bytes.iter().all(|byte| alnum(*byte) || *byte == b'-'),
                "authority_server_name",
            )?;
        }
        ServerName::try_from(value.to_owned()).map_err(|_| "authority_server_name")?;
        Ok(Self(value.to_owned()))
    }
}
fn roots(certs: Vec<CertificateDer<'static>>) -> Result<RootCertStore> {
    require(!certs.is_empty() && certs.len() <= 8, "authentication")?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|_| "authentication")?;
    }
    Ok(roots)
}
#[derive(Debug)]
struct ExactDnsServerVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    expected: String,
}
impl ServerCertVerifier for ExactDnsServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let certificate = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if !certificate
            .valid_dns_names()
            .any(|presented| presented == self.expected.as_str())
        {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        self.webpki.requires_raw_public_keys()
    }
    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.webpki.root_hint_subjects()
    }
}
fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_MESSAGE * 2)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .accept_unmasked_frames(false)
}
#[derive(Clone, Debug)]
pub struct AuthenticatedPeer {
    fingerprint: String,
    binding: String,
}
impl AuthenticatedPeer {
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    pub fn binding(&self) -> &str {
        &self.binding
    }
}
// The original verifier and peer chain establish immutable session facts at
// connection creation. V2 later checks the fixed path's validity interval and
// wall-time highwater instead of rebuilding paths or repeating signatures.
enum SessionVerifier {
    Server { verifier: Arc<ExactDnsServerVerifier>, name: ServerName<'static> },
    Client(Arc<dyn ClientCertVerifier>),
}
struct SessionIdentity {
    chain: Vec<CertificateDer<'static>>,
    verifier: SessionVerifier,
}
impl SessionIdentity {
    fn check(&self, expected: &str, now: UnixTime) -> Result<()> {
        let (leaf, intermediates) = self.chain.split_first().ok_or("authentication")?;
        require(hash(leaf.as_ref()) == expected, "authentication")?;
        match &self.verifier {
            SessionVerifier::Server { verifier, name } => {
                verifier.verify_server_cert(leaf, intermediates, name, &[], now)
                    .map_err(|_| "authentication")?;
            }
            SessionVerifier::Client(verifier) => {
                verifier.verify_client_cert(leaf, intermediates, now)
                    .map_err(|_| "authentication")?;
            }
        }
        Ok(())
    }
}

// WebPKI 0.103.15 accepts the complete notAfter second (time <= notAfter).
// Owners persist the first rejected millisecond, not an earlier still-valid
// instant. Keep conversions checked even though ordinary X.509 dates are small.
fn expiry_boundary_ms(not_after_seconds: i64) -> Result<u64> {
    u64::try_from(not_after_seconds).ok()
        .and_then(|seconds| seconds.checked_add(1))
        .and_then(|seconds| seconds.checked_mul(1000))
        .ok_or("authentication")
}
fn certificate_expiry_ms(der: &CertificateDer<'_>) -> Result<u64> {
    let (remaining, certificate) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|_| "authentication")?;
    require(remaining.is_empty(), "authentication")?;
    let validity = certificate.validity();
    require(validity.not_before <= validity.not_after, "authentication")?;
    expiry_boundary_ms(validity.not_after.timestamp())
}
fn local_chain_expiry_ms(chain: &[CertificateDer<'_>]) -> Result<u64> {
    // The fixed local chain was selected for this authenticated handshake.
    // Its peer's trust store is unavailable here, so conservatively include
    // every supplied local certificate. Extra local chain certificates can
    // cause an earlier v2 disconnect; they cannot extend any validity period.
    chain.iter().map(certificate_expiry_ms).collect::<Result<Vec<_>>>()?
        .into_iter().min().ok_or("authentication")
}
fn peer_chain_expiry_ms(
    chain: &[CertificateDer<'_>],
    roots: &RootCertStore,
    provider: &rustls::crypto::CryptoProvider,
    usage: webpki::KeyUsage,
    now: UnixTime,
) -> Result<u64> {
    let (leaf, intermediates) = chain.split_first().ok_or("authentication")?;
    let certificate = webpki::EndEntityCert::try_from(leaf).map_err(|_| "authentication")?;
    // The original TLS verifier has already authenticated this peer, including
    // the exact DNS identity and leaf pin. Rebuild with the same roots, provider
    // and usage only to identify its actual verified path; an unrelated
    // presented intermediate must never become a security deadline.
    let path = certificate.verify_for_usage(
        provider.signature_verification_algorithms.all, &roots.roots,
        intermediates, now, usage, None, None,
    ).map_err(|_| "authentication")?;
    let mut expiry = certificate_expiry_ms(&path.end_entity().der())?;
    for certificate in path.intermediate_certificates() {
        expiry = expiry.min(certificate_expiry_ms(&certificate.der())?);
    }
    // Trust anchors have no certificate validity interval in WebPKI's
    // verification model and are deliberately not added to the peer path.
    Ok(expiry)
}
pub struct Channel<S> {
    ws: WebSocketStream<TlsStream<S>>,
    peer: AuthenticatedPeer,
    identity: SessionIdentity,
    protocol_version: u32,
    session_expiry_ms: Option<u64>,
    // Preserve the full SystemTime sample (including sub-millisecond rollback),
    // although WebPKI's certificate-time comparison itself uses whole seconds.
    session_highwater: Option<Duration>,
    #[cfg(test)]
    identity_times: Option<std::collections::VecDeque<Duration>>,
    usable: bool,
}
fn peer<S>(stream: &TlsStream<S>, expected: &str, version: u32) -> Result<AuthenticatedPeer> {
    let label: &[u8] = match version {
        1 => b"EXPORTER-climax-host-channel-v1",
        2 => b"EXPORTER-climax-host-channel-v2",
        3 => b"EXPORTER-climax-host-channel-v3",
        _ => return Err("unsupported_version"),
    };
    let (_, conn) = stream.get_ref();
    require(
        conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "authentication",
    )?;
    let cert = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or("authentication")?;
    let fingerprint = hash(cert.as_ref());
    require(fingerprint == expected, "authentication")?;
    let binding = match stream {
        TlsStream::Client(s) => s.get_ref().1.export_keying_material(
            [0u8; 32],
            label,
            None,
        ),
        TlsStream::Server(s) => s.get_ref().1.export_keying_material(
            [0u8; 32],
            label,
            None,
        ),
    }
    .map_err(|_| "authentication")?;
    Ok(AuthenticatedPeer {
        fingerprint,
        binding: hash(&binding),
    })
}
impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    /// Only hosts initiate the TLS and HTTP upgrade. URI is fixed to the enrolled
    /// certificate name and path; the stream has already been selected by its owner.
    pub async fn connect_host(
        io: S,
        credentials: Credentials,
        server_name: &AuthorityServerName,
        expected: &str,
    ) -> Result<Self> {
        Self::connect_host_protocol(io, credentials, server_name, expected, 1).await
    }
    /// Explicit v2 only: handshake, authentication, or protocol failure never
    /// retries the v1 path. The protected caller selects the enrolled protocol.
    pub async fn connect_host_v2(
        io: S,
        credentials: Credentials,
        server_name: &AuthorityServerName,
        expected: &str,
    ) -> Result<Self> {
        Self::connect_host_protocol(io, credentials, server_name, expected, 2).await
    }
    /// Explicit continuity negotiation; never falls back to a legacy route.
    pub async fn connect_host_v3(io: S, credentials: Credentials,
        server_name: &AuthorityServerName, expected: &str) -> Result<Self> {
        Self::connect_host_protocol(io, credentials, server_name, expected, 3).await
    }
    async fn connect_host_protocol(
        io: S,
        credentials: Credentials,
        server_name: &AuthorityServerName,
        expected: &str,
        protocol_version: u32,
    ) -> Result<Self> {
        let tls_name = server_name.tls_name()?;
        let websocket_url = match protocol_version {
            1 => server_name.websocket_url(),
            2 => server_name.websocket_url_v2(),
            3 => server_name.websocket_url_v3(),
            _ => return Err("unsupported_version"),
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let trust_roots = Arc::new(roots(credentials.roots)?);
        let local_chain = if protocol_version >= 2 { credentials.chain.clone() } else { Vec::new() };
        let webpki = WebPkiServerVerifier::builder_with_provider(
            trust_roots.clone(),
            provider.clone(),
        )
        .build()
        .map_err(|_| "authentication")?;
        let verifier = Arc::new(ExactDnsServerVerifier {
            webpki,
            expected: server_name.as_str().to_owned(),
        });
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "authentication")?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_client_auth_cert(credentials.chain, credentials.key)
            .map_err(|_| "authentication")?;
        cfg.resumption = rustls::client::Resumption::disabled();
        cfg.enable_early_data = false;
        let stream = tokio::time::timeout(
            DEADLINE,
            TlsConnector::from(Arc::new(cfg)).connect(tls_name.clone(), io),
        )
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "authentication")?;
        let stream = TlsStream::Client(stream);
        let peer = peer(&stream, expected, protocol_version)?;
        let identity = SessionIdentity {
            chain: stream.get_ref().1.peer_certificates().ok_or("authentication")?.to_vec(),
            verifier: SessionVerifier::Server { verifier, name: tls_name },
        };
        let (ws, response) = tokio::time::timeout(
            DEADLINE,
            tokio_tungstenite::client_async_with_config(websocket_url, stream, Some(config())),
        )
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "protocol")?;
        require(
            !response.headers().contains_key("Sec-WebSocket-Extensions"),
            "protocol",
        )?;
        let mut channel = Self { ws, peer, identity, protocol_version,
            session_expiry_ms: None, session_highwater: None,
            #[cfg(test)] identity_times: None,
            usable: true };
        if protocol_version >= 2 {
            channel.capture_session_expiry(&local_chain, &trust_roots, &provider, webpki::KeyUsage::server_auth())?;
        }
        Ok(channel)
    }
    pub async fn accept_host(io: S, credentials: Credentials, expected: &str) -> Result<Self> {
        Self::accept_host_protocol(io, credentials, expected, false).await
    }
    /// Accept exactly the existing v1 path or the explicit v2 path.
    pub async fn accept_host_versioned(io: S, credentials: Credentials, expected: &str) -> Result<Self> {
        Self::accept_host_protocol(io, credentials, expected, true).await
    }
    async fn accept_host_protocol(
        io: S, credentials: Credentials, expected: &str, allow_v2: bool,
    ) -> Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let trust_roots = Arc::new(roots(credentials.roots)?);
        let local_chain = if allow_v2 { credentials.chain.clone() } else { Vec::new() };
        let verifier = WebPkiClientVerifier::builder_with_provider(
            trust_roots.clone(),
            provider.clone(),
        )
        .build()
        .map_err(|_| "authentication")?;
        let mut cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "authentication")?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(credentials.chain, credentials.key)
            .map_err(|_| "authentication")?;
        cfg.send_tls13_tickets = 0;
        cfg.max_early_data_size = 0;
        let stream = tokio::time::timeout(DEADLINE, TlsAcceptor::from(Arc::new(cfg)).accept(io))
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "authentication")?;
        let stream = TlsStream::Server(stream);
        // Verify the leaf pin before accepting any HTTP upgrade data.
        peer(&stream, expected, 1)?;
        let identity = SessionIdentity {
            chain: stream.get_ref().1.peer_certificates().ok_or("authentication")?.to_vec(),
            verifier: SessionVerifier::Client(verifier),
        };
        let mut protocol_version = 1;
        #[allow(clippy::result_large_err)] // Required tungstenite handshake callback signature.
        let callback =
            |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
             response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                let selected = match request.uri().path() {
                    "/climax/host/v1" => Some(1),
                    "/climax/host/v2" if allow_v2 && request.uri().query().is_none() => Some(2),
                    "/climax/host/v3" if allow_v2 && request.uri().query().is_none() => Some(3),
                    _ => None,
                };
                if let Some(version) = selected
                    && !request.headers().contains_key("Sec-WebSocket-Extensions")
                {
                    protocol_version = version;
                    Ok(response)
                } else {
                    Err(tokio_tungstenite::tungstenite::http::Response::builder()
                        .status(400)
                        .body(Some("unsupported host protocol".to_string()))
                        .expect("static response"))
                }
            };
        let ws = tokio::time::timeout(
            DEADLINE,
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(config())),
        )
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "protocol")?;
        let peer = peer(ws.get_ref(), expected, protocol_version)?;
        let mut channel = Self { ws, peer, identity, protocol_version,
            session_expiry_ms: None, session_highwater: None,
            #[cfg(test)] identity_times: None,
            usable: true };
        if protocol_version >= 2 {
            channel.capture_session_expiry(&local_chain, &trust_roots, &provider, webpki::KeyUsage::client_auth())?;
        }
        Ok(channel)
    }
    pub fn protocol_version(&self) -> u32 {
        self.protocol_version
    }
    /// Immutable first-rejection deadline captured after successful v2 mTLS.
    /// Includes the actual verified peer path and the entire fixed local chain.
    /// Owners retain this finite deadline after closure and coalesce a crossing
    /// through their existing durable clock floor. It remains readable after
    /// poisoning; it is not a current-liveness or authorization assertion.
    pub fn session_expiry_ms(&self) -> Result<u64> {
        require(self.protocol_version >= 2, "unsupported_version")?;
        self.session_expiry_ms.ok_or("authentication")
    }
    fn capture_session_expiry(
        &mut self, local_chain: &[CertificateDer<'_>], roots: &RootCertStore,
        provider: &rustls::crypto::CryptoProvider, usage: webpki::KeyUsage,
    ) -> Result<()> {
        // Constructor-only: an established session never selects a new path.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "untrusted_time")?;
        // This exact sample establishes the lower bound only after successful
        // full validation. A later sample cannot silently replace it before
        // rollback and expiry checks have been performed.
        self.identity.check(self.peer.fingerprint(), UnixTime::since_unix_epoch(now))?;
        let peer_expiry = peer_chain_expiry_ms(
            &self.identity.chain, roots, provider, usage, UnixTime::since_unix_epoch(now),
        )?;
        self.session_expiry_ms = Some(peer_expiry.min(local_chain_expiry_ms(local_chain)?));
        self.session_highwater = Some(now);
        self.check_session_identity()
    }
    /// Revalidate the immutable authenticated v2 path's lifetime and wall-time
    /// continuity. Path/name/pin/signatures were verified on this connection;
    /// a new path requires reconnecting. Failure permanently poisons the stream.
    /// Fresh protected credential custody and enrollment remain caller checks.
    pub fn check_session_identity(&mut self) -> Result<()> {
        require(self.usable, "disconnected")?;
        self.usable = false;
        self.check_identity()?;
        self.usable = true;
        Ok(())
    }
    fn check_identity(&mut self) -> Result<()> {
        #[cfg(test)]
        if let Some(times) = &mut self.identity_times {
            let elapsed = times.pop_front().ok_or("untrusted_time")?;
            return self.check_identity_at(elapsed);
        }
        let elapsed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "untrusted_time")?;
        self.check_identity_at(elapsed)
    }
    fn check_identity_at(&mut self, elapsed: Duration) -> Result<()> {
        if self.protocol_version >= 2 {
            let highwater = self.session_highwater.ok_or("authentication")?;
            let expiry = self.session_expiry_ms.ok_or("authentication")?;
            require(elapsed >= highwater, "untrusted_time")?;
            require(elapsed < Duration::from_millis(expiry), "authentication")?;
            self.session_highwater = Some(elapsed);
            return Ok(());
        }
        self.identity.check(self.peer.fingerprint(), UnixTime::since_unix_epoch(elapsed))
    }
    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }
    pub async fn send(&mut self, message: &Message) -> Result<()> {
        require(self.protocol_version == 1, "unsupported_version")?;
        self.send_typed(message).await
    }
    pub async fn send_online(&mut self, message: &crate::online::Message) -> Result<()> {
        require(self.protocol_version == 1, "unsupported_version")?;
        require(self.usable, "disconnected")?;
        let value = serde_json::to_value(message).map_err(|_| "schema_invalid")?;
        let bytes = climax_contracts::authorization::snapshot_bytes(&value)?;
        check_snapshot_size(bytes.len())?;
        self.usable = false;
        tokio::time::timeout(DEADLINE, async {
            for chunk in bytes.chunks(MAX_MESSAGE) {
                self.ws
                    .send(WsMessage::Binary(chunk.to_vec().into()))
                    .await
                    .map_err(|_| "disconnected")?;
            }
            self.ws
                .send(WsMessage::Binary(Vec::new().into()))
                .await
                .map_err(|_| "disconnected")
        })
        .await
        .map_err(|_| "timeout")??;
        self.usable = true;
        Ok(())
    }
    /// V2 uses the existing bounded chunks and empty terminator, with a closed
    /// outer message tag. No v1 decoder or fallback is reachable on this path.
    pub async fn send_idle(&mut self, message: &crate::idle::Message) -> Result<()> {
        require(self.protocol_version == 2, "unsupported_version")?;
        require(self.usable, "disconnected")?;
        message.validate()?;
        if let crate::idle::Message::Observed(observation) = message {
            require(observation.channel_binding == self.peer.binding(), "binding_mismatch")?;
        }
        let value = serde_json::to_value(message).map_err(|_| "schema_invalid")?;
        let bytes = climax_contracts::authorization::snapshot_bytes(&value)?;
        check_snapshot_size(bytes.len())?;
        self.usable = false;
        self.check_identity()?;
        tokio::time::timeout(DEADLINE, async {
            for chunk in bytes.chunks(MAX_MESSAGE) {
                self.ws.send(WsMessage::Binary(chunk.to_vec().into())).await
                    .map_err(|_| "disconnected")?;
                tokio::task::yield_now().await;
            }
            self.ws.send(WsMessage::Binary(Vec::new().into())).await
                .map_err(|_| "disconnected")
        }).await.map_err(|_| "timeout")??;
        self.check_identity()?;
        self.usable = true;
        Ok(())
    }
    /// Keep this future alive across caller timer ticks. Dropping it after its
    /// first poll permanently poisons the session, even before the first frame.
    pub async fn receive_idle(&mut self) -> Result<crate::idle::Message> {
        self.receive_idle_with_deadline(DEADLINE).await
    }
    async fn receive_idle_with_deadline(&mut self, deadline: Duration) -> Result<crate::idle::Message> {
        require(self.protocol_version == 2, "unsupported_version")?;
        require(self.usable, "disconnected")?;
        self.usable = false;
        self.check_identity()?;
        // The first complete nonempty chunk has its own idle watchdog. Partial
        // websocket headers/bodies never reset it. After that first chunk the
        // entire remaining message has one deadline, not a per-frame timeout.
        let first = tokio::time::timeout(deadline, self.ws.next()).await
            .map_err(|_| "timeout")?.ok_or("disconnected")?.map_err(|_| "protocol")?;
        let WsMessage::Binary(first) = first else { return Err("protocol"); };
        require(!first.is_empty(), "protocol")?;
        require(first.len() <= MAX_MESSAGE, "backpressure")?;
        let bytes = tokio::time::timeout(deadline, async {
            let mut all = SnapshotBuffer::default();
            all.append(&first)?;
            loop {
                let frame = self.ws.next().await.ok_or("disconnected")?.map_err(|_| "protocol")?;
                let WsMessage::Binary(bytes) = frame else { return Err("protocol"); };
                if bytes.is_empty() { break; }
                require(bytes.len() <= MAX_MESSAGE, "backpressure")?;
                all.append(&bytes)?;
                // Bound cooperative execution even if a peer continuously has
                // buffered complete frames, so the deadline can fire fairly.
                tokio::task::yield_now().await;
            }
            Ok::<_, &'static str>(all)
        }).await.map_err(|_| "timeout")??;
        let value = climax_contracts::authorization::snapshot_read(bytes.as_slice())?;
        let message: crate::idle::Message = serde_json::from_value(value).map_err(|_| "schema_invalid")?;
        message.validate()?;
        if let crate::idle::Message::Observed(observation) = &message {
            require(observation.channel_binding == self.peer.binding(), "binding_mismatch")?;
        }
        self.check_identity()?;
        self.usable = true;
        Ok(message)
    }
    pub async fn send_continuity(&mut self, message: &crate::continuity::Message) -> Result<()> {
        require(self.protocol_version == 3 && self.usable, "unsupported_version")?;
        message.validate()?;
        let value = serde_json::to_value(message).map_err(|_| "schema_invalid")?;
        let bytes = climax_contracts::authorization::snapshot_bytes(&value)?;
        check_snapshot_size(bytes.len())?;
        self.usable = false;
        self.check_identity()?;
        tokio::time::timeout(DEADLINE, async {
            self.ws.send(WsMessage::Binary(encode(&message.kind())?.into())).await.map_err(|_| "disconnected")?;
            for chunk in bytes.chunks(MAX_MESSAGE) {
                self.ws.send(WsMessage::Binary(chunk.to_vec().into())).await.map_err(|_| "disconnected")?;
                tokio::task::yield_now().await;
            }
            self.ws.send(WsMessage::Binary(Vec::new().into())).await.map_err(|_| "disconnected")
        }).await.map_err(|_| "timeout")??;
        self.check_identity()?;
        self.usable = true;
        Ok(())
    }
    pub async fn receive_continuity(&mut self) -> Result<crate::continuity::Message> {
        require(self.protocol_version == 3 && self.usable, "unsupported_version")?;
        self.usable = false;
        self.check_identity()?;
        let mut kind = String::new();
        let bytes = tokio::time::timeout(DEADLINE, async {
            let header = self.ws.next().await.ok_or("disconnected")?.map_err(|_| "protocol")?;
            let WsMessage::Binary(header) = header else { return Err("protocol"); };
            require(header.len() <= 64, "backpressure")?;
            kind = decode(&header)?;
            require(["application","probe","observed","resolve","resolved"].contains(&kind.as_str()), "protocol")?;
            let mut all = SnapshotBuffer::default();
            loop {
                let frame = self.ws.next().await.ok_or("disconnected")?.map_err(|_| "protocol")?;
                let WsMessage::Binary(bytes) = frame else { return Err("protocol"); };
                if bytes.is_empty() { break; }
                require(bytes.len() <= MAX_MESSAGE, "backpressure")?;
                if kind != "application" {
                    require(all.as_slice().len().checked_add(bytes.len()).is_some_and(|n| n <= 262_144), "backpressure")?;
                }
                all.append(&bytes)?;
                tokio::task::yield_now().await;
            }
            Ok::<_, &'static str>(all)
        }).await.map_err(|_| "timeout")??;
        let value = climax_contracts::authorization::snapshot_read(bytes.as_slice())?;
        let message: crate::continuity::Message = serde_json::from_value(value).map_err(|_| "schema_invalid")?;
        require(message.kind() == kind, "protocol")?;
        message.validate()?;
        self.check_identity()?;
        self.usable = true;
        Ok(message)
    }
    async fn send_typed<T: serde::Serialize>(&mut self, message: &T) -> Result<()> {
        require(self.usable, "disconnected")?;
        let bytes = encode(message)?;
        self.usable = false; // cancellation/partial write cannot resume this stream
        tokio::time::timeout(DEADLINE, self.ws.send(WsMessage::Binary(bytes.into())))
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "disconnected")?;
        self.usable = true;
        Ok(())
    }
    pub async fn receive(&mut self) -> Result<Message> {
        require(self.protocol_version == 1, "unsupported_version")?;
        self.receive_typed().await
    }
    pub async fn receive_online(&mut self) -> Result<crate::online::Message> {
        require(self.protocol_version == 1, "unsupported_version")?;
        require(self.usable, "disconnected")?;
        self.usable = false;
        let bytes = tokio::time::timeout(DEADLINE, async {
            let mut all = SnapshotBuffer::default();
            loop {
                let frame = self
                    .ws
                    .next()
                    .await
                    .ok_or("disconnected")?
                    .map_err(|_| "protocol")?;
                let WsMessage::Binary(bytes) = frame else {
                    return Err("protocol");
                };
                if bytes.is_empty() {
                    break;
                }
                require(bytes.len() <= MAX_MESSAGE, "backpressure")?;
                all.append(&bytes)?;
                tokio::task::yield_now().await;
            }
            Ok::<_, &'static str>(all)
        })
        .await
        .map_err(|_| "timeout")??;
        let value = climax_contracts::authorization::snapshot_read(bytes.as_slice())?;
        let message = serde_json::from_value(value).map_err(|_| "schema_invalid")?;
        self.usable = true;
        Ok(message)
    }
    async fn receive_typed<T: serde::de::DeserializeOwned>(&mut self) -> Result<T> {
        require(self.usable, "disconnected")?;
        self.usable = false;
        let frame = tokio::time::timeout(DEADLINE, self.ws.next())
            .await
            .map_err(|_| "timeout")?
            .ok_or("disconnected")?
            .map_err(|_| "protocol")?;
        let WsMessage::Binary(bytes) = frame else {
            return Err("protocol");
        };
        let message = decode(&bytes)?;
        self.usable = true;
        Ok(message)
    }
}

pub use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Certificates;
    #[test]
    fn authority_server_name_is_dns_only_and_keeps_the_fixed_websocket_path() {
        for value in ["authority.example", "climax-fixture"] {
            let name = AuthorityServerName::try_from(value).unwrap();
            assert_eq!(name.as_str(), value);
            assert_eq!(
                name.websocket_url(),
                format!("wss://{value}/climax/host/v1")
            );
        }
        for value in [
            "",
            "AUTHORITY.example",
            "https://authority.example",
            "authority.example/path",
            "authority.example:443",
            "user@authority.example",
            "authority.example?query",
            "authority.example#fragment",
            "authority.example\r\nHost:evil",
            "*.authority.example",
            "authority_example",
            "-authority.example",
            "authority-.example",
            "authority..example",
            "127.0.0.1",
            "::1",
        ] {
            assert_eq!(
                AuthorityServerName::try_from(value).unwrap_err(),
                "authority_server_name"
            );
        }
    }
    #[tokio::test]
    async fn hostile_text_duplicate_and_oversized_binary_frames_close_the_session() {
        let certs = Certificates::new();
        for frame in [
            WsMessage::Text("untrusted text".into()),
            WsMessage::Binary(br#"{"body":0,"body":1,"kind":"CursorAck"}"#.to_vec().into()),
            WsMessage::Binary(vec![b'x'; MAX_MESSAGE + 1].into()),
        ] {
            let (mut host, mut server) = certs.pair().await;
            let (_, received) = tokio::join!(
                tokio::time::timeout(Duration::from_millis(100), host.ws.send(frame)),
                server.receive()
            );
            assert!(received.is_err());
            assert_eq!(server.receive().await.err(), Some("disconnected"));
        }
    }
    #[tokio::test]
    async fn cancelled_partial_write_poisoned_stream_cannot_be_reused() {
        let certs = Certificates::new();
        let (mut host, _held_server) = certs.pair().await;
        let message = Message::Query("x".repeat(MAX_MESSAGE / 2));
        let cancelled = tokio::time::timeout(Duration::from_millis(20), host.send(&message)).await;
        assert!(cancelled.is_err());
        assert_eq!(host.send(&Message::CursorAck(0)).await, Err("disconnected"));
    }
}

#[cfg(test)]
#[path = "../tests/support/idle_transport.rs"]
mod idle_tests;

#[cfg(test)]
#[path = "../tests/support/continuity_transport.rs"]
mod continuity_frame_tests;
