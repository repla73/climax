use super::*;
use crate::{idle, online, test_support::Certificates};
use serde_json::json;
use tokio::io::AsyncWriteExt;

type TestChannel = Channel<tokio::io::DuplexStream>;
async fn pair(c: &Certificates, version: u32) -> (TestChannel, TestChannel) {
    let (a, b) = tokio::io::duplex(4096);
    let server_pin = hash(c.server.as_ref());
    let host_pin = hash(c.host.as_ref());
    let name = c.authority_server_name();
    let (host, server) = tokio::join!(
        Channel::connect_host_protocol(a, c.host_credentials(), &name, &server_pin, version),
        Channel::accept_host_versioned(b, c.server_credentials(), &host_pin)
    );
    (host.unwrap(), server.unwrap())
}
fn probe() -> idle::Probe {
    idle::Probe::new(idle::PolicyHead {
        authority_id:"authority".into(), authority_generation:1, control_revision:1,
        target:json!({"host_ref":"host", "host_generation":"1", "broker_ref":"broker", "broker_generation":"1"}),
        update_digest:hash(b"already applied update"),
    }).unwrap()
}

#[tokio::test]
async fn versioned_accept_preserves_v1_and_v2_requires_its_explicit_path() {
    let c = Certificates::new();
    let (mut host, mut server) = pair(&c, 1).await;
    assert_eq!(host.protocol_version(), 1);
    assert_eq!(server.protocol_version(), 1);
    assert_eq!(host.session_expiry_ms(), Err("unsupported_version"));
    let message = Message::CursorAck(1);
    let (sent, received) = tokio::join!(host.send(&message), server.receive());
    sent.unwrap();
    assert_eq!(received.unwrap(), message);
    assert_eq!(host.send_idle(&idle::Message::Probe(probe())).await, Err("unsupported_version"));
    assert_eq!(host.receive_idle().await.err(), Some("unsupported_version"));
    let (mut host, mut server) = pair(&c, 2).await;
    assert_eq!(host.protocol_version(), 2);
    assert_eq!(server.protocol_version(), 2);
    assert_eq!(host.peer().binding(), server.peer().binding());
    assert_eq!(host.send(&message).await, Err("unsupported_version"));
    assert_eq!(server.receive_online().await.err(), Some("unsupported_version"));
    assert_eq!(c.authority_server_name().websocket_url_v2(), "wss://coordinator.test/climax/host/v2");
    let (a, b) = tokio::io::duplex(4096);
    let server_pin = hash(c.server.as_ref());
    let host_pin = hash(c.host.as_ref());
    let name = c.authority_server_name();
    let (host, server) = tokio::join!(
        Channel::connect_host_v2(a, c.host_credentials(), &name, &server_pin),
        Channel::accept_host(b, c.server_credentials(), &host_pin)
    );
    assert!(host.is_err());
    assert!(server.is_err());
    let (a, _b) = tokio::io::duplex(4096);
    assert_eq!(Channel::connect_host_protocol(a, c.host_credentials(), &name, &server_pin, 4).await.err(),
        Some("unsupported_version"));
}

#[tokio::test]
async fn many_probe_observations_and_reconnect_binding_are_strict() {
    let c = Certificates::new();
    let (mut host, mut server) = pair(&c, 2).await;
    let binding = host.peer().binding().to_owned();
    for _ in 0..32 {
        let probe = probe();
        let message = idle::Message::Probe(probe.clone());
        let (sent, received) = tokio::join!(host.send_idle(&message), server.receive_idle());
        sent.unwrap();
        assert_eq!(received.unwrap(), message);
        let observation = idle::Observation::new(&probe, &probe.head, server.peer().binding()).unwrap();
        let message = idle::Message::Observed(observation.clone());
        let (sent, received) = tokio::join!(server.send_idle(&message), host.receive_idle());
        sent.unwrap();
        assert_eq!(received.unwrap(), message);
        observation.verify(&probe, &binding).unwrap();
    }
    let (replacement, _) = pair(&c, 2).await;
    assert_ne!(replacement.peer().binding(), binding);
}

#[tokio::test]
async fn v2_application_keeps_existing_multi_chunk_snapshot_semantics() {
    let c = Certificates::new();
    let (mut host, mut server) = pair(&c, 2).await;
    let message = idle::Message::Application(online::Message::Policy(online::Publication {
        schema:"climax.online-policy-publication/1".into(), channel_binding:host.peer().binding().into(),
        update:crate::Signed { payload:vec![], signature:vec![0;64] },
        policy:Some(json!({"large_retained_snapshot":"x".repeat(MAX_MESSAGE * 2)})),
    }));
    let (sent, received) = tokio::join!(server.send_idle(&message), host.receive_idle());
    sent.unwrap();
    assert_eq!(received.unwrap(), message);
}

// Size the complete canonical transport envelope, including the v2 wrapper.
// ASCII padding contributes exactly one byte per character without JSON escapes.
#[derive(Debug, PartialEq)]
enum SnapshotEnvelope {
    Online(online::Message),
    Idle(idle::Message),
}
impl SnapshotEnvelope {
    fn policy(version: u32, binding: &str, padding: usize) -> Self {
        let message = online::Message::Policy(online::Publication {
            schema:"climax.online-policy-publication/1".into(), channel_binding:binding.into(),
            update:crate::Signed { payload:vec![], signature:vec![0;64] },
            policy:Some(json!({"snapshot_padding":"x".repeat(padding)})),
        });
        match version {
            1 => Self::Online(message),
            2 => Self::Idle(idle::Message::Application(message)),
            _ => unreachable!(),
        }
    }
    fn bytes(&self) -> Vec<u8> {
        let value = match self {
            Self::Online(message) => serde_json::to_value(message),
            Self::Idle(message) => serde_json::to_value(message),
        }.unwrap();
        climax_contracts::authorization::snapshot_bytes(&value).unwrap()
    }
    fn sized(version: u32, binding: &str, size: usize) -> (Self, Vec<u8>) {
        let overhead = Self::policy(version, binding, 0).bytes().len();
        let message = Self::policy(version, binding, size.checked_sub(overhead).unwrap());
        let bytes = message.bytes();
        assert_eq!(bytes.len(), size);
        (message, bytes)
    }
    async fn send(&self, channel: &mut TestChannel) -> crate::Result<()> {
        match self {
            Self::Online(message) => channel.send_online(message).await,
            Self::Idle(message) => channel.send_idle(message).await,
        }
    }
    async fn receive(channel: &mut TestChannel) -> crate::Result<Self> {
        match channel.protocol_version() {
            1 => channel.receive_online().await.map(Self::Online),
            2 => channel.receive_idle().await.map(Self::Idle),
            _ => unreachable!(),
        }
    }
}

async fn send_snapshot_chunks(
    channel: &mut TestChannel, bytes: &[u8], terminated: bool,
) -> crate::Result<()> {
    // Also bound the raw peer: an early receiver rejection must not leave a
    // sender blocked forever on the duplex stream's backpressure.
    tokio::time::timeout(DEADLINE, async {
        for chunk in bytes.chunks(MAX_MESSAGE) {
            channel.ws.send(WsMessage::Binary(chunk.to_vec().into())).await
                .map_err(|_| "disconnected")?;
        }
        if terminated {
            channel.ws.send(WsMessage::Binary(Vec::new().into())).await
                .map_err(|_| "disconnected")?;
        }
        Ok(())
    }).await.map_err(|_| "timeout")?
}

async fn assert_snapshot_roundtrip(
    sender: &mut TestChannel, receiver: &mut TestChannel, message: &SnapshotEnvelope,
) {
    let (sent, received) = tokio::join!(message.send(sender), SnapshotEnvelope::receive(receiver));
    sent.unwrap();
    assert_eq!(&received.unwrap(), message);
}

#[tokio::test]
async fn snapshot_receive_limit_rejects_unterminated_legal_chunks_and_closes_both_versions() {
    assert_eq!(crate::snapshot::MAX_SNAPSHOT_BYTES, 16 * 1024 * 1024);
    assert_eq!(DEADLINE, Duration::from_secs(5));
    let c = Certificates::new();
    for version in [1, 2] {
        let (mut host, mut server) = pair(&c, version).await;
        let (_, bytes) = SnapshotEnvelope::sized(
            version, host.peer().binding(), crate::snapshot::MAX_SNAPSHOT_BYTES + 1,
        );
        assert!(bytes.chunks(MAX_MESSAGE).all(|chunk| chunk.len() <= MAX_MESSAGE));
        assert_eq!(bytes.chunks(MAX_MESSAGE).last().unwrap().len(), 1);
        // Send exactly limit + 1, using legal frames and no terminator. The
        // overflow must reject immediately rather than await more peer input.
        let (sent, received) = tokio::join!(
            send_snapshot_chunks(&mut server, &bytes, false),
            SnapshotEnvelope::receive(&mut host)
        );
        sent.unwrap();
        // No rejected wire input is exposed as an application Message. This
        // is a transport assertion, not a durable domain-store fault injection.
        assert_eq!(received, Err("snapshot_too_large"), "version {version}");
        let next = SnapshotEnvelope::policy(version, host.peer().binding(), 1);
        for _ in 0..2 {
            assert_eq!(SnapshotEnvelope::receive(&mut host).await,
                Err("disconnected"), "version {version}");
            assert_eq!(next.send(&mut host).await, Err("disconnected"), "version {version}");
            assert_eq!(host.check_session_identity(), Err("disconnected"), "version {version}");
        }
    }
}

#[tokio::test]
async fn snapshot_transport_accepts_exact_limit_then_next_message_in_both_versions() {
    let c = Certificates::new();
    for version in [1, 2] {
        let (mut host, mut server) = pair(&c, version).await;
        let (message, bytes) = SnapshotEnvelope::sized(
            version, host.peer().binding(), crate::snapshot::MAX_SNAPSHOT_BYTES,
        );
        let (sent, received) = tokio::join!(
            send_snapshot_chunks(&mut server, &bytes, true),
            SnapshotEnvelope::receive(&mut host)
        );
        sent.unwrap();
        assert_eq!(received.unwrap(), message, "version {version}");
        let next = SnapshotEnvelope::policy(version, host.peer().binding(), 1);
        assert_snapshot_roundtrip(&mut server, &mut host, &next).await;
        // The public sender must also accept the complete exactly-limit
        // envelope; the original receiving endpoint is still usable to send it.
        assert_snapshot_roundtrip(&mut host, &mut server, &message).await;
    }
}

#[tokio::test]
async fn snapshot_send_limit_rejects_before_wire_output_without_closing_both_versions() {
    let c = Certificates::new();
    for version in [1, 2] {
        let (mut host, mut server) = pair(&c, version).await;
        let (oversized, _) = SnapshotEnvelope::sized(
            version, host.peer().binding(), crate::snapshot::MAX_SNAPSHOT_BYTES + 1,
        );
        assert_eq!(oversized.send(&mut server).await, Err("snapshot_too_large"), "version {version}");
        server.check_session_identity().unwrap();
        // A subsequent message must be the peer's first received envelope:
        // even a partial oversized write would corrupt this roundtrip.
        let next = SnapshotEnvelope::policy(version, host.peer().binding(), 1);
        assert_snapshot_roundtrip(&mut server, &mut host, &next).await;
        assert_snapshot_roundtrip(&mut host, &mut server, &next).await;
    }
}

#[tokio::test]
async fn cancelled_idle_receives_and_partial_sends_poison_the_session() {
    let c = Certificates::new();
    let (mut host, _server) = pair(&c, 2).await;
    assert!(tokio::time::timeout(Duration::from_millis(20), host.receive_idle()).await.is_err());
    assert_eq!(host.check_session_identity(), Err("disconnected"));
    assert_eq!(host.receive_idle().await.err(), Some("disconnected"));
    let (mut host, _server) = pair(&c, 2).await;
    let message = idle::Message::Application(online::Message::Applied(crate::Signed {
        payload:vec![0; MAX_MESSAGE], signature:vec![0;64],
    }));
    assert!(tokio::time::timeout(Duration::from_millis(20), host.send_idle(&message)).await.is_err());
    assert_eq!(host.send_idle(&idle::Message::Probe(probe())).await, Err("disconnected"));
}

#[tokio::test]
async fn idle_first_frame_partial_frame_and_partial_message_have_deadlines() {
    assert_eq!(DEADLINE, Duration::from_secs(5));
    let c = Certificates::new();
    for kind in ["silent", "partial first frame", "missing terminator"] {
        let (mut host, mut server) = pair(&c, 2).await;
        if kind == "partial first frame" {
            // Write an incomplete masked binary frame header through the actual
            // TLS stream. A complete websocket frame is never delivered.
            host.ws.get_mut().write_all(&[0x82, 0xff, 0x00]).await.unwrap();
            host.ws.get_mut().flush().await.unwrap();
        } else if kind == "missing terminator" {
            host.ws.send(WsMessage::Binary(vec![b'{'].into())).await.unwrap();
        }
        let result = tokio::time::timeout(Duration::from_secs(1),
            server.receive_idle_with_deadline(Duration::from_millis(25))).await.unwrap();
        assert_eq!(result.err(), Some("timeout"), "{kind}");
        assert_eq!(server.receive_idle().await.err(), Some("disconnected"), "{kind}");
    }
}

#[tokio::test]
async fn malformed_or_v1_frames_never_become_v2_messages() {
    let c = Certificates::new();
    for frame in [
        WsMessage::Text("untrusted".into()),
        WsMessage::Binary(Vec::new().into()),
        WsMessage::Binary(br#"{"body":{},"body":{},"kind":"Probe"}"#.to_vec().into()),
        WsMessage::Binary(encode(&online::Message::Applied(crate::Signed { payload:vec![], signature:vec![0;64] })).unwrap().into()),
        WsMessage::Binary(vec![b'x';MAX_MESSAGE + 1].into()),
    ] {
        let (mut host, mut server) = pair(&c, 2).await;
        let (_, result) = tokio::join!(
            tokio::time::timeout(Duration::from_millis(100), async {
                let _ = host.ws.send(frame).await;
                let _ = host.ws.send(WsMessage::Binary(Vec::new().into())).await;
            }),
            server.receive_idle()
        );
        assert!(result.is_err());
        assert_eq!(server.receive_idle().await.err(), Some("disconnected"));
    }
}

#[tokio::test]
async fn full_connection_validation_rejects_expiry_and_substituted_pins() {
    let c = Certificates::new();
    let (mut host, mut server) = pair(&c, 2).await;
    host.check_session_identity().unwrap();
    server.check_session_identity().unwrap();
    // rcgen's default leaf lifetime ends in 4096; choose an unmistakably later
    // synthetic verification time without altering any machine or process clock.
    let expired = UnixTime::since_unix_epoch(Duration::from_secs(100_000_000_000));
    assert_eq!(host.identity.check(host.peer().fingerprint(), expired), Err("authentication"));
    assert_eq!(server.identity.check(server.peer().fingerprint(), expired), Err("authentication"));
    let now = UnixTime::since_unix_epoch(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap());
    assert_eq!(host.identity.check(&hash(b"substituted pin"), now), Err("authentication"));
    host.identity.chain[0] = c.host.clone();
    assert_eq!(host.identity.check(host.peer().fingerprint(), now), Err("authentication"));
}

#[derive(Debug)]
struct CountChecks {
    original: Arc<dyn ClientCertVerifier>,
    checks: Arc<std::sync::atomic::AtomicUsize>,
}
impl ClientCertVerifier for CountChecks {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.original.root_hint_subjects()
    }
    fn verify_client_cert(
        &self, leaf: &CertificateDer<'_>, chain: &[CertificateDer<'_>], now: UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        self.checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.original.verify_client_cert(leaf, chain, now)
    }
    fn verify_tls12_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.original.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.original.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.original.supported_verify_schemes()
    }
}

#[tokio::test]
async fn expiry_or_rollback_before_or_after_either_v2_transfer_poisons_the_stream() {
    let c = Certificates::new();
    for direction in ["send", "receive"] {
        for failure in ["expiry", "rollback"] {
            for valid_checks in [0, 1] {
                let (mut host, mut server) = pair(&c, 2).await;
                let initial = server.session_highwater.unwrap();
                let expiry = Duration::from_millis(server.session_expiry_ms().unwrap());
                let (valid, invalid, expected) = if failure == "expiry" {
                    (expiry - Duration::from_millis(1), expiry, "authentication")
                } else {
                    (initial + Duration::from_millis(1), initial - Duration::from_nanos(1), "untrusted_time")
                };
                server.identity_times = Some(if valid_checks == 0 {
                    [invalid].into_iter().collect()
                } else {
                    [valid, invalid].into_iter().collect()
                });
                let message = idle::Message::Probe(probe());
                let result = match (direction, valid_checks) {
                    ("send", 0) => server.send_idle(&message).await,
                    ("receive", 0) => server.receive_idle().await.map(|_| ()),
                    ("send", 1) => {
                        let (sent, received) = tokio::join!(server.send_idle(&message), host.receive_idle());
                        assert!(received.is_ok());
                        sent
                    }
                    ("receive", 1) => {
                        let (sent, received) = tokio::join!(host.send_idle(&message), server.receive_idle());
                        sent.unwrap();
                        received.map(|_| ())
                    }
                    _ => unreachable!(),
                };
                assert_eq!(result, Err(expected), "{direction}, {failure}, {valid_checks}");
                assert!(server.identity_times.as_ref().unwrap().is_empty());
                assert_eq!(server.check_session_identity(), Err("disconnected"));
            }
        }
    }
}

#[tokio::test]
async fn established_v2_uses_fixed_bounds_without_repeating_certificate_signatures() {
    let c = Certificates::new();
    let (mut host, mut server) = pair(&c, 2).await;
    let SessionVerifier::Client(original) = &server.identity.verifier else { unreachable!() };
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    server.identity.verifier = SessionVerifier::Client(Arc::new(CountChecks {
        original: original.clone(), checks: checks.clone(),
    }));
    let initial = server.session_highwater.unwrap();
    server.check_identity_at(initial).unwrap();
    for _ in 0..32 {
        let message = idle::Message::Probe(probe());
        let (sent, received) = tokio::join!(host.send_idle(&message), server.receive_idle());
        sent.unwrap();assert_eq!(received.unwrap(), message);
        server.check_session_identity().unwrap();
    }
    assert!(server.session_highwater.unwrap() >= initial);
    assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 0);
    // A still-unexpired time below the successful verification sample is
    // rejected. Expiry alone would accept this rollback below the lower bound.
    server.identity_times = Some([initial - Duration::from_nanos(1)].into_iter().collect());
    assert_eq!(server.check_session_identity(), Err("untrusted_time"));
    assert_eq!(server.receive_idle().await.err(), Some("disconnected"));
}

#[tokio::test]
async fn initialization_does_not_replace_verified_time_with_a_rolled_back_sample() {
    let c = Certificates::new();
    for failure in ["rollback", "expiry"] {
        let (mut host, _server) = pair(&c, 2).await;
        let later_sample = if failure == "rollback" { Duration::ZERO } else {
            Duration::from_millis(host.session_expiry_ms().unwrap())
        };
        host.identity_times = Some([later_sample].into_iter().collect());
        // Exercise the constructor's exact initializer: its first real sample
        // must pass full verification, then this injected later sample must
        // independently pass monotonicity and the fixed path expiry boundary.
        let roots = roots(vec![c.ca.clone()]).unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let expected = if failure == "rollback" { "untrusted_time" } else { "authentication" };
        assert_eq!(host.capture_session_expiry(&[c.host.clone()], &roots, &provider,
            webpki::KeyUsage::server_auth()), Err(expected));
        assert_eq!(host.check_session_identity(), Err("disconnected"));
    }
}

#[tokio::test]
async fn versioned_accept_rejects_unknown_path_query_and_trailing_slash() {
    let c = Certificates::new();
    for path in ["/climax/host/v4", "/climax/host/v2?version=1", "/climax/host/v2/"] {
        let (a, b) = tokio::io::duplex(4096);
        let host_pin = hash(c.host.as_ref());
        let credentials = c.host_credentials();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots(credentials.roots).unwrap()), provider.clone(),
        ).build().unwrap();
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .dangerous().with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(credentials.chain, credentials.key).unwrap();
        let name = c.authority_server_name().tls_name().unwrap();
        let client = async {
            let tls = TlsConnector::from(Arc::new(cfg)).connect(name, a).await.unwrap();
            tokio_tungstenite::client_async_with_config(
                format!("wss://coordinator.test{path}"), tls, Some(config()),
            ).await
        };
        let (client, server) = tokio::join!(client,
            Channel::accept_host_versioned(b, c.server_credentials(), &host_pin));
        assert!(client.is_err(), "{path}");
        assert!(server.is_err(), "{path}");
    }
}

#[test]
fn expiry_parser_and_boundary_arithmetic_fail_closed() {
    assert_eq!(expiry_boundary_ms(0), Ok(1000));
    assert_eq!(expiry_boundary_ms(1_000), Ok(1_001_000));
    assert_eq!(expiry_boundary_ms(-1), Err("authentication"));
    assert_eq!(expiry_boundary_ms(i64::MAX), Err("authentication"));
    assert_eq!(certificate_expiry_ms(&CertificateDer::from(vec![0x30, 0x80])), Err("authentication"));
    assert_eq!(local_chain_expiry_ms(&[]), Err("authentication"));
    let c = Certificates::new();
    let mut trailing = c.host.as_ref().to_vec();
    trailing.push(0);
    assert_eq!(certificate_expiry_ms(&CertificateDer::from(trailing)), Err("authentication"));
    let mut p = rcgen::CertificateParams::new(vec!["invalid.test".into()]).unwrap();
    p.not_before = rcgen::date_time_ymd(2035, 1, 1);
    p.not_after = rcgen::date_time_ymd(2030, 1, 1);
    let key = rcgen::KeyPair::generate().unwrap();
    let invalid = p.self_signed(&key).unwrap();
    assert_eq!(certificate_expiry_ms(invalid.der()), Err("authentication"));
}

#[tokio::test]
async fn authenticated_session_expiry_is_cached_and_matches_webpki_inclusive_second() {
    let c = Certificates::new();
    let (mut host, server) = pair(&c, 2).await;
    let expiry = certificate_expiry_ms(&c.host).unwrap().min(certificate_expiry_ms(&c.server).unwrap());
    assert_eq!(host.session_expiry_ms(), Ok(expiry));
    assert_eq!(server.session_expiry_ms(), Ok(expiry));
    // No process clock is changed. WebPKI accepts equality at the encoded
    // notAfter second, including its final millisecond, and rejects +1 second.
    host.identity.check(host.peer().fingerprint(),
        UnixTime::since_unix_epoch(Duration::from_millis(expiry - 1_000))).unwrap();
    host.check_identity_at(Duration::from_millis(expiry - 1)).unwrap();
    assert_eq!(host.identity.check(host.peer().fingerprint(),
        UnixTime::since_unix_epoch(Duration::from_millis(expiry))), Err("authentication"));
    assert_eq!(host.check_identity_at(Duration::from_millis(expiry)), Err("authentication"));
    host.usable = false;
    assert_eq!(host.session_expiry_ms(), Ok(expiry), "closure must not erase the known deadline");
}

#[test]
fn expiry_uses_all_verified_intermediates_but_not_unrelated_peer_certificates_or_roots() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    let ca_params = |name: &str, expiry_year| {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        p.not_after = rcgen::date_time_ymd(expiry_year, 1, 1);
        p
    };
    let root_params = ca_params("root", 2027);
    let root_key = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root_params, root_key);
    let intermediate_params = ca_params("intermediate", 2028);
    let intermediate_key = KeyPair::generate().unwrap();
    let intermediate = intermediate_params.signed_by(&intermediate_key, &root_issuer).unwrap();
    let intermediate_issuer = Issuer::new(intermediate_params, intermediate_key);
    let second_params = ca_params("second-intermediate", 2029);
    let second_key = KeyPair::generate().unwrap();
    let second = second_params.signed_by(&second_key, &intermediate_issuer).unwrap();
    let second_issuer = Issuer::new(second_params, second_key);
    let other_key = KeyPair::generate().unwrap();
    let other = ca_params("unrelated", 2027).signed_by(&other_key, &root_issuer).unwrap();
    let mut leaf_params = CertificateParams::new(vec!["coordinator.test".into()]).unwrap();
    leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2030, 1, 1);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &second_issuer).unwrap();
    let chain = vec![leaf.der().clone(), other.der().clone(), second.der().clone(), intermediate.der().clone()];
    let roots = roots(vec![root.der().clone()]).unwrap();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let at = |year| UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(rcgen::date_time_ymd(year, 1, 1).unix_timestamp()).unwrap()));
    let expiry = certificate_expiry_ms(intermediate.der()).unwrap();
    assert_eq!(peer_chain_expiry_ms(&chain, &roots, &provider, webpki::KeyUsage::server_auth(), at(2026)), Ok(expiry));
    // The root and unrelated supplied certificate have expired by 2028; only
    // the actual intermediate constrains the peer path. Equality stays valid.
    assert_eq!(peer_chain_expiry_ms(&chain, &roots, &provider, webpki::KeyUsage::server_auth(), at(2028)), Ok(expiry));
    assert_eq!(peer_chain_expiry_ms(&chain, &roots, &provider, webpki::KeyUsage::server_auth(),
        UnixTime::since_unix_epoch(Duration::from_millis(expiry))), Err("authentication"));
    let mut extra_malformed = chain.clone();
    extra_malformed.push(CertificateDer::from(vec![0x30, 0x80]));
    assert_eq!(peer_chain_expiry_ms(&extra_malformed, &roots, &provider, webpki::KeyUsage::server_auth(), at(2026)), Ok(expiry));
    assert_eq!(peer_chain_expiry_ms(&chain[..3], &roots, &provider, webpki::KeyUsage::server_auth(), at(2026)), Err("authentication"));
    // A local fixed chain is intentionally conservative because the peer's
    // trust store is unavailable. Its extra certificate can shorten the limit.
    assert_eq!(local_chain_expiry_ms(&chain), certificate_expiry_ms(other.der()));
    assert_eq!(local_chain_expiry_ms(&extra_malformed), Err("authentication"));
}
