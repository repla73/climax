mod support;
use climax_host_channel::{
    transport::{AuthorityServerName, Channel},
    *,
};
use support::Certificates;
#[tokio::test]
async fn mutual_tls_binary_roundtrip_exporter_and_new_session_binding() {
    let certificates = Certificates::new();
    let (mut host, mut coordinator) = certificates.pair().await;
    assert_eq!(host.peer().binding(), coordinator.peer().binding());
    assert_eq!(
        host.peer().fingerprint(),
        hash(certificates.server.as_ref())
    );
    assert_eq!(
        coordinator.peer().fingerprint(),
        hash(certificates.host.as_ref())
    );
    let first = host.peer().binding().to_string();
    let message = Message::Control(ControlRequest {
        child: "child".into(),
        request_id: "cancel-1".into(),
        kind: ControlKind::Cancel,
    });
    let (sent, received) = tokio::join!(coordinator.send(&message), host.receive());
    sent.unwrap();
    assert_eq!(received.unwrap(), message);
    let (host2, _) = certificates.pair().await;
    assert_ne!(first, host2.peer().binding());
}
#[tokio::test]
async fn arbitrary_and_single_label_authority_dns_names_match_certificate_san() {
    for name in ["authority.example", "climax-fixture"] {
        let certificates = Certificates::with_server_name(name);
        let (host, coordinator) = certificates.pair().await;
        assert_eq!(host.peer().binding(), coordinator.peer().binding());
        assert_eq!(
            host.peer().fingerprint(),
            hash(certificates.server.as_ref())
        );
    }
}
#[tokio::test]
async fn mismatched_authority_server_name_is_rejected() {
    let c = Certificates::with_server_name("authority.example");
    let (a, b) = tokio::io::duplex(4096);
    let server_pin = hash(c.server.as_ref());
    let host_pin = hash(c.host.as_ref());
    let wrong = AuthorityServerName::try_from("wrong.example").unwrap();
    let (host, server) = tokio::join!(
        Channel::connect_host(a, c.host_credentials(), &wrong, &server_pin),
        Channel::accept_host(b, c.server_credentials(), &host_pin)
    );
    assert!(host.is_err() || server.is_err());
}
#[tokio::test]
async fn wildcard_certificate_must_not_authenticate_exact_configured_name() {
    let c = Certificates::with_server_name("*.example");
    let (a, b) = tokio::io::duplex(4096);
    let server_pin = hash(c.server.as_ref());
    let host_pin = hash(c.host.as_ref());
    let exact = AuthorityServerName::try_from("authority.example").unwrap();
    let (host, server) = tokio::join!(
        Channel::connect_host(a, c.host_credentials(), &exact, &server_pin),
        Channel::accept_host(b, c.server_credentials(), &host_pin)
    );
    assert!(host.is_err() || server.is_err());
}
#[tokio::test]
async fn untrusted_client_server_and_certificate_substitution_rejected() {
    let c = Certificates::new();
    let bad = Certificates::new();
    for mode in 0..4 {
        let (a, b) = tokio::io::duplex(4096);
        let mut hc = c.host_credentials();
        let sc = c.server_credentials();
        if mode == 0 {
            hc = bad.host_credentials();
            hc.roots = vec![c.ca.clone()];
        }
        if mode == 1 {
            hc.roots = vec![bad.ca.clone()];
        }
        if mode == 3 {
            hc.chain.clear();
        }
        let server_pin = if mode == 2 {
            hash(bad.server.as_ref())
        } else {
            hash(c.server.as_ref())
        };
        let host_pin = hash(c.host.as_ref());
        let server_name = c.authority_server_name();
        let (host, server) = tokio::join!(
            Channel::connect_host(a, hc, &server_name, &server_pin),
            Channel::accept_host(b, sc, &host_pin)
        );
        assert!(host.is_err() || server.is_err());
    }
}
#[test]
fn canonical_closed_frames_signatures_domain_separation_and_limits() {
    let key = SigningKey::ephemeral().unwrap();
    let bad = SigningKey::ephemeral().unwrap();
    let message = Message::Query("operation-a".into());
    let signed = key.sign(DELEGATION_DOMAIN, &message).unwrap();
    assert_eq!(
        signed
            .verify::<Message>(DELEGATION_DOMAIN, &key.public_key())
            .unwrap(),
        message
    );
    assert!(
        signed
            .verify::<Message>(EVIDENCE_DOMAIN, &key.public_key())
            .is_err()
    );
    assert!(
        signed
            .verify::<Message>(DELEGATION_DOMAIN, &bad.public_key())
            .is_err()
    );
    let mut mutated = signed.clone();
    mutated.payload[1] ^= 1;
    assert!(
        mutated
            .verify::<Message>(DELEGATION_DOMAIN, &key.public_key())
            .is_err()
    );
    assert!(decode::<Message>(br#"{"kind":"Query","kind":"Query","body":"a"}"#).is_err());
    assert!(decode::<Message>(br#"{"body":"a","extra":true,"kind":"Query"}"#).is_err());
    assert!(decode::<Message>(br#"{ "body":"a", "kind":"Query" }"#).is_err());
    assert!(encode(&Message::Query("x".repeat(MAX_MESSAGE))).is_err());
    let wire = encode(&Message::Delegation(signed.clone())).unwrap();
    assert_eq!(
        decode::<Message>(&wire).unwrap(),
        Message::Delegation(signed)
    );
}
#[test]
fn clock_uncertainty_expiry_boundaries_and_overflow_fail_closed() {
    let c = Clock {
        now_ms: 100,
        skew_ms: 10,
        max_lifetime_ms: 200,
    };
    assert!(c.interval(90, 111).is_ok());
    assert!(c.interval(91, 111).is_err());
    assert!(c.interval(90, 110).is_err());
    assert!(c.interval(0, 201).is_err());
    assert!(
        Clock {
            now_ms: i64::MAX,
            ..c
        }
        .interval(0, i64::MAX)
        .is_err()
    );
}
