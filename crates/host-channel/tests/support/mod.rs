#![allow(dead_code)]
use climax_host_channel::{
    hash,
    transport::{AuthorityServerName, CertificateDer, Channel, Credentials, PrivatePkcs8KeyDer},
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
pub struct Certificates {
    pub ca: CertificateDer<'static>,
    pub host: CertificateDer<'static>,
    pub server: CertificateDer<'static>,
    pub server_name: String,
    host_key: Vec<u8>,
    server_key: Vec<u8>,
}
impl Certificates {
    pub fn new() -> Self {
        Self::with_server_name("coordinator.test")
    }
    pub fn with_server_name(server_name: &str) -> Self {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        let key = KeyPair::generate().unwrap();
        let ca = p.self_signed(&key).unwrap();
        let issuer = Issuer::new(p, key);
        let leaf = |name: &str, usage| {
            let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![usage];
            let key = KeyPair::generate().unwrap();
            let cert = p.signed_by(&key, &issuer).unwrap();
            (cert.der().clone(), key.serialize_der())
        };
        let (host, host_key) = leaf("host.test", ExtendedKeyUsagePurpose::ClientAuth);
        let (server, server_key) = leaf(server_name, ExtendedKeyUsagePurpose::ServerAuth);
        Self {
            ca: ca.der().clone(),
            host,
            server,
            server_name: server_name.to_string(),
            host_key,
            server_key,
        }
    }
    pub fn host_credentials(&self) -> Credentials {
        Credentials {
            chain: vec![self.host.clone()],
            key: PrivatePkcs8KeyDer::from(self.host_key.clone()).into(),
            roots: vec![self.ca.clone()],
        }
    }
    pub fn server_credentials(&self) -> Credentials {
        Credentials {
            chain: vec![self.server.clone()],
            key: PrivatePkcs8KeyDer::from(self.server_key.clone()).into(),
            roots: vec![self.ca.clone()],
        }
    }
    pub fn authority_server_name(&self) -> AuthorityServerName {
        AuthorityServerName::try_from(self.server_name.as_str()).unwrap()
    }
    pub async fn pair(
        &self,
    ) -> (
        Channel<tokio::io::DuplexStream>,
        Channel<tokio::io::DuplexStream>,
    ) {
        let (a, b) = tokio::io::duplex(4096);
        let server_hash = hash(self.server.as_ref());
        let host_hash = hash(self.host.as_ref());
        let server_name = self.authority_server_name();
        let (host, server) = tokio::join!(
            Channel::connect_host(a, self.host_credentials(), &server_name, &server_hash),
            Channel::accept_host(b, self.server_credentials(), &host_hash)
        );
        (host.unwrap(), server.unwrap())
    }
}
