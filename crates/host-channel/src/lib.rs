//! M12 host-initiated authenticated channel. This crate has no filesystem or DB API.
pub mod transport;
pub mod continuity;
pub mod snapshot;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
pub use climax_contracts::Result;
use climax_contracts::{
    canonical::{canonical, committed, hex},
    schema::validate,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const VERSION: u32 = 1;
pub const MAX_MESSAGE: usize = 262_144;
pub const MAX_QUEUE: usize = 32;
pub const MAX_CONTROL: usize = 32;
pub const MAX_OUTSTANDING: usize = 128;
pub const CAPABILITIES: &[&str] = &["delegation-v1", "evidence-cursor-v1", "cancel-v1"];
pub fn require(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
pub fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(value).map_err(|_| "schema_invalid")?;
    let bytes = canonical(&value)?;
    require(bytes.len() <= MAX_MESSAGE, "backpressure")?;
    Ok(bytes)
}
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    require(bytes.len() <= MAX_MESSAGE, "backpressure")?;
    serde_json::from_value(committed(bytes)?).map_err(|_| "schema_invalid")
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub id: String,
    pub generation: String,
}
impl Identity {
    pub fn validate(&self) -> Result<()> {
        validate(&Value::String(self.id.clone()), "id")?;
        validate(&Value::String(self.generation.clone()), "generation")
    }
}
/// Explicit policy clock; absence of trustworthy time is represented by None at callers.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub now_ms: i64,
    pub skew_ms: i64,
    pub max_lifetime_ms: i64,
}
impl Clock {
    pub fn interval(&self, start: i64, end: i64) -> Result<()> {
        require(
            self.now_ms >= 0 && self.skew_ms >= 0 && self.max_lifetime_ms > 0,
            "untrusted_time",
        )?;
        let low = self
            .now_ms
            .checked_sub(self.skew_ms)
            .ok_or("untrusted_time")?;
        let high = self
            .now_ms
            .checked_add(self.skew_ms)
            .ok_or("untrusted_time")?;
        require(
            start >= 0
                && start <= low
                && high < end
                && end
                    .checked_sub(start)
                    .is_some_and(|life| life > 0 && life <= self.max_lifetime_ms),
            "expired",
        )
    }
}
/// Private key is never serialized or formatted. Enrollment and private-key loading
/// are protected caller responsibilities; M12 fixtures generate ephemeral keys only.
#[derive(Clone)]
pub struct SigningKey(std::sync::Arc<Ed25519KeyPair>);
impl SigningKey {
    pub fn ephemeral() -> Result<Self> {
        Ed25519KeyPair::generate()
            .map(|key| Self(std::sync::Arc::new(key)))
            .map_err(|_| "crypto")
    }
    /// Load an Ed25519 key supplied by the protected service credential owner.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self> {
        Ed25519KeyPair::from_pkcs8(bytes)
            .map(|key| Self(std::sync::Arc::new(key)))
            .map_err(|_| "authentication")
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }
    pub fn sign<T: Serialize>(&self, domain: &str, value: &T) -> Result<Signed> {
        let payload = encode(value)?;
        let mut bytes = domain.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend(&payload);
        Ok(Signed {
            payload,
            signature: self.0.sign(&bytes).as_ref().to_vec(),
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    #[serde(with = "hex_bytes")]
    pub payload: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}
impl Signed {
    pub fn verify<T: DeserializeOwned>(&self, domain: &str, public_key: &[u8]) -> Result<T> {
        require(
            self.signature.len() == 64
                && public_key.len() == 32
                && self.payload.len() <= MAX_MESSAGE,
            "authentication",
        )?;
        let mut bytes = domain.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend(&self.payload);
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&bytes, &self.signature)
            .map_err(|_| "authentication")?;
        decode(&self.payload)
    }
}
pub const DELEGATION_DOMAIN: &str = "climax.m12.delegation/1";
pub const EVIDENCE_DOMAIN: &str = "climax.m12.host-evidence/1";
pub const ENROLLMENT_DOMAIN: &str = "climax.m12.enrollment/1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub versions: Vec<u32>,
    pub capabilities: Vec<String>,
    pub coordinator: Identity,
    pub host: Identity,
    pub broker: Identity,
    pub membership_epoch: String,
    pub key_ref: String,
    pub nonce: String,
    pub channel_binding: String,
    pub evidence_cursor: u64,
    pub outstanding: Vec<String>,
}
impl Hello {
    pub fn validate(&self) -> Result<()> {
        self.coordinator.validate()?;
        self.host.validate()?;
        self.broker.validate()?;
        validate(&Value::String(self.membership_epoch.clone()), "generation")?;
        validate(&Value::String(self.key_ref.clone()), "id")?;
        validate(&Value::String(self.nonce.clone()), "id")?;
        validate(&Value::String(self.channel_binding.clone()), "digest")?;
        require(
            self.versions.len() <= 8 && self.versions.contains(&VERSION),
            "unsupported_version",
        )?;
        require(
            self.capabilities.len() <= 16
                && CAPABILITIES
                    .iter()
                    .all(|c| self.capabilities.iter().any(|v| v == c)),
            "unsupported_capability",
        )?;
        require(self.outstanding.len() <= MAX_OUTSTANDING, "backpressure")?;
        let unique: std::collections::BTreeSet<_> = self.outstanding.iter().collect();
        require(unique.len() == self.outstanding.len(), "binding_mismatch")?;
        for id in &self.outstanding {
            validate(&Value::String(id.clone()), "id")?;
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Welcome {
    pub version: u32,
    pub capabilities: Vec<String>,
    pub session: String,
    pub cursor: u64,
    pub outstanding: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegatedRoute {
    pub session: String,
    pub channel_binding: String,
    pub coordinator: Identity,
    pub broker: Identity,
    pub key_ref: String,
    pub route: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostEvidence {
    pub host: Identity,
    pub broker: Identity,
    pub key_ref: String,
    pub cursor: u64,
    pub child: String,
    pub plan_digest: String,
    /// Original canonical host-owned T2 bytes, never a coordinator-created T2.
    #[serde(with = "hex_bytes")]
    pub t2: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub child: String,
    pub request_id: String,
    pub kind: ControlKind,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControlKind {
    Cancel,
    Revoke,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub enum Message {
    Hello(Box<Hello>),
    Welcome(Welcome),
    Delegation(Signed),
    Evidence(Signed),
    Inventory(Inventory),
    Control(ControlRequest),
    ControlAck(ControlRequest),
    CursorAck(u64),
    Query(String),
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&climax_contracts::canonical::hex(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        climax_contracts::canonical::unhex(&String::deserialize(d)?)
            .map_err(serde::de::Error::custom)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub sequence: u64,
    pub observed_ms: i64,
    pub expires_ms: i64,
    pub profiles: Vec<String>,
    pub capabilities: Vec<String>,
}

#[cfg(test)]
extern crate self as climax_host_channel;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;

/// Native envelope signing is explicit; historical Message never accepts it.
pub fn sign_native(
    key: &SigningKey,
    record: &climax_contracts::native::Record,
) -> Result<climax_contracts::native::Record> {
    use climax_contracts::{canonical::hex, native};
    let signed = key.sign(
        native::signature_domain(record.definition())?,
        record.value(),
    )?;
    native::Record::from_value(
        serde_json::json!({"schema":"climax.signed-evidence/1",
        "kind":record.definition(),"key_ref":record.value()["key_ref"],
        "payload_hex":hex(&signed.payload),"signature_hex":hex(&signed.signature)}),
        "signed-evidence",
    )
}
pub fn verify_native(
    envelope: &climax_contracts::native::Record,
    kind: &str,
    key_ref: &str,
    public_key: &[u8],
) -> Result<climax_contracts::native::Record> {
    use climax_contracts::{canonical::unhex, native};
    require(
        envelope.definition() == "signed-evidence"
            && envelope.value()["kind"] == kind
            && envelope.value()["key_ref"] == key_ref,
        "authentication",
    )?;
    let e = envelope.value();
    let signed = Signed {
        payload: unhex(e["payload_hex"].as_str().ok_or("schema_invalid")?)?,
        signature: unhex(e["signature_hex"].as_str().ok_or("schema_invalid")?)?,
    };
    let value: Value = signed.verify(native::signature_domain(kind)?, public_key)?;
    require(value["key_ref"] == key_ref, "authentication")?;
    native::Record::decode(&signed.payload, kind, true)
}

pub mod online;
pub mod idle;
pub mod retry_owner;

pub mod offline;
