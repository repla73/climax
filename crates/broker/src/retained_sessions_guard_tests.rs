//! Private guard coverage only. Real Ed25519 signatures bind native fixture
//! records; this is not authentic Authority issuance/renewal or store admission.
use super::*;
use crate::plan::ResolvedPlan;
use climax_contracts::{canonical::{hex, unhex}, wire};
use climax_host_channel::{SigningKey, hash, sign_native, verify_native};

struct GuardFixture {
    key: SigningKey,
    authorization: n::Record,
    operation: Operation,
    native_policy: Value,
}
impl GuardFixture {
    fn new() -> Self {
        // Same corpus and private restoration path as the existing broker-local
        // history fixture. Tiny fixture timestamps need zero skew. Sign a fresh
        // envelope and bind its exact digest into a schema-valid original T0.
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut records = corpus["fixtures"].clone();
        records["plan"]["authority"]["max_clock_skew_ms"] = json!(0);
        let key = SigningKey::ephemeral().expect("fixture: real signing key");
        let key_ref = hash(&key.public_key());
        records["online-authorization"]["key_ref"] = json!(key_ref);
        records["online-authorization"]["validity"] = json!({
            "issued_ms":200,"not_before_ms":0,"expires_ms":30_200});
        let authorization = n::Record::from_value(records["online-authorization"].clone(), "online-authorization")
            .expect("fixture: schema-valid execution evidence");
        let envelope = sign_native(&key, &authorization).expect("fixture: real native signature");
        assert_eq!(verify_native(&envelope,"online-authorization",&key_ref,&key.public_key())
            .expect("positive control: actual cryptographic verification").value(), authorization.value());
        let plan = ResolvedPlan::restore_online(
            wire::record(records["plan"].clone(),"plan").unwrap(),
            wire::record(records["public-request"].clone(),"public-request").unwrap(), envelope.clone())
            .expect("fixture: exact native plan restoration");
        n::bind_online(&authorization,
            &n::Record::decode(plan.request().original_bytes(),"public-request",true).unwrap(),
            &n::Record::decode(plan.record().original_bytes(),"plan",true).unwrap())
            .expect("positive control: evidence/request/plan bindings");
        records["t0"]["plan_digest"] = json!(plan.digest());
        records["t0"]["authority_evidence_digest"] = json!(n::digest_v2("authority-evidence",envelope.value()).unwrap());
        let t0 = wire::record(records["t0"].clone(),"t0").expect("fixture: schema-valid bound T0");
        d::bind_t0(t0.value(),plan.value()).expect("positive control: original T0 binding");
        let native_policy = json!({"trust":{
            "key_ref":key_ref,"public_key_hex":hex(&key.public_key()),
            "authority_id":authorization.value()["policy"]["authority_id"],
            "authority_generation":authorization.value()["policy"]["authority_generation"],
            "target":authorization.value()["target"]}});
        let operation = Operation { plan, t0, attempts:vec![], prestart:None, settlement:None,
            cancel_requested:false, retry_actor:None };
        assert!(!operation.terminal());
        VerifiedExistingOperation::verify(&operation,&native_policy)
            .expect("positive control: private verifier accepts intact real-signed original");
        Self { key, authorization, operation, native_policy }
    }
    fn detached_with_envelope(&self, envelope: n::Record) -> Operation {
        // Only a detached clone changes. No storage write, visibility extension,
        // test-observation hook or production verifier override is involved.
        let mut altered = self.operation.clone();
        altered.plan = ResolvedPlan::restore_online(altered.plan.record().clone(),
            altered.plan.request().clone(),envelope.clone())
            .expect("negative construction remains a schema-valid bound plan");
        assert_eq!(altered.plan.record(),self.operation.plan.record(),"execution payload/plan bindings remain unchanged");
        let mut t0 = altered.t0.value().clone();
        t0["authority_evidence_digest"] = json!(n::digest_v2("authority-evidence",envelope.value()).unwrap());
        altered.t0 = wire::record(t0,"t0").expect("negative construction remains a schema-valid T0");
        d::bind_t0(altered.t0.value(),altered.plan.value()).unwrap();
        n::bind_online(&self.authorization,
            &n::Record::decode(altered.plan.request().original_bytes(),"public-request",true).unwrap(),
            &n::Record::decode(altered.plan.record().original_bytes(),"plan",true).unwrap()).unwrap();
        assert_eq!(altered.t0.value()["authority_evidence_digest"],
            n::digest_v2("authority-evidence",envelope.value()).unwrap(),"no stale T0 digest can mask cryptographic rejection");
        altered
    }
}

#[test]
fn real_signed_retained_operation_rejects_foreign_t0_bindings() {
    let fixture = GuardFixture::new();
    let mut foreign_owner = fixture.operation.t0.value()["owner"].clone();
    foreign_owner["operation_id"] = json!("foreign-operation");
    for (field, foreign) in [
        ("owner",foreign_owner),
        ("plan_digest",json!(hash(b"another immutable plan"))),
        ("authority_evidence_digest",json!(hash(b"another signed envelope"))),
    ] {
        let mut altered = fixture.operation.clone();
        let mut t0 = altered.t0.value().clone();
        assert_ne!(t0[field],foreign,"negative must actually change its selected binding");
        t0[field] = foreign;
        altered.t0 = wire::record(t0,"t0").expect("negative must pass schema before private binding check");
        assert_eq!(altered.plan,fixture.operation.plan,"only T0 changed");
        assert_eq!(VerifiedExistingOperation::verify(&altered,&fixture.native_policy).err(),Some("binding_mismatch"),
            "private guard must reject schema-valid foreign {field}");
    }
    VerifiedExistingOperation::verify(&fixture.operation,&fixture.native_policy)
        .expect("intact original remains accepted after detached negative clones");
}

#[test]
fn retained_operation_rejects_corrupt_and_foreign_evidence_signatures() {
    let fixture = GuardFixture::new();
    let original = fixture.operation.plan.online_evidence().unwrap();
    let mut broken = original.value().clone();
    let mut signature = unhex(broken["signature_hex"].as_str().unwrap()).unwrap();
    signature[0] ^= 1;
    broken["signature_hex"] = json!(hex(&signature));
    let broken = n::Record::from_value(broken,"signed-evidence")
        .expect("corrupt signature stays structurally valid");
    let foreign = SigningKey::ephemeral().expect("fixture: distinct real foreign signing key");
    assert_ne!(foreign.public_key(),fixture.key.public_key());
    let foreign_envelope = sign_native(&foreign,&fixture.authorization).unwrap();
    let key_ref = fixture.native_policy["trust"]["key_ref"].as_str().unwrap();
    assert_eq!(verify_native(&foreign_envelope,"online-authorization",key_ref,&foreign.public_key())
        .expect("control: foreign envelope is genuinely signed by the foreign key").value(),fixture.authorization.value());
    for (label,envelope) in [("corrupt signature",broken),("foreign signing key",foreign_envelope)] {
        for field in ["kind","key_ref","payload_hex"] {
            assert_eq!(envelope.value()[field],original.value()[field],"{label}: payload bindings are unchanged");
        }
        assert_eq!(verify_native(&envelope,"online-authorization",key_ref,&fixture.key.public_key()).err(),Some("authentication"),
            "real trusted-key cryptography rejects {label}");
        let altered = fixture.detached_with_envelope(envelope);
        assert_eq!(VerifiedExistingOperation::verify(&altered,&fixture.native_policy).err(),Some("authentication"),
            "private guard must enforce cryptographic rejection of {label}");
    }
    VerifiedExistingOperation::verify(&fixture.operation,&fixture.native_policy)
        .expect("intact original remains accepted after detached signature negatives");
}
