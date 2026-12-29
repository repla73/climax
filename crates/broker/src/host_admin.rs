//! Host-owned trust in the existing broker transaction and protected history.
use crate::{
    broker::Broker,
    decisions::{require, within},
    store::{DomainState, DomainStore},
};
use climax_contracts::{
    Result,
    canonical::{canonical, raw_digest},
    native as n, schema,
};
use serde_json::{Value, json};
use std::os::unix::net::UnixStream;

/// Real connected OS peer; cannot be constructed from request fields.
pub struct LocalAdminPeer {
    uid: u32,
}
impl LocalAdminPeer {
    pub fn from_stream(stream: &UnixStream) -> Result<Self> {
        Ok(Self {
            uid: rustix::net::sockopt::socket_peercred(stream)
                .map_err(|_| "authentication")?
                .uid
                .as_raw(),
        })
    }
}
/// Kept separately by the local custodian; only the verifier is persisted.
pub struct RecoverySecret([u8; 32]);
impl RecoverySecret {
    pub fn random() -> Result<Self> {
        use std::io::Read;
        let mut b = [0; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .map_err(|_| "entropy_unavailable")?;
        Ok(Self(b))
    }
    pub fn from_bytes(value: [u8; 32]) -> Self {
        Self(value)
    }
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    fn verifier(&self, broker: &Value) -> Result<String> {
        let mut raw = b"climax.host-recovery/1\0".to_vec();
        raw.extend(canonical(broker)?);
        raw.extend(self.0);
        Ok(raw_digest(&raw))
    }
}
impl Drop for RecoverySecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn num(v: &Value) -> Result<u64> {
    v.as_u64().ok_or("schema_invalid")
}
fn rows(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or("schema_invalid")
}
fn keys(v: &Value, expected: &[&str]) -> Result<()> {
    require(
        v.as_object().is_some_and(|m| {
            m.len() == expected.len() && expected.iter().all(|k| m.contains_key(*k))
        }),
        "schema_invalid",
    )
}
pub(crate) fn local(p: &Value, peer: &LocalAdminPeer, generation: u64) -> Result<()> {
    require(
        p["admin"]["uid"] == peer.uid
            && p["admin"]["generation"] == generation
            && p["admin"]["active"] == true,
        "authentication",
    )
}
/// A profile is an exact local registry identity plus independent ceilings.
fn profiles(value: &Value) -> Result<()> {
    let rs = rows(value)?;
    require(!rs.is_empty() && rs.len() <= 64, "bounds_exceeded")?;
    let mut ids = std::collections::BTreeSet::new();
    for p in rs {
        keys(
            p,
            &["identity", "ceiling", "workspace_ceiling", "run_as_ceiling"],
        )?;
        let i = &p["identity"];
        keys(
            i,
            &[
                "host_ref",
                "host_generation",
                "workspace",
                "run_as",
                "profile",
                "broker",
            ],
        )?;
        // Validate local dimensions via a closed native identity; the temporary
        // subject is only a structural sentinel and never becomes a user.
        let mut check = i.clone();
        check["principal"] = json!({"schema":"climax.native-subject/1","authority_id":"00000000000000000000000000000000","principal_id":"00000000000000000000000000000000"});
        for k in [
            "principal_generation",
            "policy_epoch",
            "membership_revision",
            "authority_generation",
        ] {
            check[k] = json!("1");
        }
        n::validate(&check, "identity")?;
        require(ids.insert(canonical(i)?), "ambiguous_profile")?;
        for field in ["ceiling", "workspace_ceiling", "run_as_ceiling"] {
            crate::decisions::check_bounds(&p[field])?;
        }
        require(
            p["ceiling"]["run_as"] == i["run_as"]["ref"]
                && p["ceiling"]["profile_digest"] == i["profile"]["policy_digest"]
                && p["ceiling"]["scope"]["host_ref"] == i["host_ref"],
            "binding_mismatch",
        )?;
    }
    Ok(())
}
pub(crate) fn narrower(child: &Value, max: &Value) -> Result<()> {
    profiles(child)?;
    profiles(max)?;
    for c in rows(child)? {
        require(
            rows(max)?.iter().any(|m| {
                m["identity"] == c["identity"]
                    && ["ceiling", "workspace_ceiling", "run_as_ceiling"]
                        .iter()
                        .all(|k| within(&c[*k], &m[*k]).is_ok())
            }),
            "host_ceiling",
        )?;
    }
    Ok(())
}
pub(crate) fn validate(p: &Value, broker: &Value) -> Result<()> {
    let mut fields=vec![
            "schema",
            "revision",
            "admin",
            "recovery_verifier",
            "recovery_generation",
            "quarantine",
            "maximum",
            "profiles",
            "trust",
            "delegation",
            "delegation_generation",
            "selected",
            "evidence_owners",
            "results",
            "last_now_ms",
        ];
    if p["schema"]=="climax.host-policy/2" { fields.push("offline");crate::offline::validate_retained(p)?; }
    if let Some(revision) = p.get("session_continuity_revision") {
        fields.push("session_continuity_revision");
        require(revision.as_u64().is_some_and(|n| n > 0), "schema_invalid")?;
    }
    if let Some(version) = p.get("session_continuity_version") {
        fields.push("session_continuity_version");
        require(version.as_u64().is_some_and(|v| [2,3].contains(&v)) && p.get("session_continuity_revision").is_some(), "unsupported_version")?;
    }
    keys(p,&fields)?;
    require(
        (p["schema"] == "climax.host-policy/1" || p["schema"] == "climax.host-policy/2") && num(&p["revision"])? > 0,
        "unsupported_version",
    )?;
    keys(&p["admin"], &["uid", "generation", "active"])?;
    require(
        num(&p["admin"]["generation"])? > 0
            && num(&p["admin"]["uid"])? <= u32::MAX as u64
            && p["admin"]["active"].is_boolean(),
        "schema_invalid",
    )?;
    schema::validate(&p["recovery_verifier"], "digest")?;
    require(
        num(&p["recovery_generation"])? > 0 && p["quarantine"].is_boolean(),
        "schema_invalid",
    )?;
    num(&p["last_now_ms"])?;
    narrower(&p["profiles"], &p["maximum"])?;
    for v in rows(&p["maximum"])? {
        require(
            v["identity"]["broker"]["ref"] == broker["ref"]
                && v["identity"]["broker"]["generation"] == broker["generation"],
            "stale_identity",
        )?;
    }
    if !p["trust"].is_null() {
        let t = &p["trust"];
        keys(
            t,
            &[
                "authority_id",
                "authority_generation",
                "key_ref",
                "public_key_hex",
                "channel_fingerprint",
                "target",
                "enrollment_ceiling_digest",
            ],
        )?;
        n::validate(&t["target"], "target")?;
        n::validate(
            &json!({"schema":"climax.native-subject/1","authority_id":t["authority_id"],"principal_id":"00000000000000000000000000000000"}),
            "native-subject",
        )?;
        schema::validate(&t["authority_generation"], "generation")?;
        schema::validate(&t["key_ref"], "id")?;
        for k in ["channel_fingerprint", "enrollment_ceiling_digest"] {
            schema::validate(&t[k], "digest")?;
        }
        require(
            climax_contracts::canonical::unhex(
                t["public_key_hex"].as_str().ok_or("schema_invalid")?,
            )?
            .len()
                == 32,
            "authentication",
        )?;
        for v in rows(&p["profiles"])? {
            require(
                v["identity"]["host_ref"] == t["target"]["host_ref"]
                    && v["identity"]["host_generation"] == t["target"]["host_generation"]
                    && t["target"]["broker_ref"] == broker["ref"]
                    && t["target"]["broker_generation"] == broker["generation"],
                "binding_mismatch",
            )?;
        }
    }
    num(&p["delegation_generation"])?;
    if !p["delegation"].is_null() {
        let d = &p["delegation"];
        keys(
            d,
            &[
                "generation",
                "active",
                "authority_id",
                "authority_generation",
                "operations",
                "maximum",
            ],
        )?;
        require(
            num(&d["generation"])? > 0
                && d["active"].is_boolean()
                && !p["trust"].is_null()
                && d["authority_id"] == p["trust"]["authority_id"]
                && d["authority_generation"] == p["trust"]["authority_generation"],
            "binding_mismatch",
        )?;
        require(
            rows(&d["operations"])?.iter().all(|o| o == "profiles"),
            "permission_denied",
        )?;
        narrower(&d["maximum"], &p["maximum"])?;
    }
    require(p["evidence_owners"].is_object(), "schema_invalid")?;
    for (id, owner) in p["evidence_owners"].as_object().unwrap() {
        schema::validate(&json!(id), "id")?;
        schema::validate(owner, "owner")?;
    }
    require(p["results"].is_object(), "schema_invalid")?;
    #[cfg(target_os = "linux")]
    let mut revisions = std::collections::BTreeSet::new();
    for (id, result) in p["results"].as_object().unwrap() {
        #[cfg(target_os = "linux")]
        if let Some(revision) = crate::directory::validate_receipt(id, result)? {
            require(revisions.insert(revision), "file_history")?;
        }
        schema::validate(&json!(id), "digest")?;
        n::validate(&result["actor"], "native-subject")?;
        schema::validate(&result["request_digest"], "digest")?;
        require(
            result
                .as_object()
                .is_some_and(|m| m.len() == 3 && m.contains_key("result")),
            "schema_invalid",
        )?;
        crate::online::validate_host_proposal(id, result)?;
    }
    if !p["selected"].is_null() {
        crate::online::validate_selected(p)?;
    }
    Ok(())
}
pub(crate) fn successor(old: Option<&Value>, next: Option<&Value>) -> Result<()> {
    if let Some(old) = old {
        let next = next.ok_or("invalid_transition")?;
        if let Some(version) = old.get("session_continuity_version") {
            require(next.get("session_continuity_version") == Some(version)
                || (version.as_u64() == Some(2) && next["session_continuity_version"] == 3), "unsupported_downgrade")?;
        }
        if let Some(revision) = old.get("session_continuity_revision") {
            require(next.get("session_continuity_revision") == Some(revision), "unsupported_downgrade")?;
        }
        require(
            num(&next["delegation_generation"])? >= num(&old["delegation_generation"])?,
            "stale_generation",
        )?;
        let mut security_old = old.clone();
        let mut security_next = next.clone();
        for k in ["evidence_owners", "results", "last_now_ms"] {
            security_old.as_object_mut().unwrap().remove(k);
            security_next.as_object_mut().unwrap().remove(k);
        }
        if old["schema"]=="climax.host-policy/2" {
            require(next["schema"]==old["schema"],"unsupported_downgrade")?;
            for (id,digest) in old["offline"]["issuances"].as_object().ok_or("schema_invalid")? {require(next["offline"]["issuances"][id]==*digest,"publication_conflict")?;}
            // Renewal does not change local registry/ceiling identity.
            security_old["offline"]["lease"]=Value::Null;security_next["offline"]["lease"]=Value::Null;
            security_old["offline"]["issuances"]=Value::Null;security_next["offline"]["issuances"]=Value::Null;
        }
        require(
            security_next == security_old || num(&next["revision"])? > num(&old["revision"])?,
            "invalid_transition",
        )?;
        require(
            num(&next["admin"]["generation"])? >= num(&old["admin"]["generation"])?
                && num(&next["recovery_generation"])? >= num(&old["recovery_generation"])?
                && num(&next["last_now_ms"])? >= num(&old["last_now_ms"])?,
            "invalid_transition",
        )?;
        for (id, o) in old["evidence_owners"].as_object().ok_or("schema_invalid")? {
            require(next["evidence_owners"][id] == *o, "replay")?;
        }
        for (id, result) in old["results"].as_object().ok_or("schema_invalid")? {
            crate::online::host_result_successor(result, &next["results"][id], old, next)?;
        }
        if !old["selected"].is_null() && next["trust"] == old["trust"] {
            require(!next["selected"].is_null(), "stale_policy")?;
            let a = &old["selected"]["update"];
            let b = &next["selected"]["update"];
            require(
                b == a || num(&b["control_revision"])? > num(&a["control_revision"])?,
                "stale_policy",
            )?;
        }
    }
    Ok(())
}
pub(crate) fn bump(p: &mut Value) -> Result<()> {
    p["revision"] = json!(
        num(&p["revision"])?
            .checked_add(1)
            .filter(|v| *v <= 9_007_199_254_740_991)
            .ok_or("counter_exhausted")?
    );
    Ok(())
}
fn check_legacy_subject(subject: &str, reserved: &str) -> Result<()> {
    require(raw_digest(subject.as_bytes()) != reserved, "historical_principal_reserved")
}

#[test]
fn rejects_exact_reserved_subject() {
    let reserved = raw_digest(b"fixture-owner");
    assert_eq!(check_legacy_subject("fixture-owner", &reserved), Err("historical_principal_reserved"));
    assert_eq!(check_legacy_subject("fixture-other", &reserved), Ok(()));
}

pub(crate) fn validate_links(links: &[Value]) -> Result<()> {
    let mut old = std::collections::BTreeSet::new();
    let mut native = std::collections::BTreeSet::new();
    for link in links {
        n::validate(link, "legacy-principal-link")?;
        // Keep the retired principal reserved without shipping its deployment name.
        check_legacy_subject(
            link["legacy"]["subject"].as_str().ok_or("legacy_subject")?,
            "c5e6476b7693609dc309924f8c64f4a84cfa15786cae4059f6f7da956250efb7",
        )?;
        require(
            old.insert(canonical(&link["legacy"])?) && native.insert(canonical(&link["native"])?),
            "retry_unverifiable",
        )?;
    }
    Ok(())
}
fn reserve_aliases(s: &mut DomainState) -> Result<()> {
    for (slot, c) in &s.claims {
        for alias in
            climax_contracts::migration::reservation_slots(&c.value()["retry"], &s.legacy_links)?
        {
            if let Some(old) = s.retry_aliases.insert(alias, slot.clone()) {
                require(old == *slot, "retry_conflict")?;
            }
        }
    }
    Ok(())
}
impl<S: DomainStore> Broker<S> {
    /// Protected installer seam. Missing state in an already selected store never
    /// reopens setup: successor validation permanently retains this host root.
    pub fn bootstrap_host(
        &mut self,
        revision: u64,
        peer: &LocalAdminPeer,
        profiles: Value,
        recovery: &RecoverySecret,
    ) -> Result<()> {
        self.store_mut().transaction(revision,|s|{
            require(s.native_policy.is_none(),"already_initialized")?;crate::host_admin::profiles(&profiles)?;
            s.native_policy=Some(json!({"schema":"climax.host-policy/1","revision":1,"admin":{"uid":peer.uid,"generation":1,"active":true},
                "recovery_verifier":recovery.verifier(s.broker.value())?,"recovery_generation":1,"quarantine":true,
                "maximum":profiles,"profiles":profiles,"trust":null,"delegation":null,"delegation_generation":0,"selected":null,"evidence_owners":{},"results":{},"last_now_ms":0}));
            reserve_aliases(s)
        })
    }
    pub fn local_host_change(
        &mut self,
        revision: u64,
        expected: u64,
        peer: &LocalAdminPeer,
        admin_generation: u64,
        change: LocalChange,
    ) -> Result<()> {
        self.store_mut().transaction(revision,|s|{
            let broker=s.broker.value().clone();let p=s.native_policy.as_mut().ok_or("not_initialized")?;
            local(p,peer,admin_generation)?;require(num(&p["revision"])?==expected,"revision_conflict")?;
            match change {
                LocalChange::OfflineMaximum(window)=>{
                    require(window==0 || (1000..=86_400_000).contains(&window),"unsupported_window")?;
                    if p["schema"]=="climax.host-policy/1" {p["schema"]=json!("climax.host-policy/2");p["offline"]=json!({"maximum_window_ms":window,"lease":null,"issuances":{}});}
                    else {p["offline"]["maximum_window_ms"]=json!(window);p["offline"]["lease"]=Value::Null;}
                }
                LocalChange::Profiles(v)=>{narrower(&v,&p["maximum"])?;p["profiles"]=v;}
                LocalChange::Maximum(v)=>{profiles(&v)?;p["maximum"]=v.clone();p["profiles"]=v;p["delegation"]=Value::Null;}
                LocalChange::Trust(v)=>{p["trust"]=v;p["selected"]=Value::Null;p["delegation"]=Value::Null;p["quarantine"]=json!(true);}
                LocalChange::Delegation(v)=>{if !v.is_null(){require(num(&v["generation"])? >num(&p["delegation_generation"])?,"stale_generation")?;p["delegation_generation"]=v["generation"].clone();}p["delegation"]=v;}
                LocalChange::Quarantine(v)=>{require(v || !p["selected"].is_null(),"unready")?;p["quarantine"]=json!(v);}
                LocalChange::RotateAdmin{uid,active}=>{
                    require(active || !p["recovery_verifier"].is_null(),"last_path")?;
                    p["admin"]=json!({"uid":uid,"generation":num(&p["admin"]["generation"])?+1,"active":active});
                }
                LocalChange::LegacyLink(v)=>{n::validate(&v,"legacy-principal-link")?;
                    require(v["native"]["authority_id"]==p["trust"]["authority_id"] && p["selected"]["policy"]["members"].get(v["native"]["principal_id"].as_str().ok_or("schema_invalid")?).is_some(),"not_admitted")?;
                    s.legacy_links.push(v);validate_links(&s.legacy_links)?;reserve_aliases(s)?;bump(s.native_policy.as_mut().unwrap())?;return Ok(());}
            }
            bump(p)?;validate(p,&broker)
        })
    }
    /// Exceptional local recovery requires BOTH the original protected local OS
    /// identity and the one-use retained proof, and always enters quarantine.
    pub fn recover_host(
        &mut self,
        revision: u64,
        expected: u64,
        peer: &LocalAdminPeer,
        old: &RecoverySecret,
        replacement: &RecoverySecret,
    ) -> Result<()> {
        self.store_mut().transaction(revision, |s| {
            let p = s.native_policy.as_mut().ok_or("not_initialized")?;
            require(
                p["admin"]["uid"] == peer.uid && num(&p["revision"])? == expected,
                "authentication",
            )?;
            require(
                p["recovery_verifier"] == old.verifier(s.broker.value())?,
                "authentication",
            )?;
            let next = replacement.verifier(s.broker.value())?;
            require(p["recovery_verifier"] != next, "replay")?;
            p["recovery_verifier"] = json!(next);
            p["recovery_generation"] = json!(num(&p["recovery_generation"])? + 1);
            p["admin"]["generation"] = json!(num(&p["admin"]["generation"])? + 1);
            p["admin"]["active"] = json!(true);
            p["delegation"] = Value::Null;
            p["quarantine"] = json!(true);
            bump(p)
        })
    }
}
/// Trusted typed local request; remote management never accepts this enum.
pub enum LocalChange {
    OfflineMaximum(u64),
    Profiles(Value),
    Maximum(Value),
    Trust(Value),
    Delegation(Value),
    Quarantine(bool),
    RotateAdmin { uid: u32, active: bool },
    LegacyLink(Value),
}
