//! Finite Model-2 issuance by the existing canonical writer.
use super::*;
use climax_contracts::{authorization as az, native as n};
use climax_host_channel::{offline, sign_native, transport::AuthenticatedPeer};
impl ControlAuthority {
    fn offline_target(&self, target: &Value) -> Result<()> {
        n::validate(target, "target")?;
        let s = &self.store.state;
        let h = s
            .hosts
            .get(string(&target["host_ref"])?)
            .ok_or("unknown_host")?;
        require(
            s.installation.mode == Mode::BoundedOffline
                && !h.revoked
                && h.registration.enrollment["target"] == *target
                && h.registration.supported_modes.contains("bounded_offline")
                && h.accepted_generation == Some(s.installation.authority_generation)
                && h.applied_revision == Some(s.installation.control_revision),
            "unready",
        )
    }
    pub fn issue_policy_lease(
        &mut self,
        peer: &AuthenticatedPeer,
        host: &str,
        time: Time,
    ) -> Result<n::Record> {
        self.time(time)?;
        let h = self.store.state.hosts.get(host).ok_or("unknown_host")?;
        require(
            peer.fingerprint() == h.registration.channel_fingerprint,
            "authentication",
        )?;
        let target = h.registration.enrollment["target"].clone();
        require(
            self.store.state.installation.mode == Mode::BoundedOffline
                && !h.revoked
                && h.registration.supported_modes.contains("bounded_offline")
                && h.accepted_generation
                    == Some(self.store.state.installation.authority_generation),
            "unready",
        )?;
        let policy = self.selected_online_policy(&target)?;
        let window = self.store.state.installation.offline_window_ms;
        let start = time
            .now_ms
            .checked_sub(time.uncertainty_ms)
            .ok_or("untrusted_time")?;
        let expires = start.checked_add(window).ok_or("untrusted_time")?;
        time.interval(start, expires)?;
        let trust = json!({"authority_id":policy.identity()["authority_id"],"authority_generation":policy.identity()["authority_generation"],
            "target":target,"enrollment_ceiling_digest":h.registration.enrollment["local_ceiling_digest"]});
        let projection = offline::projection(&policy, &target)?;
        let record = n::Record::from_value(
            json!({"schema":"climax.policy-lease/1","id":random_id()?,"key_ref":hash(&self.signing.public_key()),
            "policy":policy.identity(),"target":target,"mode":"bounded_offline","offline_window_ms":window,
            "validity":{"issued_ms":time.now_ms,"not_before_ms":start,"expires_ms":expires},
            "host_relationship_digest":offline::relationship(&trust)?,"host_ceiling_digest":trust["enrollment_ceiling_digest"],
            "projection_digest":n::digest_v2("policy-projection",&projection)?,"projection":projection}),
            "policy-lease",
        )?;
        let mut value=record.value().clone();
        value["id"]=json!(offline::issuance_id(&value)?);
        let record=n::Record::from_value(value,"policy-lease")?;
        let signed = sign_native(&self.signing, &record)?;
        // Renewal is signed read-model evidence, not a policy mutation. Retain
        // the exact maximum issued lease in a bounded slot under this writer.
        self.store.retain_policy_lease(&target,&signed,&self.signing)?;
        Ok(signed)
    }
    pub fn attest_offline_identity(
        &mut self,
        actor: &Actor,
        target: &Value,
        time: Time,
    ) -> Result<n::Record> {
        self.time(time)?;
        require(self.local_session_record(actor).is_none(), "online_session_required")?;
        self.offline_target(target)?;
        let actor = self.online_actor(actor, time)?;
        let policy = self.selected_online_policy(target)?;
        policy.actor(
            &actor,
            az::Time {
                now_ms: time.now_ms,
                skew_ms: time.uncertainty_ms,
            },
        )?;
        let window = self.store.state.installation.offline_window_ms;
        let start = time
            .now_ms
            .checked_sub(time.uncertainty_ms)
            .ok_or("untrusted_time")?;
        let mut expires = start
            .checked_add(window)
            .ok_or("untrusted_time")?
            .min(number(&actor["credential_expires_ms"])?);
        if actor["profile"]["id"] != "native-local" {
            expires=expires.min(number(&policy.value()["profiles"][string(&actor["profile"]["id"])?]["contract"]["verification_expires_ms"])?);
        }
        time.interval(start, expires)?;
        let record = n::Record::from_value(
            json!({"schema":"climax.identity-attestation/1","id":random_id()?,"key_ref":hash(&self.signing.public_key()),
            "policy":policy.identity(),"actor":actor,"target":target,"offline_window_ms":window,
            "validity":{"issued_ms":time.now_ms,"not_before_ms":start,"expires_ms":expires}}),
            "identity-attestation",
        )?;
        let signed = sign_native(&self.signing, &record)?;
        self.issuance(target, expires, time)?;
        Ok(signed)
    }
}
