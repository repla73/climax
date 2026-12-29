//! Synchronous canonical-owner operations shared by the production endpoint and
//! its regression tests. Transport and mailbox ownership remain in the adapter.
use super::{ControlAuthority, Time};
use climax_host_channel::{idle, online::Message, transport::AuthenticatedPeer, Result, Signed};

pub(super) enum Operation {
    Publication { protocol_version: u32, credential_expiry_ms: Option<u64> },
    Probe(idle::Probe),
    Applied(Signed),
    Resolve(climax_host_channel::continuity::Query),
}
pub(super) enum Reply {
    Application(Message),
    Observed(idle::Observation),
    Acknowledged,
    Resolved(Signed),
}
pub(super) fn publication(core: &mut ControlAuthority, peer: &AuthenticatedPeer, host: &str, time: Time) -> Result<Message> {
    let publication = core.host_publication(peer, host, time)?;
    if publication.policy.as_ref().is_some_and(|policy| policy["installation"]["mode"] == "bounded_offline") {
        let lease = core.issue_policy_lease(peer, host, time)?;
        Ok(Message::BoundedPolicy { publication, lease: lease.value().clone() })
    } else {
        Ok(Message::Policy(publication))
    }
}
pub(super) fn dispatch(core: &mut ControlAuthority, host: &str, peer: &AuthenticatedPeer, operation: Operation, time: Time) -> Result<Reply> {
    match operation {
        Operation::Publication { protocol_version, credential_expiry_ms } => {
            match (protocol_version, credential_expiry_ms) {
                (1, None) => {},
                (2 | 3, Some(expiry)) => core.register_idle_credential_expiry(peer, host, expiry, time)?,
                _ => return Err("unsupported_version"),
            }
            publication(core, peer, host, time).map(Reply::Application)
        }
        Operation::Probe(probe) => {
            probe.validate()?;
            match core.host_idle_head(peer, host, time)? {
                Some(head) if head == probe.head =>
                    idle::Observation::new(&probe, &head, peer.binding()).map(Reply::Observed),
                // None includes an unchanged policy with an outstanding evidence
                // peak. Never optimize that mandatory application into Observed.
                _ => publication(core, peer, host, time).map(Reply::Application),
            }
        }
        Operation::Resolve(query) => core.resolve_retained_sessions(peer, host, &query, time).map(Reply::Resolved),
        Operation::Applied(ack) => {
            // Revalidate the enrolled fingerprint after the network wait, in
            // addition to acknowledge's exact evidence-key and policy binding.
            core.validate_host_peer(peer, host)?;
            core.acknowledge(host, &ack, time)?;
            Ok(Reply::Acknowledged)
        }
    }
}
