//! Shared wire exchange for the production v2 background owner and its durable
//! cross-owner regression. Custody, clock and native application remain with
//! the caller; this helper neither supplies authority nor owns another store.
use climax_contracts::native as n;
use climax_host_channel::{
    Signed,
    idle::{Message as IdleMessage, PolicyHead, Probe},
    online::{Message, Publication},
    transport::{AuthenticatedPeer, Channel},
};
use tokio::io::{AsyncRead, AsyncWrite};

type Result<T> = std::result::Result<T, String>;

pub enum Delivery {
    Applied(Publication),
    Observed,
}

pub async fn exchange_with_resolution<S: AsyncRead + AsyncWrite + Unpin>(
    channel: &mut Channel<S>,
    head: &mut Option<PolicyHead>,
    mut checkpoint: impl FnMut(&mut Channel<S>) -> Result<()>,
    prepare: impl FnOnce(&Publication, &AuthenticatedPeer) -> Result<Option<climax_host_channel::continuity::Query>>,
    apply: impl FnOnce(&Publication, Option<&n::Record>, &AuthenticatedPeer,
        Option<(&climax_host_channel::continuity::Query, &Signed)>) -> Result<Signed>,
) -> Result<(Delivery, bool)> {
    use climax_host_channel::continuity::Message as V3;
    checkpoint(channel)?;
    let probe = match head.as_ref() {
        Some(head) => {
            let probe = Probe::new(head.clone())?;
            if channel.protocol_version() == 3 { channel.send_continuity(&V3::Probe(probe.clone())).await?; }
            else { channel.send_idle(&IdleMessage::Probe(probe.clone())).await?; }
            Some(probe)
        },
        None => None,
    };
    let message = if channel.protocol_version() == 3 {
        match channel.receive_continuity().await? {
            V3::Application(message) => IdleMessage::Application(message),
            V3::Observed(observation) => IdleMessage::Observed(observation),
            _ => return Err("protocol".into()),
        }
    } else { channel.receive_idle().await? };
    checkpoint(channel)?;
    if let IdleMessage::Observed(observed) = &message {
        let probe = probe.as_ref().ok_or("protocol")?;
        observed.verify(probe, channel.peer().binding())?;
        return Ok((Delivery::Observed, false));
    }
    let (publication, lease) = match message {
        IdleMessage::Application(Message::Policy(publication)) => (publication, None),
        IdleMessage::Application(Message::BoundedPolicy { publication, lease }) =>
            (publication, Some(n::Record::from_value(lease, "signed-evidence")?)),
        _ => return Err("protocol".into()),
    };
    // Resolve in the asynchronous exchange, never inside the synchronous apply.
    // Both callbacks release their owner borrows before every await.
    let resolution = if channel.protocol_version() == 3 {
        if let Some(mut query) = prepare(&publication, channel.peer())? {
            query.deadline_ms = query.deadline_ms.min(channel.session_expiry_ms()?);
            let answer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                channel.send_continuity(&V3::Resolve(query.clone())).await?;
                let V3::Resolved(answer) = channel.receive_continuity().await? else { return Err("protocol"); };
                Ok::<_, &'static str>(answer)
            }).await.map_err(|_| "timeout")??;
            Some((query,answer))
        } else { None }
    } else { None };
    checkpoint(channel)?;
    let ack = apply(&publication, lease.as_ref(), channel.peer(), resolution.as_ref().map(|(q,a)|(q,a)))?;
    let echo = if channel.protocol_version() == 3 {
        channel.send_continuity(&V3::Application(Message::Applied(ack.clone()))).await?;
        let V3::Application(echo) = channel.receive_continuity().await? else { return Err("protocol".into()); };
        echo
    } else {
        channel.send_idle(&IdleMessage::Application(Message::Applied(ack.clone()))).await?;
        let IdleMessage::Application(echo) = channel.receive_idle().await? else { return Err("protocol".into()); };
        echo
    };
    if echo != Message::Applied(ack) { return Err("acknowledgement_mismatch".into()); }
    checkpoint(channel)?;
    *head = Some(PolicyHead::from_publication(&publication)?);
    let close = lease.is_some() || publication.policy.as_ref().is_none_or(|p|
        p["installation"]["mode"] != "online" || p["installation"]["maintenance"] != false);
    Ok((Delivery::Applied(publication), close))
}
