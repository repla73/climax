use super::*;

pub(crate) struct Request {
    pub(super) peer: AuthenticatedPeer,
    pub(super) custody: SessionCustody,
    pub(super) operation: Operation,
    pub(super) progress: Arc<diagnostic::Progress>,
    pub(super) reply: oneshot::Sender<Result<Reply>>,
}
pub(super) struct Session {
    pub(super) progress: Arc<diagnostic::Progress>,
    pub(super) receiver: mpsc::Receiver<Request>,
    pub(super) custody: SessionCustody,
    pub(super) stop: Option<oneshot::Sender<()>>,
    pub(super) task: tokio::task::JoinHandle<Result<()>>,
}
async fn ask(channel: &mut Channel<tokio::net::UnixStream>, custody: &SessionCustody,
    mailbox: &mpsc::Sender<Request>, operation: Operation, progress: &Arc<diagnostic::Progress>) -> Result<Reply>
{
    progress.enter(match &operation {
        Operation::Publication { .. } => diagnostic::Stage::Publication,
        Operation::Resolve(_) => diagnostic::Stage::Resolve,
        Operation::Applied(_) => diagnostic::Stage::Applied,
        Operation::Probe(_) => diagnostic::Stage::Probe,
    });
    custody.check()?;
    if channel.protocol_version() >= 2 { channel.check_session_identity()?; }
    let (reply, receive) = oneshot::channel();
    mailbox.try_send(Request { peer: channel.peer().clone(), custody: custody.clone(), operation, reply, progress: progress.clone() })
        .map_err(|_| "backpressure")?;
    let result = tokio::time::timeout(OWNER_DEADLINE, receive).await
        .map_err(|_| "timeout")?.map_err(|_| "disconnected")??;
    custody.check()?;
    if channel.protocol_version() >= 2 { channel.check_session_identity()?; }
    Ok(result)
}
fn remains_online(message: &Message) -> bool {
    matches!(message, Message::Policy(publication)
        if publication.policy.as_ref().is_some_and(|policy| policy["installation"]["mode"] == "online"))
}
async fn apply(channel: &mut Channel<tokio::net::UnixStream>, custody: &SessionCustody,
    mailbox: &mpsc::Sender<Request>, message: Message, progress: &Arc<diagnostic::Progress>) -> Result<bool>
{
    progress.enter(diagnostic::Stage::Application);
    let online = remains_online(&message);
    custody.check()?;
    if channel.protocol_version() == 3 {
        channel.send_continuity(&climax_host_channel::continuity::Message::Application(message)).await?;
    } else if channel.protocol_version() == 2 {
        channel.send_idle(&idle::Message::Application(message)).await?;
    } else {
        channel.send_online(&message).await?;
    }
    custody.check()?;
    let ack = if channel.protocol_version() == 3 {
        use climax_host_channel::continuity::Message as V3;
        let mut resolved = false;
        loop {
            custody.check()?;
            match channel.receive_continuity().await? {
                V3::Application(Message::Applied(ack)) => break ack,
                V3::Resolve(query) if !resolved => {
                    progress.enter(diagnostic::Stage::Resolve);
                    require(query.deadline_ms <= channel.session_expiry_ms()?, "expired")?;
                    resolved = true; // At most one bounded batch per adoption.
                    let Reply::Resolved(answer) = ask(channel, custody, mailbox, Operation::Resolve(query), progress).await? else {
                        return Err("protocol");
                    };
                    channel.send_continuity(&V3::Resolved(answer)).await?;
                    // The owner answered; a later receive failure is not an owner Resolve rejection.
                    progress.enter(diagnostic::Stage::Application);
                },
                _ => return Err("protocol"),
            }
        }
    } else if channel.protocol_version() == 2 {
        match channel.receive_idle().await? {
            idle::Message::Application(Message::Applied(ack)) => ack,
            _ => return Err("protocol"),
        }
    } else {
        match channel.receive_online().await? {
            Message::Applied(ack) => ack,
            _ => return Err("protocol"),
        }
    };
    progress.enter(diagnostic::Stage::Applied);
    custody.check()?;
    require(matches!(ask(channel, custody, mailbox, Operation::Applied(ack.clone()), progress).await?, Reply::Acknowledged), "protocol")?;
    progress.enter(diagnostic::Stage::AppliedEcho);
    // The exact echo follows only the canonical owner's acknowledged commit.
    if channel.protocol_version() == 3 {
        channel.send_continuity(&climax_host_channel::continuity::Message::Application(Message::Applied(ack))).await?;
    } else if channel.protocol_version() == 2 {
        channel.send_idle(&idle::Message::Application(Message::Applied(ack))).await?;
    } else {
        channel.send_online(&Message::Applied(ack)).await?;
    }
    custody.check()?;
    Ok(online)
}
#[cfg(test)]
pub(super) async fn serve(stream: UnixStream, credentials: Credentials, fingerprint: &str,
    custody: SessionCustody, mailbox: mpsc::Sender<Request>) -> Result<()> {
    serve_observed(stream, credentials, fingerprint, custody, mailbox,
        Arc::new(diagnostic::Progress::new())).await
}
pub(super) async fn serve_observed(stream: UnixStream, credentials: Credentials, fingerprint: &str,
    custody: SessionCustody, mailbox: mpsc::Sender<Request>, progress: Arc<diagnostic::Progress>) -> Result<()>
{
    let stream = tokio::net::UnixStream::from_std(stream).map_err(|_| "transport")?;
    let mut channel = Channel::accept_host_versioned(stream, credentials, fingerprint).await?;
    custody.check()?;
    let protocol_version = channel.protocol_version();
    let credential_expiry_ms = if protocol_version >= 2 { Some(channel.session_expiry_ms()?) } else { None };
    let Reply::Application(initial) = ask(&mut channel, &custody, &mailbox,
        Operation::Publication { protocol_version, credential_expiry_ms }, &progress).await? else {
        return Err("protocol");
    };
    // Every connection starts with a full application, including reconnects
    // after lost Applied/echo. A saved head is never a resumption credential.
    let online = apply(&mut channel, &custody, &mailbox, initial, &progress).await?;
    if channel.protocol_version() == 1 || !online { return Ok(()); }
    loop {
        progress.enter(diagnostic::Stage::Probe);
        custody.check()?;
        let probe = if channel.protocol_version() == 3 {
            let climax_host_channel::continuity::Message::Probe(probe) = channel.receive_continuity().await? else { return Err("protocol"); };
            probe
        } else {
            let idle::Message::Probe(probe) = channel.receive_idle().await? else { return Err("protocol"); };
            probe
        };
        custody.check()?;
        match ask(&mut channel, &custody, &mailbox, Operation::Probe(probe), &progress).await? {
            Reply::Observed(observation) => {
                if channel.protocol_version() == 3 {
                    channel.send_continuity(&climax_host_channel::continuity::Message::Observed(observation)).await?;
                } else { channel.send_idle(&idle::Message::Observed(observation)).await?; }
                custody.check()?;
            }
            Reply::Application(message) => {
                // A changed-to-offline policy is fully applied and echoed, then
                // this v2 stream closes. Subsequent offline renewal remains v1.
                if !apply(&mut channel, &custody, &mailbox, message, &progress).await? { return Ok(()); }
            }
            Reply::Acknowledged | Reply::Resolved(_) => return Err("protocol"),
        }
    }
}
