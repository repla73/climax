//! One bounded DB-owner thread. Separate bounded control lane keeps cancellation
//! and revocation independent of queued scheduling work. No async reactor SQL.
use crate::Coordinator;
use climax_host_channel::{
    transport::{AuthenticatedPeer, Channel},
    *,
};
use std::{
    sync::mpsc::{self, SyncSender, TrySendError},
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::oneshot,
};
type Reply = oneshot::Sender<Result<Option<Message>>>;
enum Command {
    Connect(AuthenticatedPeer, Box<Hello>, Reply),
    Input(String, String, Message, Option<Clock>, Reply),
    Poll(String, String, Option<Clock>, Reply),
    Disconnect(String, String, Reply),
    Schedule(serde_json::Value, Option<Clock>, Reply),
    Control(ControlRequest, Reply),
}
#[derive(Clone)]
pub struct Handle {
    work: SyncSender<Command>,
    control: SyncSender<Command>,
}
pub struct Worker {
    pub handle: Handle,
    join: JoinHandle<Coordinator>,
}
impl Worker {
    pub fn start(mut coordinator: Coordinator) -> Self {
        let (work_tx, work) = mpsc::sync_channel(MAX_QUEUE);
        let (control_tx, control) = mpsc::sync_channel(MAX_CONTROL);
        let join = thread::spawn(move || {
            loop {
                let command = match control.try_recv() {
                    Ok(c) => c,
                    Err(_) => match work.recv_timeout(Duration::from_millis(10)) {
                        Ok(c) => c,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => match control.try_recv() {
                            Ok(c) => c,
                            Err(_) => break,
                        },
                    },
                };
                match command {
                    Command::Connect(peer, hello, reply) => {
                        let _ = reply.send(
                            coordinator
                                .connect(&peer, *hello)
                                .map(|w| Some(Message::Welcome(w))),
                        );
                    }
                    Command::Input(host, session, message, clock, reply) => {
                        let result = match message {
                            Message::CursorAck(cursor) => coordinator
                                .confirm_cursor(&host, &session, cursor)
                                .map(|_| None),
                            Message::Inventory(inventory) => coordinator
                                .inventory(&host, &session, inventory, clock)
                                .map(|_| None),
                            Message::Evidence(signed) => coordinator
                                .evidence(&host, &session, signed)
                                .map(|cursor| Some(Message::CursorAck(cursor))),
                            Message::ControlAck(request) => coordinator
                                .control_ack(&host, &session, &request)
                                .map(|_| None),
                            _ => Err("unexpected_message"),
                        };
                        let _ = reply.send(result);
                    }
                    Command::Poll(host, session, clock, reply) => {
                        let result = coordinator.next_message(&host, &session, clock);
                        let _ = reply.send(result);
                    }
                    Command::Schedule(route, clock, reply) => {
                        let _ = reply.send(coordinator.schedule(route, clock).map(|_| None));
                    }
                    Command::Control(request, reply) => {
                        let _ = reply.send(coordinator.control(request).map(|_| None));
                    }
                    Command::Disconnect(host, session, reply) => {
                        let _ = reply.send(coordinator.partition(&host, &session).map(|_| None));
                    }
                }
            }
            coordinator
        });
        Self {
            handle: Handle {
                work: work_tx,
                control: control_tx,
            },
            join,
        }
    }
    /// All handle clones must be dropped first; no background service survives join.
    pub fn join(self) -> Result<Coordinator> {
        drop(self.handle);
        self.join.join().map_err(|_| "worker_failed")
    }
}
impl Handle {
    fn submit(&self, control: bool, command: Command) -> Result<()> {
        (if control { &self.control } else { &self.work })
            .try_send(command)
            .map_err(|e| match e {
                TrySendError::Full(_) => "backpressure",
                TrySendError::Disconnected(_) => "worker_failed",
            })
    }
    /// Protected local membership-authority input; never accepted as a host wire message.
    pub async fn schedule(&self, route: serde_json::Value, clock: Option<Clock>) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.submit(false, Command::Schedule(route, clock, tx))?;
        rx.await.map_err(|_| "worker_failed")??;
        Ok(())
    }
    pub async fn control(&self, request: ControlRequest) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.submit(true, Command::Control(request, tx))?;
        rx.await.map_err(|_| "worker_failed")??;
        Ok(())
    }
    pub async fn connect(&self, peer: AuthenticatedPeer, hello: Hello) -> Result<Welcome> {
        let (tx, rx) = oneshot::channel();
        self.submit(false, Command::Connect(peer, Box::new(hello), tx))?;
        match rx.await.map_err(|_| "worker_failed")?? {
            Some(Message::Welcome(w)) => Ok(w),
            _ => Err("protocol"),
        }
    }
    pub async fn input(
        &self,
        host: String,
        session: String,
        message: Message,
        clock: Option<Clock>,
    ) -> Result<Option<Message>> {
        let control = matches!(message, Message::ControlAck(_) | Message::CursorAck(_));
        let (tx, rx) = oneshot::channel();
        self.submit(control, Command::Input(host, session, message, clock, tx))?;
        rx.await.map_err(|_| "worker_failed")?
    }
    pub async fn poll(
        &self,
        host: String,
        session: String,
        clock: Option<Clock>,
    ) -> Result<Option<Message>> {
        let (tx, rx) = oneshot::channel();
        self.submit(true, Command::Poll(host, session, clock, tx))?;
        rx.await.map_err(|_| "worker_failed")?
    }
    pub async fn disconnect(&self, host: String, session: String) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.submit(true, Command::Disconnect(host, session, tx))?;
        rx.await.map_err(|_| "worker_failed")??;
        Ok(())
    }
}
/// An authenticated host session worker. Initial outstanding queries are emitted
/// before cursor readiness. Each bounded step handles one message, then gives
/// controls first opportunity; callers provide a fresh trusted clock per step.
pub struct HostWorker<S> {
    channel: Channel<S>,
    handle: Handle,
    host: String,
    session: String,
}
impl<S: AsyncRead + AsyncWrite + Unpin> HostWorker<S> {
    pub async fn establish(mut channel: Channel<S>, handle: Handle) -> Result<Self> {
        let Message::Hello(hello) = channel.receive().await? else {
            return Err("protocol");
        };
        let host = hello.host.id.clone();
        let welcome = handle.connect(channel.peer().clone(), *hello).await?;
        let session = welcome.session.clone();
        if let Err(e) = channel.send(&Message::Welcome(welcome.clone())).await {
            let _ = handle.disconnect(host, session).await;
            return Err(e);
        }
        for child in &welcome.outstanding {
            if let Err(e) = channel.send(&Message::Query(child.clone())).await {
                let _ = handle.disconnect(host, session).await;
                return Err(e);
            }
        }
        Ok(Self {
            channel,
            handle,
            host,
            session,
        })
    }
    pub async fn step(&mut self, clock: Option<Clock>) -> Result<()> {
        let result = self.step_inner(clock).await;
        if result.is_err() {
            let _ = self
                .handle
                .disconnect(self.host.clone(), self.session.clone())
                .await;
        }
        result
    }
    async fn step_inner(&mut self, clock: Option<Clock>) -> Result<()> {
        let message = self.channel.receive().await?;
        if let Some(reply) = self
            .handle
            .input(self.host.clone(), self.session.clone(), message, clock)
            .await?
        {
            self.channel.send(&reply).await?;
        }
        if let Some(next) = self
            .handle
            .poll(self.host.clone(), self.session.clone(), clock)
            .await?
        {
            self.channel.send(&next).await?;
        }
        Ok(())
    }
    /// Caller can drive this independently of incoming data, keeping controls
    /// responsive on idle or backpressured data streams. A blocked send has the
    /// fixed transport deadline and leaves durable uncertainty at the coordinator.
    pub async fn flush_outbound(&mut self, clock: Option<Clock>) -> Result<()> {
        if let Some(message) = self
            .handle
            .poll(self.host.clone(), self.session.clone(), clock)
            .await?
            && let Err(e) = self.channel.send(&message).await
        {
            let _ = self
                .handle
                .disconnect(self.host.clone(), self.session.clone())
                .await;
            return Err(e);
        }
        Ok(())
    }
    pub async fn close(self) -> Result<()> {
        self.handle.disconnect(self.host, self.session).await
    }
}
