//! Globally bounded one-frame transports. No future owns canonical state.
use super::*;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::{mpsc, oneshot}, task::JoinSet};

pub(super) const CAPACITY: usize = 4;
const FRAME_DEADLINE: Duration = Duration::from_secs(5);

pub(super) struct Bytes(pub(super) Vec<u8>);
impl Drop for Bytes { fn drop(&mut self) { self.0.fill(0); } }

pub(super) struct Request {
    pub(super) socket: Arc<OwnedSocket>,
    pub(super) peer: UnixStream,
    pub(super) route: Option<ApplicationListener>,
    pub(super) bytes: Bytes,
    pub(super) reply: oneshot::Sender<Result<Bytes>>,
}

async fn read_frame(stream: &mut tokio::net::UnixStream) -> Result<Bytes> {
    // The original bounded frame size, with one five-second whole-frame
    // deadline (legacy SO_RCVTIMEO restarted after each partial read). The
    // future persists across owner maintenance wakes; partial data is never
    // retried as a fresh frame and no core borrow spans any I/O.
    tokio::time::timeout(FRAME_DEADLINE, async {
        let mut length = [0; 4];
        stream.read_exact(&mut length).await.map_err(|_| "transport")?;
        let size = u32::from_be_bytes(length) as usize;
        require(size > 0 && size <= MAX_FRAME, "backpressure")?;
        let mut bytes = Bytes(vec![0; size]);
        stream.read_exact(&mut bytes.0).await.map_err(|_| "transport")?;
        Ok(bytes)
    }).await.map_err(|_| "transport")?
}

async fn serve(stream: tokio::net::UnixStream, socket: Arc<OwnedSocket>,
    route: Option<ApplicationListener>, mailbox: mpsc::Sender<Request>) -> Result<()>
{
    let stream = stream.into_std().map_err(|_| "transport")?;
    let expected = route.as_ref().map_or(rustix::process::getuid().as_raw(), |r| r.uid);
    endpoint_peer(&socket, &stream, expected)?;
    let peer = stream.try_clone().map_err(|_| "transport")?;
    let mut stream = tokio::net::UnixStream::from_std(stream).map_err(|_| "transport")?;
    let bytes = read_frame(&mut stream).await?;
    let (reply, receive) = oneshot::channel();
    mailbox.try_send(Request { socket: socket.clone(), peer, route, bytes, reply })
        .map_err(|_| "backpressure")?;
    let bytes = tokio::time::timeout(FRAME_DEADLINE, receive).await
        .map_err(|_| "transport")?.map_err(|_| "transport")??;
    tokio::time::timeout(FRAME_DEADLINE, async {
        stream.write_all(&(bytes.0.len() as u32).to_be_bytes()).await.map_err(|_| "transport")?;
        stream.write_all(&bytes.0).await.map_err(|_| "transport")
    }).await.map_err(|_| "transport")??;
    let stream = stream.into_std().map_err(|_| "transport")?;
    endpoint_peer(&socket, &stream, expected)
}

pub(super) struct Transports {
    pub(super) tasks: JoinSet<Result<()>>,
    sender: mpsc::Sender<Request>,
    pub(super) receiver: mpsc::Receiver<Request>,
}
impl Transports {
    pub(super) fn new() -> Self {
        let (sender, receiver) = mpsc::channel(CAPACITY);
        Self { tasks: JoinSet::new(), sender, receiver }
    }
    pub(super) fn available(&self) -> bool { self.tasks.len() < CAPACITY }
    pub(super) fn active(&self) -> bool { !self.tasks.is_empty() }
    pub(super) fn start(&mut self, accepted: Accepted) {
        debug_assert!(self.available());
        self.tasks.spawn(serve(accepted.stream, accepted.socket, accepted.route, self.sender.clone()));
    }
    pub(super) async fn stop(&mut self) {
        self.receiver.close();
        self.tasks.shutdown().await;
        while self.receiver.try_recv().is_ok() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_frame_survives_other_owner_wakes_and_is_not_restarted() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
            let task = tokio::spawn(async move { read_frame(&mut server).await });
            client.write_all(&[0, 0]).await.unwrap();
            for _ in 0..8 { tokio::task::yield_now().await; assert!(!task.is_finished()); }
            client.write_all(&[0, 3, b'a']).await.unwrap();
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
            client.write_all(b"bc").await.unwrap();
            assert_eq!(task.await.unwrap().unwrap().0.as_slice(), b"abc");
        });
    }
    #[test]
    fn slow_trickle_cannot_restart_the_absolute_length_and_body_deadline() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
            let task = tokio::spawn(async move { read_frame(&mut server).await });
            client.write_all(&[0, 0]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(!task.is_finished());
            client.write_all(&[0, 3, b'a']).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(!task.is_finished());
            client.write_all(b"b").await.unwrap();
            // The last byte is withheld. A per-read timer would now wait five
            // more seconds; the single length+body timer has only one left.
            let result = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
            assert!(matches!(result, Err("transport")));
        });
    }
    #[test]
    fn incomplete_frame_shutdown_drops_transport_without_waiting_for_read_deadline() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
            let mut tasks = JoinSet::new();
            tasks.spawn(async move { read_frame(&mut server).await });
            client.write_all(&[0, 0]).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), tasks.shutdown()).await.unwrap();
            assert!(tasks.is_empty());
        });
    }
    #[test]
    fn mailbox_is_globally_bounded() {
        let (sender, mut receiver) = mpsc::channel(CAPACITY);
        for n in 0..CAPACITY { sender.try_send(n).unwrap(); }
        assert!(sender.try_send(CAPACITY).is_err());
        for n in 0..CAPACITY { assert_eq!(receiver.try_recv().unwrap(), n); }
    }
}
