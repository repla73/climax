//! Read-only current selection over pinned existing local IPC. No policy file,
//! caller-supplied snapshot, or stale fallback is an admission authority.
use crate::{Peer, Result, err, need};
use climax_contracts::canonical::raw_digest;
use climax_host_channel::snapshot::{SnapshotBuffer, check_snapshot_size};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    sync::Mutex,
    time::{Duration, Instant},
};
const LIMIT: usize = 262_144;

/// Lifecycle classification only; this does not relax any policy/peer check.
/// A clean request-boundary EOF is distinct from a truncated or timed-out frame.
#[derive(Debug)]
pub enum PolicyServeError {
    BoundaryEof(std::io::Error),
    Transport(std::io::Error),
    Peer(String),
    Rejected(String),
}
impl PolicyServeError {
    pub fn into_message(self) -> String {
        match self {
            Self::BoundaryEof(error) | Self::Transport(error) => err(error),
            Self::Peer(error) | Self::Rejected(error) => error,
        }
    }
}
impl From<&str> for PolicyServeError {
    fn from(error: &str) -> Self { Self::Rejected(error.into()) }
}
impl From<String> for PolicyServeError {
    fn from(error: String) -> Self { Self::Rejected(error) }
}
// Retain read_exact's original error and framing behavior while recording
// whether EOF occurred before any byte of a fresh request header was consumed.
struct PolicyHeaderRead<'a> {
    stream: &'a mut UnixStream,
    received: usize,
}
impl Read for PolicyHeaderRead<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let n = self.stream.read(bytes)?;
        self.received += n;
        Ok(n)
    }
}
fn write(stream: &mut UnixStream, v: &Value) -> Result<()> {
    write_classified(stream, v).map_err(PolicyServeError::into_message)
}
fn write_classified(stream: &mut UnixStream, v: &Value) -> std::result::Result<(), PolicyServeError> {
    let raw = climax_contracts::authorization::snapshot_bytes(v)?;
    check_snapshot_size(raw.len())?;
    let deadline = Instant::now() + Duration::from_secs(2);
    for chunk in raw.chunks(LIMIT) {
        stream
            .set_write_timeout(Some(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or("timeout")?,
            ))
            .map_err(err)?;
        stream
            .write_all(&(chunk.len() as u32).to_be_bytes())
            .map_err(PolicyServeError::Transport)?;
        stream.write_all(chunk).map_err(PolicyServeError::Transport)?;
    }
    stream.write_all(&0u32.to_be_bytes()).map_err(PolicyServeError::Transport)
}
fn read(stream: &mut UnixStream) -> Result<Value> {
    read_classified(stream).map_err(PolicyServeError::into_message)
}
fn read_classified(stream: &mut UnixStream) -> std::result::Result<Value, PolicyServeError> {
    let mut bytes = SnapshotBuffer::default();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        stream
            .set_read_timeout(Some(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or("timeout")?,
            ))
            .map_err(err)?;
        let mut size = [0; 4];
        {
            let mut header = PolicyHeaderRead { stream: &mut *stream, received: 0 };
            if let Err(error) = header.read_exact(&mut size) {
                if bytes.is_empty() && header.received == 0 && error.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Err(PolicyServeError::BoundaryEof(error));
                }
                return Err(PolicyServeError::Transport(error));
            }
        }
        let n = u32::from_be_bytes(size) as usize;
        need(n <= LIMIT, "bounds_exceeded")?;
        if n == 0 {
            break;
        }
        let chunk = match bytes.next_chunk(n) {
            Ok(chunk) => chunk,
            Err(error) => {
                // A rejected partial message cannot be resumed as a new one,
                // including by a PolicyReader retained across calls.
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Err(error.into());
            }
        };
        stream.read_exact(chunk).map_err(PolicyServeError::Transport)?;
    }
    Ok(climax_contracts::authorization::snapshot_read(bytes.as_slice())?)
}
fn configure(stream: &UnixStream) -> Result<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(err)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(err)
}
pub struct PolicyReader {
    stream: Mutex<UnixStream>,
    peer: Peer,
}
impl PolicyReader {
    pub fn new(stream: UnixStream, peer: Peer) -> Result<Self> {
        peer.verify_std(&stream)?;
        configure(&stream)?;
        Ok(Self {
            stream: Mutex::new(stream),
            peer,
        })
    }
}
impl climax_host_channel::online::CurrentPolicyReader for PolicyReader {
    fn selected(&self) -> climax_contracts::Result<Value> {
        (|| -> Result<Value> {
            let mut stream = self.stream.lock().map_err(|_| "unready")?;
            self.peer.verify_std(&stream)?;
            let mut random = [0; 32];
            std::fs::File::open("/dev/urandom")
                .map_err(err)?
                .read_exact(&mut random)
                .map_err(err)?;
            let request =
                json!({"schema":"climax.current-policy-read/1","nonce":raw_digest(&random)});
            write(&mut stream, &request)?;
            let reply = read(&mut stream)?;
            self.peer.verify_std(&stream)?;
            crate::keys(&reply, &["schema", "request", "selected"])?;
            need(
                reply["schema"] == "climax.current-policy-read-result/1"
                    && reply["request"] == request,
                "binding_mismatch",
            )?;
            Ok(reply["selected"].clone())
        })()
        .map_err(|_| "current_policy_unavailable")
    }
}
/// Invoke under the broker's existing serialization using its selected snapshot.
/// Caller owns the socket and pins the separately provisioned physical consumer.
pub fn serve_policy_once(
    stream: &mut UnixStream,
    peer: &Peer,
    selected: impl FnOnce() -> Result<Value>,
) -> Result<()> {
    serve_policy_once_classified(stream, peer, selected).map_err(PolicyServeError::into_message)
}
/// Same authenticated exchange, with failure provenance retained for managed
/// shutdown. Existing callers keep the original String-returning wrapper above.
pub fn serve_policy_once_classified(
    stream: &mut UnixStream,
    peer: &Peer,
    selected: impl FnOnce() -> Result<Value>,
) -> std::result::Result<(), PolicyServeError> {
    configure(stream)?;
    peer.verify_std(stream).map_err(PolicyServeError::Peer)?;
    let q = read_classified(stream)?;
    crate::keys(&q, &["schema", "nonce"])?;
    need(
        q["schema"] == "climax.current-policy-read/1",
        "unsupported_version",
    )?;
    climax_contracts::schema::validate(&q["nonce"], "digest")?;
    peer.verify_std(stream).map_err(PolicyServeError::Peer)?;
    let value = climax_host_channel::online::execution_policy_view(&selected()?);
    write_classified(
        stream,
        &json!({"schema":"climax.current-policy-read-result/1","request":q,"selected":value}),
    )
}


#[cfg(test)]
mod policy_serve_error_tests {
    use super::*;

    #[test]
    #[ignore = "requires socket-capable Linux qualification environment"]
    fn only_empty_first_header_is_clean_boundary_eof() {
        for bytes in [vec![], vec![0], vec![0, 0, 0, 2, b'x'], vec![0, 0, 0, 1, b'x']] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client.write_all(&bytes).unwrap();
            drop(client);
            let failure = read_classified(&mut server).unwrap_err();
            if bytes.is_empty() {
                assert!(matches!(&failure, PolicyServeError::BoundaryEof(error)
                    if error.kind() == std::io::ErrorKind::UnexpectedEof));
            } else {
                assert!(matches!(&failure, PolicyServeError::Transport(error)
                    if error.kind() == std::io::ErrorKind::UnexpectedEof));
            }
            // Preserve the original standard read_exact diagnostic verbatim.
            let mut empty = &[][..];
            let original = empty.read_exact(&mut [0]).unwrap_err().to_string();
            assert_eq!(failure.into_message(), original);
        }
    }

    #[test]
    fn typed_peer_and_rejected_errors_preserve_the_original_string() {
        for error in [PolicyServeError::Peer("peer_exited".into()), PolicyServeError::Rejected("peer_exited".into())] {
            assert_eq!(error.into_message(), "peer_exited");
        }
    }
}

#[cfg(test)]
mod snapshot_bound_tests {
    use super::*;
    use climax_host_channel::snapshot::MAX_SNAPSHOT_BYTES;

    fn current_peer() -> Peer {
        let pid = std::process::id();
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let ticks: u64 = stat.rsplit_once(')').unwrap().1.split_whitespace()
            .nth(19).unwrap().parse().unwrap();
        Peer::pin(&json!({"pid":pid, "uid":rustix::process::geteuid().as_raw(),
            "gid":rustix::process::getegid().as_raw(), "start_ticks":ticks})).unwrap()
    }

    #[test]
    #[ignore = "requires non-root socket-capable Linux qualification environment"]
    fn oversized_authenticated_request_closes_before_policy_lookup_or_body_read() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let peer = current_peer();
        let sender = std::thread::spawn(move || {
            configure(&client).unwrap();
            let chunk = vec![b'x'; LIMIT];
            for _ in 0..MAX_SNAPSHOT_BYTES / LIMIT {
                client.write_all(&(LIMIT as u32).to_be_bytes()).unwrap();
                client.write_all(&chunk).unwrap();
            }
            // The first over-budget header alone must reject: no payload or
            // terminator is sent, so waiting for either would instead time out.
            client.write_all(&1u32.to_be_bytes()).unwrap();
            client
        });
        let mut selected = json!({"unchanged":"selected policy"});
        let before = selected.clone();
        let mut calls = 0;
        let failure = serve_policy_once_classified(&mut server, &peer, || {
            calls += 1;
            selected = json!({"unexpected":"lookup invoked"});
            Ok(selected.clone())
        }).unwrap_err();
        assert!(matches!(failure, PolicyServeError::Rejected(ref text)
            if text == "snapshot_too_large"));
        assert_eq!(calls, 0);
        assert_eq!(selected, before);
        let mut client = sender.join().unwrap();
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        assert!(client.write_all(&[0]).is_err());
        assert!(matches!(read_classified(&mut server), Err(PolicyServeError::BoundaryEof(_))));
        assert_eq!(selected, before);
    }

    #[test]
    #[ignore = "requires socket-capable Linux qualification environment"]
    fn exact_snapshot_boundary_and_following_message_round_trip() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let value = Value::String("x".repeat(MAX_SNAPSHOT_BYTES - 2));
        assert_eq!(climax_contracts::authorization::snapshot_bytes(&value).unwrap().len(),
            MAX_SNAPSHOT_BYTES);
        let expected = value.clone();
        let sender = std::thread::spawn(move || {
            write_classified(&mut client, &value).unwrap();
            write_classified(&mut client, &json!({"next":true})).unwrap();
        });
        assert_eq!(read_classified(&mut server).unwrap(), expected);
        assert_eq!(read_classified(&mut server).unwrap(), json!({"next":true}));
        sender.join().unwrap();
    }

    #[test]
    #[ignore = "requires socket-capable Linux qualification environment"]
    fn oversized_local_send_writes_nothing_and_keeps_the_stream_usable() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let oversized = Value::String("x".repeat(MAX_SNAPSHOT_BYTES - 1));
        assert_eq!(climax_contracts::authorization::snapshot_bytes(&oversized).unwrap().len(),
            MAX_SNAPSHOT_BYTES + 1);
        assert!(matches!(write_classified(&mut client, &oversized),
            Err(PolicyServeError::Rejected(ref text)) if text == "snapshot_too_large"));
        server.set_nonblocking(true).unwrap();
        assert_eq!(server.read(&mut [0]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        server.set_nonblocking(false).unwrap();
        let sender = std::thread::spawn(move || {
            write_classified(&mut client, &json!({"next":true})).unwrap();
        });
        assert_eq!(read_classified(&mut server).unwrap(), json!({"next":true}));
        sender.join().unwrap();
    }
}
