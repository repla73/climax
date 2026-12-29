//! SIGTERM wakes the shared Authority owner loop. It does not interrupt an
//! existing serialized commit or install handlers for initialization/recovery.
use climax_host_channel::Result;
use std::task::{Context, Poll, Waker};
use tokio::signal::unix::{Signal, SignalKind};

pub(super) struct Shutdown {
    terminate: Signal,
    stopping: bool,
}
impl Shutdown {
    /// Called only from the continuously driven serving runtime.
    pub(super) fn install() -> Result<Self> {
        Ok(Self { terminate: tokio::signal::unix::signal(SignalKind::terminate())
            .map_err(|_| "shutdown_signal")?, stopping: false })
    }
    pub(super) fn requested(&mut self) -> Result<bool> {
        if !self.stopping {
            match self.terminate.poll_recv(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(Some(())) => self.stopping = true,
                Poll::Ready(None) => return Err("shutdown_signal"),
                Poll::Pending => {},
            }
        }
        Ok(self.stopping)
    }
    pub(super) async fn wait(&mut self) -> Result<()> {
        if !self.stopping {
            self.terminate.recv().await.ok_or("shutdown_signal")?;
            self.stopping = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        os::unix::process::ExitStatusExt,
        path::PathBuf,
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    struct Marker(PathBuf);
    impl Drop for Marker {
        fn drop(&mut self) {
            fs::write(&self.0, b"normal drop").unwrap();
        }
    }
    #[test]
    fn process_child() {
        let Some(marker) = std::env::var_os("CLIMAX_AUTHORITY_SHUTDOWN_MARKER") else {
            return;
        };
        let _marker = Marker(PathBuf::from(marker));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let mut shutdown = if std::env::var_os("CLIMAX_AUTHORITY_DEFAULT_SIGTERM").is_none() {
                Some(Shutdown::install().unwrap())
            } else { None };
            let _socket = std::env::var_os("CLIMAX_AUTHORITY_SHUTDOWN_SOCKET").map(|path| {
                climax_ipc::owned_socket::OwnedSocket::bind(std::path::Path::new(&path), 0o600).unwrap()
            });
            std::io::stderr().write_all(b"ready\n").unwrap();
            if let Some(shutdown) = &mut shutdown {
                shutdown.wait().await.unwrap();
                assert!(shutdown.requested().unwrap());
            } else { std::future::pending::<()>().await; }
        });
    }
    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn start(marker: &std::path::Path, default: bool, socket: Option<&std::path::Path>) -> Process {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "authority_shutdown::tests::process_child",
                "--nocapture",
            ])
            .env("CLIMAX_AUTHORITY_SHUTDOWN_MARKER", marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if default {
            command.env("CLIMAX_AUTHORITY_DEFAULT_SIGTERM", "1");
        }
        if let Some(socket) = socket {
            command.env("CLIMAX_AUTHORITY_SHUTDOWN_SOCKET", socket);
        }
        let mut child = Process(command.spawn().unwrap());
        let mut ready = String::new();
        BufReader::new(child.0.stderr.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        child
    }
    fn terminate(child: &mut Process, signal: rustix::process::Signal) -> std::process::ExitStatus {
        rustix::process::kill_process(
            rustix::process::Pid::from_raw(child.0.id() as i32).unwrap(),
            signal,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "signal exit must be bounded");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn sigterm_returns_normally_while_default_sigterm_and_sigkill_do_not_drop() {
        for (default, signal) in [
            (false, rustix::process::Signal::TERM),
            (true, rustix::process::Signal::TERM),
            (false, rustix::process::Signal::KILL),
        ] {
            let marker = std::env::temp_dir().join(format!(
                "climax-authority-signal-{}-{default}-{}",
                std::process::id(),
                signal.as_raw()
            ));
            assert!(!marker.exists());
            let mut child = start(&marker, default, None);
            let status = terminate(&mut child, signal);
            if !default && signal == rustix::process::Signal::TERM {
                assert!(status.success());
                assert_eq!(fs::read(&marker).unwrap(), b"normal drop");
                fs::remove_file(marker).unwrap();
            } else {
                assert_eq!(status.signal(), Some(signal.as_raw()));
                assert!(!marker.exists());
            }
        }
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn sigterm_cleans_socket_and_sigkill_reconciles_exact_crash_receipt() {
        use std::os::unix::fs::PermissionsExt;
        let base = PathBuf::from(
            std::env::var_os("CLIMAX_TEST_ROOT").expect("qualified protected Linux filesystem"),
        );
        let root = base.join(format!("authority-socket-stop-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("native.sock");
        let marker = root.join("dropped");
        for signal in [rustix::process::Signal::TERM, rustix::process::Signal::KILL] {
            let mut child = start(&marker, false, Some(&socket));
            let status = terminate(&mut child, signal);
            if signal == rustix::process::Signal::TERM {
                assert!(status.success());
                assert!(!socket.exists());
                fs::remove_file(&marker).unwrap();
            } else {
                assert_eq!(status.signal(), Some(signal.as_raw()));
                assert!(socket.exists());
                assert!(!marker.exists());
            }
            drop(climax_ipc::owned_socket::OwnedSocket::bind(&socket, 0o600).unwrap());
            assert!(!socket.exists());
        }
        fs::remove_dir(&root).unwrap();
    }
}
