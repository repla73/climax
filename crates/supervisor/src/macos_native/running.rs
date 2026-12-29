use crate::{Result, err, need};
use serde_json::Value;
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Child,
    sync::mpsc,
    task::JoinHandle,
};

const CHUNK: usize = 8192;
const CHANNEL_CAPACITY: usize = 8;

pub struct StreamEvent {
    pub stream: usize,
    pub bytes: Vec<u8>,
    pub eof: bool,
    pub failed: bool,
}

async fn reader(mut input: impl AsyncRead + Unpin, stream: usize, tx: mpsc::Sender<StreamEvent>) {
    let mut buf = [0u8; CHUNK];
    loop {
        match input.read(&mut buf).await {
            Ok(0) => {
                let _ = tx
                    .send(StreamEvent {
                        stream,
                        bytes: vec![],
                        eof: true,
                        failed: false,
                    })
                    .await;
                break;
            }
            Ok(n) => {
                if tx
                    .send(StreamEvent {
                        stream,
                        bytes: buf[..n].to_vec(),
                        eof: false,
                        failed: false,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(_) => {
                let _ = tx
                    .send(StreamEvent {
                        stream,
                        bytes: vec![],
                        eof: true,
                        failed: true,
                    })
                    .await;
                break;
            }
        }
    }
}

#[allow(unsafe_code)]
fn verify_process_group(pid: i32) -> Result<()> {
    need(
        unsafe { libc::getpgid(pid) } == pid,
        "native_process_group_mismatch",
    )
}

#[allow(unsafe_code)]
fn signal_group(pid: i32, signal: i32) -> Result<()> {
    if unsafe { libc::kill(-pid, signal) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err(error))
    }
}

#[derive(Default)]
struct WatchState {
    exit: Option<&'static str>,
    exit_code: Option<i32>,
    fork_seen: bool,
}

/// The direct child remains unreaped while this kqueue watch anchors its PID and
/// process-group identity. NOTE_FORK is conservative: any observed fork prevents
/// M11 from claiming cleanup proof because Darwin has no pidfd/subreaper analogue.
struct ProcessWatch {
    fd: OwnedFd,
    state: Mutex<WatchState>,
}

impl ProcessWatch {
    #[allow(unsafe_code)]
    fn new(pid: i32) -> Result<Self> {
        let raw = unsafe { libc::kqueue() };
        if raw < 0 {
            return Err(err(std::io::Error::last_os_error()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let change = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE,
            fflags: libc::NOTE_EXIT | libc::NOTE_EXITSTATUS | libc::NOTE_FORK,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        if unsafe {
            libc::kevent(
                fd.as_raw_fd(),
                &change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(err(std::io::Error::last_os_error()));
        }
        Ok(Self {
            fd,
            state: Mutex::new(WatchState::default()),
        })
    }

    #[allow(unsafe_code)]
    fn observe(&self) -> Result<(Option<&'static str>, bool)> {
        let mut state = self.state.lock().map_err(err)?;
        if state.exit.is_some() {
            return Ok((state.exit, state.fork_seen));
        }
        let mut event = libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let count = unsafe {
            libc::kevent(
                self.fd.as_raw_fd(),
                std::ptr::null(),
                0,
                &mut event,
                1,
                &timeout,
            )
        };
        if count < 0 {
            return Err(err(std::io::Error::last_os_error()));
        }
        if count == 0 {
            return Ok((None, state.fork_seen));
        }
        if event.flags & libc::EV_ERROR != 0 {
            return Err(err(std::io::Error::from_raw_os_error(event.data as i32)));
        }
        state.fork_seen |= event.fflags & libc::NOTE_FORK != 0;
        if event.fflags & libc::NOTE_EXIT != 0 {
            let status = event.data as libc::c_int;
            state.exit_code=if libc::WIFEXITED(status){Some(libc::WEXITSTATUS(status))}else{None};
            state.exit = Some(if libc::WIFEXITED(status) {
                if libc::WEXITSTATUS(status) == 0 {
                    "zero"
                } else {
                    "nonzero"
                }
            } else if libc::WIFSIGNALED(status) {
                "signal"
            } else {
                return Err("native_exit_status_invalid".into());
            });
        }
        Ok((state.exit, state.fork_seen))
    }
}

pub struct Running {
    child: Child,
    pid: i32,
    watch: ProcessWatch,
    pub identity: Value,
    pub rx: mpsc::Receiver<StreamEvent>,
    readers: Vec<JoinHandle<()>>,
    stdin_writer: Option<JoinHandle<()>>,
    stop: Option<Instant>,
    reaped: bool,
}

impl Running {
    pub(super) fn new(mut child: Child, pid: i32, identity: Value, stdin: Vec<u8>) -> Result<Self> {
        verify_process_group(pid)?;
        let watch = match ProcessWatch::new(pid) {
            Ok(watch) => watch,
            Err(error) => {
                let _ = signal_group(pid, libc::SIGKILL);
                let _ = child.start_kill();
                return Err(error);
            }
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let stdout = tokio::spawn(reader(
            child.stdout.take().ok_or("native_pipe_missing")?,
            0,
            tx.clone(),
        ));
        let stderr = tokio::spawn(reader(
            child.stderr.take().ok_or("native_pipe_missing")?,
            1,
            tx,
        ));
        let stdin_writer = if stdin.is_empty() {
            None
        } else {
            let mut pipe = child.stdin.take().ok_or("native_pipe_missing")?;
            Some(tokio::spawn(async move {
                let _ = pipe.write_all(&stdin).await;
                let _ = pipe.shutdown().await;
            }))
        };
        Ok(Self {
            child,
            pid,
            watch,
            identity,
            rx,
            readers: vec![stdout, stderr],
            stdin_writer,
            stop: None,
            reaped: false,
        })
    }

    pub fn exit(&self) -> Result<Option<&'static str>> {
        Ok(self.watch.observe()?.0)
    }

    pub fn exit_code(&self) -> Result<Option<i32>> {
        self.watch.observe()?;
        Ok(self.watch.state.lock().map_err(|_|"native_watch_poisoned")?.exit_code)
    }
    pub fn residue_present(&self) -> Result<bool> {
        let (exit, fork_seen) = self.watch.observe()?;
        Ok(exit.is_none() || fork_seen)
    }

    pub fn stop(&mut self) -> Result<()> {
        if self.stop.is_none() {
            signal_group(self.pid, libc::SIGTERM)?;
            self.stop = Some(Instant::now());
        }
        Ok(())
    }

    pub fn cleanup(&mut self) -> Result<bool> {
        let Some(stopped) = self.stop else {
            return Ok(false);
        };
        signal_group(
            self.pid,
            if stopped.elapsed() >= Duration::from_millis(100) {
                libc::SIGKILL
            } else {
                libc::SIGTERM
            },
        )?;
        let (exit, fork_seen) = self.watch.observe()?;
        Ok(exit.is_some() && !fork_seen)
    }

    pub async fn emergency_cleanup(&mut self) -> Result<()> {
        if self.reaped {
            return Ok(());
        }
        self.stop()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut eof = [false; 2];
        while Instant::now() < deadline {
            while let Ok(message) = self.rx.try_recv() {
                eof[message.stream] |= message.eof;
            }
            if self.cleanup()? && self.exit()?.is_some() {
                if eof == [true, true] || self.readers.iter().all(JoinHandle::is_finished) {
                    return self.finish().await;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        Err("outcome_unknown".into())
    }

    pub async fn finish(&mut self) -> Result<()> {
        let (observed, fork_seen) = self.watch.observe()?;
        need(observed.is_some() && !fork_seen, "outcome_unknown")?;
        let status = self.child.wait().await.map_err(err)?;
        let waited = if status.success() {
            "zero"
        } else if status.code().is_some() {
            "nonzero"
        } else {
            "signal"
        };
        need(observed == Some(waited), "native_exit_status_mismatch")?;
        self.reaped = true;
        if let Some(task) = self.stdin_writer.take() {
            task.await.map_err(err)?;
        }
        for task in self.readers.drain(..) {
            task.await.map_err(err)?;
        }
        Ok(())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = signal_group(self.pid, libc::SIGKILL);
            let _ = self.child.start_kill();
        }
        if let Some(task) = &self.stdin_writer {
            task.abort();
        }
        for task in &self.readers {
            task.abort();
        }
    }
}
