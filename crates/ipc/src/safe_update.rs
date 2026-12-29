//! Transient admission fence on the existing, inherited launcher pipes.
//!
//! The owner calls `request` from its serialized request loop, with its real
//! quiescence predicate. No inventory, process count or pipe EOF is a proof.
//! There is no timer which can reopen admission after a stop was dispatched.
use crate::{Pipe, Result, decode, keys, need, text};
use serde_json::{Value, json};
use tokio::{sync::mpsc, task::JoinHandle};

pub const CONTROL: &str = "climax.safe-update-control/1";
pub const REPLY: &str = "climax.safe-update-reply/1";

#[derive(Default)]
pub struct Fence {
    token: Option<String>,
    stopping: bool,
}

impl Fence {
    pub fn require_admission(&self) -> Result<()> {
        need(self.token.is_none(), "update_admission_fenced")
    }

    /// A lost pre-stop response cannot strand admission. A committed stop can
    /// only recover forward; even a failed checkpoint must not thaw its peer.
    pub fn abandon_uncommitted(&mut self) {
        if !self.stopping { self.token = None; }
    }

    pub fn request(&mut self, domain: &str, raw: &[u8], quiescent: bool) -> Result<Value> {
        need(raw.len() <= 4096, "update_control_bounds")?;
        let q = decode(raw)?;
        keys(&q, &["schema", "action", "token"])?;
        need(q["schema"] == CONTROL, "update_control_schema")?;
        let action = text(&q["action"])?;
        need(["fence", "release", "stop", "status"].contains(&action), "update_control_action")?;
        climax_contracts::schema::validate(&q["token"], "digest")?;
        let token = text(&q["token"])?;
        let own = self.token.as_deref() == Some(token);
        let foreign = self.token.is_some() && !own;
        let status = if foreign {
            "conflict"
        } else {
            match action {
                "fence" if self.stopping => "stopping",
                "fence" if own => "fenced",
                "fence" if !quiescent => "busy",
                "fence" => { self.token = Some(token.into()); "fenced" },
                "release" if self.stopping => "conflict",
                "release" => { self.token = None; "released" },
                "stop" if !own => "conflict",
                "stop" if !quiescent => "busy",
                "stop" => { self.stopping = true; "stopping" },
                "status" if self.stopping => "stopping",
                "status" if own => "fenced",
                "status" => "released",
                _ => unreachable!(),
            }
        };
        Ok(json!({"schema":REPLY,"domain":domain,"action":action,"token":token,
            "status":status,"fenced":self.token.is_some(),"quiescent":quiescent}))
    }
}

/// Keep reads out of the owner's select cancellation boundary. The bounded
/// channel retains one complete frame; a fragmented frame cannot corrupt the
/// next one when a physical tick or request wins the select.
pub struct Reader {
    receive: mpsc::Receiver<Result<Vec<u8>>>,
    task: JoinHandle<()>,
}
impl Reader {
    pub fn new(input: Pipe) -> Self {
        let (send, receive) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            loop {
                let frame = input.read().await;
                let failed = frame.is_err();
                if send.send(frame).await.is_err() || failed { break; }
            }
        });
        Self { receive, task }
    }
    pub async fn receive(&mut self) -> Option<Result<Vec<u8>>> { self.receive.recv().await }
}
impl Drop for Reader {
    fn drop(&mut self) { self.task.abort(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use climax_contracts::canonical::canonical;
    fn command(action: &str, token: &str) -> Vec<u8> {
        canonical(&json!({"schema":CONTROL,"action":action,"token":token})).unwrap()
    }
    #[tokio::test(flavor = "current_thread")]
    async fn safe_update_fragmented_pipe_reader_survives_receive_cancellation() {
        use std::process::{Command, Stdio};
        let first = command("fence", &"a".repeat(64));
        let second = command("release", &"a".repeat(64));
        let framed = |raw: &[u8]| {
            let mut bytes = (raw.len() as u32).to_be_bytes().to_vec(); bytes.extend(raw); bytes
        };
        let octal = |bytes: &[u8]| bytes.iter().map(|b| format!("\\{b:03o}")).collect::<String>();
        let one = framed(&first); let two = framed(&second);
        let script = format!("printf '{}'; sleep 0.03; printf '{}'; printf '{}'", octal(&one[..7]), octal(&one[7..]), octal(&two));
        let mut child = Command::new("/bin/sh").arg("-c").arg(script).stdout(Stdio::piped()).spawn().unwrap();
        let mut reader = Reader::new(Pipe::new(child.stdout.take().unwrap()).unwrap());
        assert!(tokio::time::timeout(std::time::Duration::from_millis(5), reader.receive()).await.is_err());
        assert_eq!(reader.receive().await.unwrap().unwrap(), first);
        assert_eq!(reader.receive().await.unwrap().unwrap(), second);
        assert_eq!(reader.receive().await.unwrap().unwrap_err(), "ipc_eof");
        assert!(child.wait().unwrap().success());
    }
    #[test]
    fn busy_preserves_active_work_and_has_no_fence_side_effect() {
        let mut gate = Fence::default();
        let q = command("fence", &"a".repeat(64));
        let answer = gate.request("supervisor", &q, false).unwrap();
        assert_eq!(answer["status"], "busy");
        assert_eq!(answer["fenced"], false);
        gate.require_admission().unwrap();
        assert_eq!(gate.request("supervisor", &q, true).unwrap()["status"], "fenced");
        assert_eq!(gate.require_admission().unwrap_err(), "update_admission_fenced");
    }
    #[test]
    fn exact_token_retries_release_and_stop_are_monotonic() {
        let mut gate = Fence::default();
        let token = "a".repeat(64);
        for _ in 0..2 { assert_eq!(gate.request("broker", &command("fence", &token), true).unwrap()["status"], "fenced"); }
        for action in ["fence", "release", "stop", "status"] {
            assert_eq!(gate.request("broker", &command(action, &"b".repeat(64)), true).unwrap()["status"], "conflict");
            assert!(gate.require_admission().is_err());
        }
        assert_eq!(gate.request("broker", &command("stop", &token), false).unwrap()["status"], "busy");
        assert_eq!(gate.request("broker", &command("release", &token), false).unwrap()["status"], "released");
        gate.require_admission().unwrap();
        gate.request("broker", &command("fence", &token), true).unwrap();
        gate.request("broker", &command("stop", &token), true).unwrap();
        gate.abandon_uncommitted();
        assert!(gate.require_admission().is_err());
        assert_eq!(gate.request("broker", &command("release", &token), true).unwrap()["status"], "conflict");
        assert_eq!(gate.request("broker", &command("stop", &token), true).unwrap()["status"], "stopping");
    }
    #[test]
    fn malformed_control_never_changes_admission() {
        let mut gate = Fence::default();
        for q in [json!({}), json!({"schema":CONTROL,"action":"stop","token":"short"}),
            json!({"schema":CONTROL,"action":"cancel","token":"a".repeat(64)}),
            json!({"schema":CONTROL,"action":"fence","token":"a".repeat(64),"quiescent":true})] {
            assert!(gate.request("broker", &canonical(&q).unwrap(), true).is_err());
            gate.require_admission().unwrap();
        }
    }
    #[test]
    fn serialized_race_has_only_busy_or_fenced_outcome() {
        // The production owner holds this same exclusive mutable state across
        // admission and physical dispatch; no await separates fence from proof.
        use std::sync::{Arc, Barrier, Mutex};
        for _ in 0..128 {
            let state = Arc::new(Mutex::new((Fence::default(), false)));
            let barrier = Arc::new(Barrier::new(3));
            let a = state.clone(); let start = barrier.clone();
            let admission = std::thread::spawn(move || {
                start.wait(); let mut state = a.lock().unwrap();
                if state.0.require_admission().is_ok() { state.1 = true; true } else { false }
            });
            let f = state.clone(); let start = barrier.clone();
            let fence = std::thread::spawn(move || {
                start.wait(); let mut state = f.lock().unwrap(); let quiet = !state.1;
                state.0.request("supervisor", &command("fence", &"a".repeat(64)), quiet).unwrap()
            });
            barrier.wait();
            let admitted = admission.join().unwrap(); let reply = fence.join().unwrap();
            assert_eq!(reply["status"], if admitted { "busy" } else { "fenced" });
        }
    }
}
