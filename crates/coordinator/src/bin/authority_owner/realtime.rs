//! Absolute wall-clock expiry wakeups, including discontinuous clock changes.
//! A wake is never authority: the owner resamples protected now and checks the
//! canonical expiry before committing the original idle-clock transition.
use super::*;
use rustix::time::{Itimerspec, Timespec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags};
use std::os::fd::OwnedFd;
use tokio::io::unix::AsyncFd;

pub(super) struct RealtimeExpiry {
    fd: AsyncFd<OwnedFd>,
    arm_state: ArmState,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum ArmState { Disarmed, Deadline(u64), NeedsRearm }

// Linux timerfd_settime installs the requested settings even when it returns
// ECANCELED. Preserve the observation without issuing a redundant second arm.
fn set_once(state: &mut ArmState, requested: ArmState,
    set: impl FnOnce() -> std::result::Result<(), rustix::io::Errno>) -> Result<bool> {
    if *state == requested { return Ok(false); }
    let cancelled = match set() {
        Ok(()) => false,
        Err(rustix::io::Errno::CANCELED) => true,
        Err(_) => return Err("untrusted_time"),
    };
    *state = requested;
    Ok(cancelled)
}

#[derive(Debug, PartialEq, Eq)]
enum ReadObservation { Wake, WouldBlock }

// One immediate EINTR retry per readiness turn, never an unbounded syscall
// loop. EAGAIN returns to AsyncFd and resets this budget on the next wake.
fn read_observation(mut read: impl FnMut() -> std::result::Result<usize, rustix::io::Errno>) -> Result<ReadObservation> {
    for attempt in 0..2 {
        match read() {
            Ok(8) | Err(rustix::io::Errno::CANCELED) => return Ok(ReadObservation::Wake),
            Err(rustix::io::Errno::AGAIN) => return Ok(ReadObservation::WouldBlock),
            Err(rustix::io::Errno::INTR) if attempt == 0 => {},
            _ => return Err("untrusted_time"),
        }
    }
    Err("untrusted_time")
}

impl RealtimeExpiry {
    pub(super) fn new() -> Result<Self> {
        let fd = rustix::time::timerfd_create(TimerfdClockId::Realtime,
            TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK).map_err(|_| "untrusted_time")?;
        Ok(Self { fd: AsyncFd::new(fd).map_err(|_| "untrusted_time")?, arm_state: ArmState::Disarmed })
    }
    /// Report cancellation even when settime has installed a future deadline.
    /// The owner must observe protected time before its next dispatch.
    pub(super) fn arm(&mut self, expiry: Option<u64>) -> Result<bool> {
        let requested = expiry.map_or(ArmState::Disarmed, ArmState::Deadline);
        let ms = expiry.unwrap_or(0);
        let value = Itimerspec { it_interval: Timespec { tv_sec: 0, tv_nsec: 0 },
            it_value: Timespec { tv_sec: (ms / 1000).try_into().map_err(|_| "untrusted_time")?,
                tv_nsec: ((ms % 1000) * 1_000_000).try_into().map_err(|_| "untrusted_time")? } };
        let flags = TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET;
        set_once(&mut self.arm_state, requested,
            || rustix::time::timerfd_settime(self.fd.get_ref(), flags, &value).map(|_| ()))
    }
    pub(super) async fn changed(&mut self) -> Result<()> {
        if !matches!(self.arm_state, ArmState::Deadline(_)) { return std::future::pending().await; }
        loop {
            let mut ready = self.fd.readable().await.map_err(|_| "untrusted_time")?;
            let mut value = [0u8; 8];
            match read_observation(|| rustix::io::read(self.fd.get_ref(), &mut value))? {
                ReadObservation::Wake => {
                    // Tokio permits clearing readiness only after observed
                    // EAGAIN, not after a successful read or cancellation.
                    // A canceled read does not prove the kernel is disarmed.
                    // Even canonical None must perform one explicit settime.
                    self.arm_state = ArmState::NeedsRearm;
                    return Ok(());
                },
                ReadObservation::WouldBlock => ready.clear_ready(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settime_cancellation_is_observed_without_repeating_the_installed_arm() {
        for (result, expected) in [
            (Ok(()), Ok(false)),
            (Err(rustix::io::Errno::CANCELED), Ok(true)),
            (Err(rustix::io::Errno::INVAL), Err("untrusted_time")),
            (Err(rustix::io::Errno::INTR), Err("untrusted_time")),
        ] {
            for requested in [ArmState::Deadline(13000), ArmState::Disarmed] {
                let mut state = ArmState::NeedsRearm;
                let mut calls = 0;
                assert_eq!(set_once(&mut state, requested, || { calls += 1; result }), expected);
                assert_eq!(calls, 1);
                assert_eq!(state, if expected.is_ok() { requested } else { ArmState::NeedsRearm });
            }
        }
    }

    #[test]
    fn only_identical_known_state_suppresses_settime() {
        for known in [ArmState::Disarmed, ArmState::Deadline(13000)] {
            let mut state = known;
            assert!(!set_once(&mut state, known, || panic!("unchanged timer must not reset")).unwrap());
        }
        // A consumed/canceled wake invalidates the old arm. Canonical None
        // means an actual disarm syscall, not the identical-known fast path.
        let mut state = ArmState::NeedsRearm;
        let mut calls = 0;
        assert!(!set_once(&mut state, ArmState::Disarmed, || { calls += 1; Ok(()) }).unwrap());
        assert_eq!(calls, 1);
        assert_eq!(state, ArmState::Disarmed);
        assert!(!set_once(&mut state, ArmState::Disarmed, || panic!("known disarm")).unwrap());
    }

    #[test]
    fn read_readiness_is_cleared_only_for_would_block() {
        use rustix::io::Errno;
        for result in [Ok(8), Err(Errno::CANCELED)] {
            assert_eq!(read_observation(|| result), Ok(ReadObservation::Wake));
        }
        // Each EAGAIN permits another independent readiness wait. There is no
        // lifetime retry budget that would reject valid false-positive wakes.
        for _ in 0..8 {
            assert_eq!(read_observation(|| Err(Errno::AGAIN)), Ok(ReadObservation::WouldBlock));
        }
        for result in [Ok(0), Ok(7), Ok(9), Err(Errno::INVAL)] {
            assert_eq!(read_observation(|| result), Err("untrusted_time"));
        }
    }

    #[test]
    fn interrupted_reads_retry_once_and_preserve_the_next_observation() {
        use rustix::io::Errno;
        for (result, expected) in [
            (Ok(8), Ok(ReadObservation::Wake)),
            (Err(Errno::CANCELED), Ok(ReadObservation::Wake)),
            (Err(Errno::AGAIN), Ok(ReadObservation::WouldBlock)),
            (Err(Errno::INTR), Err("untrusted_time")),
            (Err(Errno::INVAL), Err("untrusted_time")),
        ] {
            let mut calls = 0;
            assert_eq!(read_observation(|| {
                calls += 1;
                if calls == 1 { Err(Errno::INTR) } else { result }
            }), expected);
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn absolute_realtime_expiry_wakes_without_an_idle_poll() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let mut timer = RealtimeExpiry::new().unwrap();
            let expiry = now(0).unwrap().now_ms + 30;
            assert!(!timer.arm(Some(expiry)).unwrap());
            assert!(!timer.arm(Some(expiry)).unwrap(), "unchanged deadline must not reset the timer");
            tokio::time::timeout(Duration::from_secs(1), timer.changed()).await.unwrap().unwrap();
            assert!(now(0).unwrap().now_ms >= expiry);
            assert_eq!(timer.arm_state, ArmState::NeedsRearm);
            // changed consumed the kernel event but must retain Tokio's cached
            // readiness until a real read observes EAGAIN.
            let mut ready = tokio::time::timeout(Duration::from_millis(20), timer.fd.readable()).await.unwrap().unwrap();
            let mut value = [0u8; 8];
            assert_eq!(rustix::io::read(timer.fd.get_ref(), &mut value), Err(rustix::io::Errno::AGAIN));
            ready.clear_ready();
            drop(ready);
            assert!(!timer.arm(None).unwrap());
            assert!(tokio::time::timeout(Duration::from_millis(20), timer.changed()).await.is_err());
            for _ in 0..3 {
                let next = now(0).unwrap().now_ms + 30;
                assert!(!timer.arm(Some(next)).unwrap());
                tokio::time::timeout(Duration::from_secs(1), timer.changed()).await.unwrap().unwrap();
                assert!(now(0).unwrap().now_ms >= next);
                assert_eq!(timer.arm_state, ArmState::NeedsRearm);
            }
            // Cancelling a losing changed future cannot discard its timer.
            let future = now(0).unwrap().now_ms + 60000;
            assert!(!timer.arm(Some(future)).unwrap());
            assert!(tokio::time::timeout(Duration::from_millis(5), timer.changed()).await.is_err());
            assert_eq!(timer.arm_state, ArmState::Deadline(future));
            let next = now(0).unwrap().now_ms + 30;
            assert!(!timer.arm(Some(next)).unwrap());
            tokio::time::timeout(Duration::from_secs(1), timer.changed()).await.unwrap().unwrap();
            assert!(now(0).unwrap().now_ms >= next);
            assert!(!timer.arm(Some(next + 1000)).unwrap());
            assert!(!timer.arm(None).unwrap());
            assert!(tokio::time::timeout(Duration::from_millis(20), timer.changed()).await.is_err());
        });
    }
}
