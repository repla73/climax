//! Physical execution time, independent of credential/permit admission expiry.
use crate::{Result, need};
use std::time::{Duration, Instant};

pub(crate) struct LaunchDeadline {
    absolute_ms: u64,
    absolute_at: Instant,
    wall: Duration,
    running_until: Option<Instant>,
}
impl LaunchDeadline {
    pub(crate) fn new(absolute_ms: u64, wall_ms: u64) -> Result<Self> {
        // Sample monotonic time first: a scheduling gap cannot move the UTC
        // deadline later when it is converted to this process's monotonic clock.
        let before = Instant::now();
        Self::from_observation(absolute_ms, wall_ms, crate::native::now_ms()?, before)
    }
    fn from_observation(absolute_ms: u64, wall_ms: u64, now_ms: u64, before: Instant) -> Result<Self> {
        let remaining = absolute_ms.checked_sub(now_ms)
            .filter(|n| *n > 0).ok_or("authority_denied")?;
        need(wall_ms > 0, "authority_denied")?;
        let absolute_at = before.checked_add(Duration::from_millis(remaining))
            .ok_or("authority_denied")?;
        Ok(Self {
            absolute_ms,
            absolute_at,
            wall: Duration::from_millis(wall_ms),
            running_until: None,
        })
    }
    /// Called before every birth, including sequence continuations. The first
    /// call starts the existing operation wall limit; later calls never reset it.
    pub(crate) fn check(&mut self) -> Result<Instant> {
        #[cfg(test)]
        if let Some((wall, _, at, _)) = CHECK_TIME.with(|value| {
            let observation = value.get();
            if let Some((_, next, at, count)) = observation {
                value.set(Some((next, next, at, count + 1)));
            }
            observation
        }) {
            return self.check_at(wall, at, at);
        }
        let before = Instant::now();
        let wall = crate::native::now_ms()?;
        self.check_at(wall, before, Instant::now())
    }
    fn check_at(&mut self, wall: u64, before: Instant, checked: Instant) -> Result<Instant> {
        let remaining = self.absolute_ms.checked_sub(wall)
            .filter(|n| *n > 0).ok_or("authority_denied")?;
        let observed = before.checked_add(Duration::from_millis(remaining))
            .ok_or("authority_denied")?;
        let running = match self.running_until {
            Some(until) => until,
            None => before.checked_add(self.wall).ok_or("authority_denied")?,
        };
        let until = self.absolute_at.min(observed).min(running);
        need(checked < until, "authority_denied")?;
        self.running_until = Some(until);
        Ok(until)
    }
    pub(crate) fn running_until(&self) -> Instant {
        self.running_until.expect("a successful spawn passed its deadline check")
    }
}

// Private unit-fixture clock only: does not change OS time, journal timestamps,
// provider expiry, runtime admission, or any production request/constructor.
// The first observation is used once; subsequent checks use the second one.
#[cfg(test)]
thread_local! {
    static CHECK_TIME: std::cell::Cell<Option<(u64, u64, Instant, u64)>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
pub(crate) struct CheckTime(Option<(u64, u64, Instant, u64)>);
#[cfg(test)]
impl CheckTime {
    pub(crate) fn observations(&self) -> u64 {
        CHECK_TIME.with(|value| value.get().map_or(0, |(_, _, _, count)| count))
    }
}
#[cfg(test)]
impl Drop for CheckTime {
    fn drop(&mut self) { CHECK_TIME.with(|value| value.set(self.0)); }
}
#[cfg(test)]
pub(crate) fn test_check_time(wall: u64, at: Instant) -> CheckTime {
    test_check_sequence(wall, wall, at)
}
#[cfg(test)]
pub(crate) fn test_check_sequence(first: u64, later: u64, at: Instant) -> CheckTime {
    CheckTime(CHECK_TIME.with(|value| value.replace(Some((first, later, at, 0)))))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preparation_and_journal_delay_cannot_restart_absolute_lifetime() {
        let at = Instant::now();
        let mut clock = LaunchDeadline::from_observation(2_000, 10_000, 1_000, at).unwrap();
        let delayed = at + Duration::from_millis(800);
        assert_eq!(clock.check_at(1_800, delayed, delayed).unwrap(),
            at + Duration::from_millis(1_000));
        let expired = at + Duration::from_millis(1_000);
        assert_eq!(clock.check_at(2_000, expired, expired), Err("authority_denied".into()));
    }
    #[test]
    fn wall_limit_starts_at_launch_and_never_restarts_for_continuation() {
        let at = Instant::now();
        let mut clock = LaunchDeadline::from_observation(30_000, 1_000, 1_000, at).unwrap();
        let birth = at + Duration::from_millis(2_000);
        assert_eq!(clock.check_at(3_000, birth, birth).unwrap(), birth + Duration::from_millis(1_000));
        let next = birth + Duration::from_millis(900);
        assert_eq!(clock.check_at(3_900, next, next).unwrap(), birth + Duration::from_millis(1_000));
        let expired = birth + Duration::from_millis(1_000);
        assert!(clock.check_at(4_000, expired, expired).is_err());
    }
    #[test]
    fn backward_wall_clock_and_sampling_gap_cannot_extend_the_anchor() {
        let at = Instant::now();
        let mut clock = LaunchDeadline::from_observation(2_000, 10_000, 1_000, at).unwrap();
        let backward = at + Duration::from_millis(500);
        assert_eq!(clock.check_at(500, backward, backward).unwrap(), at + Duration::from_millis(1_000));
        assert!(clock.check_at(500, at + Duration::from_millis(900), at + Duration::from_millis(1_000)).is_err());
    }
    #[test]
    fn forward_wall_clock_shortens_and_later_backstep_cannot_extend_it() {
        let at = Instant::now();
        let mut clock = LaunchDeadline::from_observation(10_000, 10_000, 1_000, at).unwrap();
        assert_eq!(clock.check_at(9_900, at, at).unwrap(), at + Duration::from_millis(100));
        assert_eq!(clock.check_at(1_000, at, at).unwrap(), at + Duration::from_millis(100));
    }
}
