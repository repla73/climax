//! Only the selected production idle/continuity owner may retain clock-only
//! observations in its existing process clock. Every callback and successor
//! is validated first. No authorization, receipt or cancellation field is
//! normalized, and this switch is never persisted or inferred on reopen.
use super::*;
use serde_json::json;

impl SqliteStore {
    pub(crate) fn observe_time_with(&mut self, check: fn(u64) -> Result<()>) {
        self.observation_clock = Some(check);
    }

    pub(super) fn suppress_time_observation(&self, parent: &DomainState, next: &mut DomainState) -> Result<bool> {
        let Some(check) = self.observation_clock else { return Ok(false); };
        let Some(old) = parent.native_policy.as_ref().and_then(|p| p["last_now_ms"].as_u64())
            else { return Ok(false); };
        let Some(now) = next.native_policy.as_ref().and_then(|p| p["last_now_ms"].as_u64())
            else { return Ok(false); };
        require(now >= old, "untrusted_time")?;
        if now == old { return Ok(false); }
        // Swap one scalar in the already validated candidate, with no extra
        // full-state clone/encoding. Equality includes every original owner,
        // nonce, result, evidence binding, policy and recovery record.
        next.native_policy.as_mut().ok_or("not_initialized")?["last_now_ms"] = json!(old);
        if *next != *parent {
            next.native_policy.as_mut().ok_or("not_initialized")?["last_now_ms"] = json!(now);
            return Ok(false);
        }
        // The installed adapter must already have observed this time in the
        // clock that survives reconnects and backs physical policy replies.
        check(now)?;
        self.observe(observations::Work::time_observation);
        Ok(true)
    }
}
