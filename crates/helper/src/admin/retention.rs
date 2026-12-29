//! Current administrative state authenticated by the existing external spend floor.
use super::*;
use std::sync::Arc;

pub(super) const PREFIX: &[u8] = b"climax.admin.retained/1\0";
pub(super) const MAX_IMAGE: usize = 24 * 1024 * 1024;
const MAX_GUARDS: usize = 512;
pub(super) type Journal = Vec<(u64, Arc<Value>)>;

fn plan_in(event: &Value) -> Result<Option<Record>> {
    match string(&event["kind"])? {
        "reserve" | "prestart_fence" => Ok(Some(rec_hex(event, "plan_hex", "plan")?)),
        "consume" | "fence" => {
            let authorization = rec_hex(event, "authorization_hex", "helper-authorization")?;
            Ok(Some(rec_hex(authorization.value(), "plan_hex", "plan")?))
        }
        _ => Ok(None),
    }
}

fn matches(event: &Value, attempt: Option<&str>, owner: &Value) -> Result<bool> {
    if let Some(plan) = plan_in(event)? {
        return Ok(plan.value()["owner"] == *owner);
    }
    Ok(event["key"].as_str() == attempt)
}

pub(super) fn expiry(plan: &Record) -> Result<u64> {
    plan.value()["bounds"]["lifetime"]["deadline_ms"].as_u64().ok_or_else(|| "admin_clock".into())
}

fn projected(state: &State, journal: &Journal, owner: Option<&Value>, now: u64)
    -> Result<(BTreeMap<String, u64>, Journal)> {
    need(now >= state.last_now_ms, "untrusted_time")?;
    let mut guards = state.retired.clone();
    guards.retain(|_, until| *until > now);
    let Some(owner) = owner else {
        need(guards != state.retired, "history_unavailable")?;
        return Ok((guards, journal.clone()));
    };
    let key = prestart::owner_key(owner)?;
    need(!state.reservations.contains_key(&key), "admin_active")?;
    let mut attempts = state.attempts.iter().filter(|(_, attempt)| attempt.plan.value()["owner"] == *owner);
    let attempt = attempts.next();
    need(attempts.next().is_none(), "admin_history")?;
    let prestart = state.prestarts.get(&key);
    need(attempt.is_none() || prestart.is_none(), "admin_history")?;
    let deadline = if let Some((_, candidate)) = attempt {
        need(candidate.physically_resolved(), "admin_active")?;
        expiry(&candidate.plan)?.max(candidate.permit.value()["expires_ms"].as_u64().ok_or("admin_clock")?)
    } else {
        expiry(&prestart.ok_or("history_unavailable")?.plan)?
    };
    if deadline > now {
        guards.insert(key, deadline);
    }
    need(guards.len() <= MAX_GUARDS, "admin_retention_live_permits")?;
    let retained = journal.iter().filter_map(|(sequence, event)| {
        match matches(event, attempt.map(|(key, _)| key.as_str()), owner) {
            Ok(true) => None,
            Ok(false) => Some(Ok((*sequence, Arc::clone(event)))),
            Err(error) => Some(Err(error)),
        }
    }).collect::<Result<Journal>>()?;
    Ok((guards, retained))
}

pub(super) fn prepare(state: &State, journal: &Journal, owner: Option<&Value>, now: u64)
    -> Result<Vec<u8>> {
    let (guards, rows) = projected(state, journal, owner, now)?;
    let events = rows.iter().map(|(sequence, event)| json!([sequence, event.as_ref()])).collect::<Vec<_>>();
    let body = serde_json::to_vec(&json!([now, state.reservation_semantics, guards, events]))?;
    need(body.len() <= MAX_IMAGE - PREFIX.len(), "bounds_exceeded")?;
    let mut raw = Vec::with_capacity(PREFIX.len() + body.len());
    raw.extend_from_slice(PREFIX);
    raw.extend_from_slice(&body);
    Ok(raw)
}

pub(super) fn restore(raw: &[u8], sequence: u64, parent: Option<(&State, &Journal)>)
    -> Result<(State, Journal)> {
    need(raw.len() <= MAX_IMAGE, "bounds_exceeded")?;
    let body = raw.strip_prefix(PREFIX).ok_or("admin_history")?;
    let image: Value = serde_json::from_slice(body)?;
    need(image.as_array().is_some_and(|parts| parts.len() == 4)
        && serde_json::to_vec(&image)? == body, "admin_history")?;
    let now = image[0].as_u64().ok_or("admin_clock")?;
    let reservation_semantics = image[1].as_bool().ok_or("admin_history")?;
    let guards: BTreeMap<String, u64> = serde_json::from_value(image[2].clone())?;
    need(guards.len() <= MAX_GUARDS, "bounds_exceeded")?;
    for (key, until) in &guards {
        schema::validate(&json!(key), "digest")?;
        need(*until > now, "admin_history")?;
    }
    let mut state = State::default();
    let mut events = Journal::new();
    let mut previous = 0;
    for row in image[3].as_array().ok_or("admin_history")? {
        need(row.as_array().is_some_and(|parts| parts.len() == 2), "admin_history")?;
        let number = row[0].as_u64().filter(|number| *number > previous && *number < sequence)
            .ok_or("admin_history")?;
        canonical(&row[1])?;
        state.apply(&row[1], number)?;
        events.push((number, Arc::new(row[1].clone())));
        previous = number;
    }
    if let Some((parent, history)) = parent {
        let missing_attempts=parent.attempts.iter().filter(|(key,_)| !state.attempts.contains_key(*key))
            .map(|(_,attempt)| &attempt.plan.value()["owner"]);
        let missing_prestarts=parent.prestarts.iter().filter(|(key,_)| !state.prestarts.contains_key(*key))
            .map(|(_,fence)| &fence.plan.value()["owner"]);
        let mut removed=missing_attempts.chain(missing_prestarts);
        let owner=removed.next();
        need(removed.next().is_none(),"admin_history")?;
        let (expected_guards, expected) = projected(parent, history, owner, now)?;
        need(guards == expected_guards && events == expected
            && reservation_semantics == parent.reservation_semantics, "admin_history")?;
    }
    need(state.last_now_ms <= now && (!state.reservation_semantics || reservation_semantics),
        "admin_history")?;
    state.last_now_ms = now;
    state.reservation_semantics = reservation_semantics;
    state.retired = guards;
    Ok((state, events))
}

impl Owner {
    pub(super) fn retired_owner(&self, owner: &Value, now: u64) -> Result<bool> {
        Ok(self.state.retired.get(&prestart::owner_key(owner)?).is_some_and(|until| *until > now))
    }

    pub(super) fn retained_output(&self, plan:&Record, t0:&Record) -> Result<Vec<Value>> {
        prestart::bind_records(plan,t0)?;
        let original=self.state.attempts.values().find(|attempt|attempt.plan==*plan && attempt.t0==*t0)
            .ok_or("history_unavailable")?;
        need(original.physically_resolved(),"admin_active")?;
        let eos=original.stdout_eof && original.stderr_eof;
        let nonempty=!original.stdout.is_empty() || !original.stderr.is_empty();
        if !nonempty && !eos {return Ok(Vec::new());}
        Ok(vec![json!({"cursor":0,"next_cursor":u64::from(nonempty),"eof":eos,
            "stdout_hex":hex(&original.stdout),"stderr_hex":hex(&original.stderr)})])
    }

    pub(super) fn result_bytes(&self, plan: &Record, t0: &Record) -> Result<usize> {
        prestart::bind_records(plan, t0)?;
        let original = &plan.value()["owner"];
        let attempt = self.state.attempts.iter().find(|(_, attempt)| attempt.plan.value()["owner"] == *original);
        let mut bytes = 0usize;
        for (sequence, event) in &self.store.events {
            if matches(event, attempt.map(|(key, _)|key.as_str()), original)? {
                bytes = bytes.checked_add(serde_json::to_vec(&json!([sequence,event.as_ref()]))?.len()+1)
                    .ok_or("bounds_exceeded")?;
            }
        }
        Ok(bytes)
    }

    /// Only the fixed authenticated launcher calls this after binding the
    /// original broker/installation and verifying the retained owner.
    pub(super) fn retire_finished(&mut self, plan: &Record, t0: &Record, now: u64) -> Result<()> {
        prestart::bind_records(plan, t0)?;
        let owner = &plan.value()["owner"];
        let key = prestart::owner_key(owner)?;
        need(!self.state.reservations.contains_key(&key), "admin_active")?;
        if let Some(original) = self.state.prestarts.get(&key) {
            need(original.plan == *plan && original.t0 == *t0, "admin_owner_mismatch")?;
        } else if let Some(original) = self.state.attempts.values().find(|a| a.plan.value()["owner"] == *owner) {
            need(original.plan == *plan && original.t0 == *t0 && original.physically_resolved(), "admin_active")?;
        } else {
            return Ok(());
        }
        self.compact(Some(owner), now)
    }

    pub(super) fn maintain_retention(&mut self, now: u64) -> Result<()> {
        if now >= self.state.last_now_ms && self.state.retired.values().any(|until| *until <= now) {
            self.compact(None, now)?;
        }
        Ok(())
    }

    fn compact(&mut self, owner: Option<&Value>, now: u64) -> Result<()> {
        let raw = prepare(&self.state, &self.store.events, owner, now)?;
        let pending = self.store.prepare_image(raw)?;
        let (state, events) = restore(&pending.raw, pending.after.sequence,
            Some((&self.state, &self.store.events)))?;
        self.publish(pending, state, move |store| store.reclaim_checkpoint(events), |()| Ok(()))
    }
}
