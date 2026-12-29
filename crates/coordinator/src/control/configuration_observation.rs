//! Process-owned diagnostic facts derived only from authenticated canonical
//! state. A tag is a conditional-read identity, never an admission credential.
use super::*;
use climax_contracts::validity::Validity;

struct Row {
    uid: u32,
    generation: u64,
    enabled: bool,
    tag: String,
    value: Value,
}
pub(crate) struct ObservationIndex {
    owner: String,
    configured: bool,
    rows: BTreeMap<String, Row>,
    pub(crate) topology: String,
    // Preserve the old time() crossing guard even in bounded-offline mode,
    // without scanning lifetime history on every diagnostic request.
    pub(crate) local_expiry: Option<u64>,
    pub(crate) configuration_expiry: Option<u64>,
    #[cfg(test)]
    pub(crate) builds: u64,
}
impl ObservationIndex {
    pub(crate) fn new(state: &State, floor: &ControlFloor) -> Result<Self> {
        Self::build(random_id()?, state, floor, 1)
    }
    pub(crate) fn next(&self, state: &State, floor: &ControlFloor) -> Result<Self> {
        Self::build(self.owner.clone(), state, floor, self.build_count().saturating_add(1))
    }
    fn build_count(&self) -> u64 {
        #[cfg(test)] { self.builds }
        #[cfg(not(test))] { 0 }
    }
    fn build(owner: String, state: &State, floor: &ControlFloor, _builds: u64) -> Result<Self> {
        let mut rows = BTreeMap::new();
        let mut listeners = Vec::new();
        let mut configuration_expiry = None;
        let mut retain_configuration_expiry = |expiry| { if expiry > state.last_now_ms {
            configuration_expiry = Some(configuration_expiry.map_or(expiry, |old:u64|old.min(expiry)));
        }};
        if let Some(config) = &state.configuration {
            for (id, c) in &config.desired.connections {
                let status = config.components.get(id).ok_or("config_component")?;
                let profile = config.desired.profiles.get(&c.profile).ok_or("config_profile")?;
                let projection = configuration::runtime_projection(c);
                let digest = hash(&canonical(&projection)?);
                let requested = status.apply_requested_revision == Some(status.desired_revision)
                    || (status.runtime_digest.is_none() && status.applied_revision == Some(status.desired_revision));
                let applied = status.applied_revision == Some(status.desired_revision) && status.error.is_none()
                    && status.runtime_digest.as_ref() == Some(&digest);
                let value = json!({"connection":id,"revision":status.desired_revision,"enabled":c.enabled,
                    "apply_requested":requested,"applied":applied,"error":status.error,"settings_digest":digest,
                    "settings":c.settings,"instance":c.instance,"projection":projection,
                    "configuration_ref":c.configuration_ref,"diagnostics":config.desired.diagnostics});
                // The complete durable identity covers all relevant revocation,
                // policy, diagnostics and adoption mutations without rehashing
                // those fields on queries. Owner randomness defeats old tags
                // after reopen even when the durable floor is unchanged.
                let tag = hash(&canonical(&json!({"schema":"climax.configuration-observation/1",
                    "owner":owner,"floor":floor,"application":c.application,
                    "application_generation":c.application_generation,"connection":id,
                    "connection_generation":c.instance.as_ref().map(|i|i.generation)}))?);
                if c.enabled {
                    for validity in [&c.validity,&profile.validity] {
                        if let Validity::ExpiresAt{expires_ms}=validity { retain_configuration_expiry(*expires_ms); }
                    }
                    if let Some(expiry)=c.settings["authentication"]["profile"]["verification_expires_ms"].as_u64() {
                        retain_configuration_expiry(expiry);
                    }
                }
                let row = Row { uid:c.peer_uid, generation:c.application_generation, enabled:c.enabled,
                    tag, value };
                require(rows.insert(c.application.clone(),row).is_none(),"config_application")?;
                if c.enabled { listeners.push((c.settings["native"]["socket"].clone(),c.peer_uid,c.application.clone())); }
            }
        }
        let mut local_expiry = None;
        let mut retain = |expiry| { if expiry > state.last_now_ms {
            local_expiry = Some(local_expiry.map_or(expiry, |old:u64|old.min(expiry)));
        }};
        for session in state.sessions.values().filter(|s|s.local_admission.is_some()) { retain(session.expires_ms); }
        for admission in state.local_admissions.values() {
            if let Ok(Validity::ExpiresAt{expires_ms}) = admission.request.lifetime() { retain(expires_ms); }
        }
        Ok(Self { owner, configured:state.configuration.is_some(), rows,
            topology:hash(&canonical(&json!(listeners))?), local_expiry, configuration_expiry,
            #[cfg(test)] builds:_builds })
    }
    pub(crate) fn observe(&self, peer:&LocalPeer, application:&str, generation:u64,
        previous:Option<&str>) -> Result<Value> {
        require(self.configured,"config_missing")?;
        if let Some(tag) = previous { scalar(tag,"digest")?; }
        let row = self.rows.get(application).ok_or("config_connection_denied")?;
        require(row.uid == peer.uid && row.generation == generation,"authentication")?;
        // Disabled projections remain visible so a carrier can drain. A disabled
        // row is never an unchanged positive health observation.
        if row.enabled {
            // Runtime configuration remains diagnostic visibility even after
            // revocation/expiry, exactly like configuration_runtime. The owner
            // has processed expiry transitions before comparing this tag; fresh
            // request/session admission alone decides whether work is allowed.
            if previous == Some(row.tag.as_str()) {
                return Ok(json!({"observation":row.tag,"unchanged":true}));
            }
        }
        Ok(json!({"observation":row.tag,"unchanged":false,"configuration":row.value}))
    }
}

impl ControlAuthority {
    pub(super) fn observe_configuration(&mut self, peer:&LocalPeer, application:&str, generation:u64,
        previous:Option<&str>, time:Time) -> Result<Value> {
        self.observe_readonly_time(time)?;
        require(self.store.state.applications.get(application).is_none_or(|g| *g <= generation),
            "config_connection_denied")?;
        self.store.configuration_observations.observe(peer,application,generation,previous)
    }
    pub fn configured_listener_tag(&self) -> &str { &self.store.configuration_observations.topology }
}
