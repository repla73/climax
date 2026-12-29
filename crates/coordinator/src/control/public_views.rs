//! Native-owned public projections. Protected inspection contracts remain separate.
use super::*;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Installation,
    Hosts,
}

// Never flatten or serialize an internal record here: adding a stored field must
// not expand an application response, including fields nested inside enrollment.
#[derive(Debug, Serialize)]
pub struct InstallationView {
    pub schema: &'static str,
    pub authority_id: String,
    pub authority_generation: u64,
    pub control_revision: u64,
    pub initialized: bool,
    pub maintenance: bool,
    pub issuer_fenced: bool,
    pub mode: Mode,
    pub offline_window_ms: u64,
    pub semantics: String,
}

#[derive(Debug, Serialize)]
pub struct HostTarget {
    pub host_ref: String,
    pub host_generation: String,
    pub broker_ref: String,
    pub broker_generation: String,
}

#[derive(Debug, Serialize)]
pub struct HostView {
    pub schema: &'static str,
    pub target: HostTarget,
    pub supported_modes: BTreeSet<String>,
    pub revoked: bool,
    pub last_application_observed_ms: Option<u64>,
    pub accepted_generation: Option<u64>,
    pub applied_revision: Option<u64>,
    pub applied_digest: Option<String>,
    pub last_evidence_expiry_ms: Option<u64>,
    pub policy_lease_retained: Option<bool>,
}

impl ControlAuthority {
    pub(super) fn inspect_public(&self, actor: &CurrentActor, view: View, after: Option<&str>) -> Result<Value> {
        let s = &self.store.state;
        match view {
            View::Installation => {
                actor.require(s, "policy.manage")?;
                require(after.is_none(), "schema_invalid")?;
                let i = &s.installation;
                serde_json::to_value(InstallationView {
                    schema: "climax.public-installation/1",
                    authority_id: i.authority_id.clone(),
                    authority_generation: i.authority_generation,
                    control_revision: i.control_revision,
                    initialized: i.initialized,
                    maintenance: i.maintenance,
                    issuer_fenced: i.issuer_fenced,
                    mode: i.mode,
                    offline_window_ms: i.offline_window_ms,
                    semantics: i.semantics.clone(),
                }).map_err(|_| "schema_invalid")
            }
            View::Hosts => {
                actor.require(s, "hosts.enroll")?;
                let mut rows = Vec::new();
                for (id, h) in &s.hosts {
                    let target = &h.registration.enrollment["target"];
                    let expiry = self.store.policy_lease_expiry(target, &self.signing)?;
                    let row = HostView {
                        schema: "climax.public-host/1",
                        target: HostTarget {
                            host_ref: string(&target["host_ref"])?.to_owned(),
                            host_generation: string(&target["host_generation"])?.to_owned(),
                            broker_ref: string(&target["broker_ref"])?.to_owned(),
                            broker_generation: string(&target["broker_generation"])?.to_owned(),
                        },
                        supported_modes: h.registration.supported_modes.clone(),
                        revoked: h.revoked,
                        last_application_observed_ms: h.last_application_observed_ms,
                        accepted_generation: h.accepted_generation,
                        applied_revision: h.applied_revision,
                        applied_digest: h.applied_digest.clone(),
                        last_evidence_expiry_ms: h.last_evidence_expiry_ms.into_iter().chain(expiry).max(),
                        policy_lease_retained: h.policy_lease_retained,
                    };
                    rows.push((id.as_str(), serde_json::to_value(row).map_err(|_| "schema_invalid")?));
                }
                service::page(rows.into_iter(), after, s.installation.control_revision)
            }
        }
    }
}

#[derive(Debug, Serialize)]
pub struct OwnManagementReceipt {
    pub schema: &'static str,
    pub revision: u64,
    pub request_id: String,
    pub expected_revision: u64,
    pub change_digest: String,
    pub result: Option<ManagementResult>,
}

/// The dispatch path authenticates the current session and its admitted peer
/// before this lookup. No caller-supplied actor or administrator grant is used.
/// A null result means no receipt was observed in this snapshot; an outstanding
/// write may still commit. It is not permission to replace or reissue that write.
pub(super) fn own_management_receipt(s: &State, actor: &CurrentActor, request_id: &str,
    expected_revision: u64, change_digest: &str) -> Result<OwnManagementReceipt> {
    scalar(request_id, "id")?;
    scalar(change_digest, "digest")?;
    require(expected_revision <= 9_007_199_254_740_991, "schema_invalid")?;
    let result = s.results.get(&State::result_key(&actor.principal, request_id));
    if let Some(r) = result {
        require(r.expected_revision == expected_revision && r.change_digest == change_digest, "request_conflict")?;
    }
    Ok(OwnManagementReceipt {
        schema: "climax.own-management-receipt/1",
        revision: s.installation.control_revision,
        request_id: request_id.to_owned(),
        expected_revision,
        change_digest: change_digest.to_owned(),
        result: result.cloned(),
    })
}
