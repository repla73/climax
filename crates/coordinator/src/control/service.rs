//! Versioned protected service shared by native CLI and application backends.
//! Lane and peer identities come from the listener and SO_PEERCRED, never JSON.
use super::*;
use climax_contracts::canonical::{hex, parse, unhex};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
pub const MAX_FRAME: usize = 262144;
#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementCommand {
    EnableSessionContinuity,
    EnableIndexedSessionContinuity,
    ReplaceGroup { group: GroupDefinition },
    RetireGroup { group: String },
    Configure { configuration: configuration::Configuration },
    AuthorizeConnection { connection: String },
    AuthorizeProfile { profile: String, profile_sha256: String },
    ConfigurationApplied { component: String, desired_revision: u64, error: Option<String> },
    CreatePrincipal {
        kind: PrincipalKind,
        display_name: String,
    },
    PrincipalLifecycle {
        principal: String,
        status: Lifecycle,
    },
    MembershipLifecycle {
        principal: String,
        status: Lifecycle,
    },
    LinkLogin {
        principal: String,
        profile: String,
        evidence: providers::ProviderEvidence,
        context: LoginContext,
        replace: Option<String>,
        owner_recovery_reason: Option<String>,
    },
    RevokeLogin {
        link: String,
    },
    AddProvider {
        profile: Value,
    },
    RotateProvider {
        profile: Value,
        overlap_until_ms: u64,
    },
    ReplaceProvider {
        old_profile: String,
        successor: Value,
    },
    RetireProvider {
        profile: String,
    },
    AdmitLocalApplication { admission: LocalAdmissionRequest },
    RevokeLocalApplication { admission: String },
    ApplicationGeneration {
        application: String,
        generation: u64,
    },
    AssignAccess {
        binding: Value,
    },
    RevokeAccess {
        binding: String,
    },
    CreateEntitlement {
        entitlement: Value,
    },
    RevokeEntitlement {
        entitlement: String,
    },
    BeginHostEnrollment {
        target: Value,
        evidence_key: Vec<u8>,
        expires_ms: u64,
    },
    RegisterHost {
        registration: HostRegistration,
    },
    RevokeHost {
        host: String,
    },
    SetMode {
        mode: Mode,
        offline_window_ms: u64,
    },
    RevokeSession {
        verifier: String,
    },
    EnterMaintenance {
        reason: String,
    },
    PrepareRelocation {
        reason: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCredential {
    pub handle: String,
    pub application: String,
    pub application_session: String,
    pub generation: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    CheckSession,
    CheckServiceAssertion { evidence: providers::ProviderEvidence, context: LoginContext },
    ManagementReceipt { request_id: String },
    OwnManagementReceipt { request_id: String, expected_revision: u64, change_digest: String },
    InspectPublic { view: public_views::View, after: Option<String> },
    ValidateConfiguration { configuration: configuration::Configuration },
    DeriveInstalledProfile { source: installed_profile::Source, principal: String },
    ConfigurationRuntime { application_generation: u64 },
    InvalidateTunnel { application_generation: u64, context_digest: String },
    ConfigurationObserve { application_generation: u64, if_observation: Option<String> },
    ConfigurationAdopted { application_generation: u64, desired_revision: u64, settings_digest: String, error: Option<String> },
    PrepareHost { target: Value },
    Capabilities {
        target: Value,
        resource: Value,
    },
    AuthorizeFiles {
        request: climax_host_channel::online::ActionRequest,
    },
    AuthorizeInventory {
        request: climax_host_channel::online::ActionRequest,
        #[serde(default,skip_serializing_if="Option::is_none")]
        preparation_revision: Option<u64>,
    },
    BeginSetup {
        request_id: String,
        expected_revision: u64,
    },
    FinishSetup {
        request_id: String,
        expected_revision: u64,
        transaction: String,
        claim: String,
        display_name: String,
    },
    LocalSession { application_generation: u64, request: SessionRequest },
    OwnerSession { application_generation: u64, connection: OwnerConnection, request: SessionRequest },
    VerifiedProviderOwnerSession { application_generation: u64, connection: OwnerConnection,
        evidence: providers::ProviderEvidence, context: LoginContext, request: SessionRequest },
    LocalAdmissionStatus { application_generation: u64 },
    Exchange {
        profile: String,
        evidence: providers::ProviderEvidence,
        context: LoginContext,
        request: SessionRequest,
    },
    Inspect {
        view: String,
        principal: Option<String>,
        after: Option<String>,
    },
    Manage {
        request_id: String,
        expected_revision: u64,
        mutation: ManagementCommand,
    },
    Logout {
        request_id: String,
        expected_revision: u64,
    },
    ExitMaintenance {
        request_id: String,
        expected_revision: u64,
        entered_by: String,
        entry_request_id: String,
    },
    BeginRecovery {
        request_id: String,
        expected_revision: u64,
        old: String,
        replacement: String,
        reason: String,
        fence_digest: String,
    },
    FinishRecovery {
        request_id: String,
        expected_revision: u64,
        recovery: String,
        revalidate: BTreeSet<String>,
    },
    AuthorizeExecution {
        request: Value,
    },
    PrepareLink {
        profile: String,
        evidence: providers::ProviderEvidence,
        context: LoginContext,
    },
    ConfirmOwnLink {
        request_id: String,
        expected_revision: u64,
        transaction: String,
        replace: Option<String>,
    },
    AuthorizeOperation {
        request: Value,
        history: Signed,
    },
    AuthorizeRetryQuery { query: climax_host_channel::retry_owner::Query },
    AuthorizeRetryOwner { query: climax_host_channel::retry_owner::Query, context: Signed },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub correlation_id: Option<String>,
    pub session: Option<SessionCredential>,
    pub body: Command,
}
pub enum Lane<'a> {
    Local,
    Application { uid: u32, application: &'a str },
}
fn secret(value: &str) -> Result<Secret> {
    Ok(Secret::from_bytes(
        unhex(value)?.try_into().map_err(|_| "authentication")?,
    ))
}
fn value<T: Serialize>(v: T) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| "schema_invalid")
}
impl ControlAuthority {
    /// No public route may call this with a lane selected from request bytes.
    pub fn dispatch(
        &mut self,
        peer: &LocalPeer,
        lane: Lane<'_>,
        request: Request,
        time: Time,
    ) -> Result<Value> {
        // The conditional diagnostic has exactly one readonly owner scope. It
        // must precede time(), whose full admission remains unchanged for every
        // existing service operation, including runtime/adoption and effects.
        if let Command::ConfigurationObserve { application_generation, if_observation } = &request.body {
            require(request.schema == "climax.control-service/1","unsupported_version")?;
            if let Some(id)=&request.correlation_id { scalar(id,"id")?; }
            require(request.session.is_none(),"authentication")?;
            let Lane::Application { uid, application } = lane else { return Err("authentication"); };
            require(peer.uid == uid,"authentication")?;
            return self.observe_configuration(peer,application,*application_generation,if_observation.as_deref(),time);
        }
        if matches!(&lane, Lane::Local) && request.session.is_none() {
            if let Command::Inspect { view, principal, after } = &request.body {
                return self.with_local_inspection(peer, time, || {
                    if let Some(id) = &request.correlation_id { scalar(id, "id")?; }
                    require(request.schema == "climax.control-service/1", "unsupported_version")
                }, |core, actor, time| {
                    let current = authenticate(&core.store.state, actor, time)?;
                    core.inspect_service(actor, &current, view, principal.as_deref(), after.as_deref(), time)
                });
            }
        }
        self.time(time)?;
        if let Some(id)=&request.correlation_id { scalar(id,"id")?; }
        // Every released service lane is protected Unix IPC on this host.
        // Internal lifetimes use its shared clock; the configured UTC bound
        // still applies to original external credentials at every login edge.
        let credential_time = time;
        let time = Time { uncertainty_ms: 0, ..time };
        // Keep the closed ConfigurationRuntime contract used by Fleet. Only
        // this read can opt in to the paired preparation reply. Older owners
        // decode the same command and return a correlated unsupported_version.
        let preparing = request.schema == "climax.configuration-preparation/1"
            && matches!(&request.body, Command::ConfigurationRuntime { .. });
        require(request.schema == "climax.control-service/1" || preparing, "unsupported_version")?;
        let application = match lane {
            Lane::Local => {
                self.local(peer)?;
                None
            }
            Lane::Application { uid, application } => {
                require(peer.uid == uid, "authentication")?;
                Some(application)
            }
        };
        if matches!(request.body, Command::Status) && application.is_some() {
            return Ok(
                json!({"revision":self.store.state.installation.control_revision,"initialized":self.store.state.installation.initialized,"maintenance":self.store.state.installation.maintenance}),
            );
        }
        if let Command::InvalidateTunnel { application_generation, context_digest } = &request.body {
            require(request.session.is_none(), "authentication")?;
            return self.invalidate_tunnel(peer, application.ok_or("authentication")?,
                *application_generation, context_digest, time);
        }
        if let Command::ConfigurationRuntime { application_generation } = &request.body {
            require(request.session.is_none(),"authentication")?;
            let mut reply = self.runtime_configuration(peer,application.ok_or("authentication")?,*application_generation,None,time)?;
            // The application lane can already read this number via Status.
            // It is a compare value only, never evidence of authentication.
            if preparing {
                reply["preparation_revision"] = json!(self.store.state.installation.control_revision);
            }
            return Ok(reply);
        }
        if let Command::ConfigurationAdopted { application_generation,desired_revision,settings_digest,error } = &request.body {
            require(request.session.is_none(),"authentication")?;
            return self.runtime_configuration(peer,application.ok_or("authentication")?,*application_generation,
                Some((*desired_revision,settings_digest,error.as_deref())),time);
        }
        if let Command::LocalAdmissionStatus { application_generation } = request.body {
            require(request.session.is_none(), "authentication")?;
            let application = application.ok_or("authentication")?;
            return self.local_admission_status(peer, application, application_generation, time);
        }
        if let Command::LocalSession { application_generation, request: r } = request.body {
            require(request.session.is_none() && application == Some(r.application.as_str()), "authentication")?;
            let (result, handle) = self.issue_local_session(peer, application_generation, r, time)?;
            return Ok(json!({"result":result,"handle":handle.as_ref().map(|s|hex(s.expose()))}));
        }
        if let Command::OwnerSession { application_generation, connection, request: r } = request.body {
            require(request.session.is_none() && application == Some(r.application.as_str()), "authentication")?;
            let (result, handle) = self.issue_connection_session(peer, application_generation, r, Some(&connection), time)?;
            let issued = result.object_ids.first().and_then(|id| self.store.state.sessions.get(id)).ok_or("authentication")?;
            return Ok(json!({"result":result,"handle":handle.as_ref().map(|s|hex(s.expose())),
                "principal_id":issued.principal_id,"application_generation":issued.application_generation,"expires_ms":issued.expires_ms}));
        }
        if let Command::VerifiedProviderOwnerSession { application_generation, connection, evidence, context, request: r } = request.body {
            require(request.session.is_none() && application == Some(r.application.as_str()), "authentication")?;
            let (result, handle) = self.issue_verified_provider_session(peer, application_generation, r,
                &connection, &evidence, &context, credential_time)?;
            let issued = result.object_ids.first().and_then(|id| self.store.state.sessions.get(id)).ok_or("authentication")?;
            return Ok(json!({"result":result,"handle":handle.as_ref().map(|secret|hex(secret.expose())),
                "principal_id":issued.principal_id,"application_generation":issued.application_generation,"expires_ms":issued.expires_ms}));
        }
        if let Command::Exchange {
            profile,
            evidence,
            context,
            request: r,
        } = request.body
        {
            require(
                request.session.is_none()
                    && application == Some(r.application.as_str())
                    && context.frontend == r.application,
                "authentication",
            )?;
            let proof =
                self.prove_login(&profile, &canonical(&value(evidence)?)?, &context, credential_time)?;
            let (result, handle) = self.issue_session(proof, r, time)?;
            let issued = result.object_ids.first().and_then(|id| self.store.state.sessions.get(id)).ok_or("authentication")?;
            return Ok(json!({"result":result,"handle":handle.as_ref().map(|s|hex(s.expose())),
                "principal_id":issued.principal_id,"application_generation":issued.application_generation,"expires_ms":issued.expires_ms}));
        }
        if application.is_none() && request.session.is_none() {
            match request.body {
                Command::Status => {
                    return Ok(
                        json!({"installation":self.store.state.installation,"revision":self.store.state.installation.control_revision}),
                    );
                }
                Command::BeginSetup {
                    request_id,
                    expected_revision,
                } => {
                    let (r, s) =
                        self.begin_setup(peer, &request_id, expected_revision, None, time)?;
                    return Ok(json!({"result":r,"claim":s.as_ref().map(|s|hex(s.expose()))}));
                }
                Command::FinishSetup {
                    request_id,
                    expected_revision,
                    transaction,
                    claim,
                    display_name,
                } => {
                    return value(self.finish_setup(
                        peer,
                        &request_id,
                        expected_revision,
                        &transaction,
                        &secret(&claim)?,
                        &display_name,
                        None,
                        time,
                    )?);
                }
                Command::ExitMaintenance { request_id, expected_revision, entered_by, entry_request_id } => {
                    return value(self.exit_maintenance(peer, &request_id, expected_revision,
                        &entered_by, &entry_request_id, time)?);
                }
                Command::BeginRecovery {
                    request_id,
                    expected_revision,
                    old,
                    replacement,
                    reason,
                    fence_digest,
                } => {
                    return value(self.begin_recovery(
                        peer,
                        &secret(&old)?,
                        &secret(&replacement)?,
                        &request_id,
                        expected_revision,
                        &reason,
                        &fence_digest,
                        time,
                    )?);
                }
                Command::FinishRecovery {
                    request_id,
                    expected_revision,
                    recovery,
                    revalidate,
                } => {
                    return value(self.finish_recovery(
                        peer,
                        &secret(&recovery)?,
                        &request_id,
                        expected_revision,
                        revalidate,
                        time,
                    )?);
                }
                _ => {}
            }
        }
        let actor = match request.session {
            Some(s) => {
                require(
                    application == Some(s.application.as_str()),
                    "authentication",
                )?;
                let actor = self.session_actor(
                    &secret(&s.handle)?,
                    &s.application,
                    &s.application_session,
                    s.generation,
                    time,
                )?;
                self.local_session_peer(&actor, peer, time)?;
                actor
            }
            None => {
                require(application.is_none(), "authentication")?;
                self.local_actor(peer)?
            }
        };
        let a = authenticate(&self.store.state, &actor, time)?;
        match request.body {
            Command::PrepareHost {target} => {
                self.local_resource(&actor, &json!({"kind":"host","host_ref":target["host_ref"],"host_generation":target["host_generation"],"include_descendants":false}), time)?;
                if self.store.state.installation.mode==Mode::BoundedOffline {
                    let proof=self.attest_offline_identity(&actor,&target,time)?;
                    Ok(json!({"mode":"bounded_offline","target":target,"attestation":proof.value()}))
                }else{self.online_target(&target)?;Ok(json!({"mode":"online","target":target,"attestation":null}))}
            }
            Command::ManagementReceipt { request_id } => management_receipt(&self.store.state,&actor,&request_id,time),
            Command::OwnManagementReceipt { request_id, expected_revision, change_digest } =>
                value(public_views::own_management_receipt(&self.store.state, &a, &request_id, expected_revision, &change_digest)?),
            Command::InspectPublic { view, after } => self.inspect_public(&a, view, after.as_deref()),
            Command::CheckServiceAssertion { evidence, context } => {
                // Access may mint a new assertion on each service-token request.
                // Recheck the signed proof on the original authenticated lane.
                // Never issue a new session or change the frozen policy epoch here.
                let state = &self.store.state;
                let session = self.local_session_record(&actor).ok_or("authentication")?;
                let connection = session.local_admission.as_ref()
                    .and_then(|id| state.local_admissions.get(id))
                    .and_then(|admission| admission.request.owner_connection.as_ref())
                    .ok_or("authentication")?;
                // A session stores the admission, not the individual JWT subject.
                // Only an immutable single-service binding proves the same subject.
                let configured = connection.connection_id.as_ref()
                    .and_then(|id| state.configuration.as_ref()?.desired.connections.get(id))
                    .ok_or("authentication")?;
                let auth = &configured.settings["authentication"];
                require(session.provider_expires_ms.is_some()
                    && configured.transport == "cloudflare_tunnel"
                    && auth["profile"]["token_type"] == "cloudflare-access-service/1"
                    && auth["subjects"].as_array().is_some_and(|rows| rows.len() == 1),
                    "authentication")?;
                let proof = configuration_v2::verify_provider_connection(state, peer,
                    &session.application, session.application_generation, connection,
                    &evidence, &context, credential_time)?;
                require(session.ceiling.is_subset(&proof.ceiling)
                    && session.expires_ms <= proof.expires_ms, "authentication")?;
                Ok(json!({"revision":state.installation.control_revision,"expires_ms":session.expires_ms}))
            }
            Command::CheckSession => {
                let mut result = json!({"revision": self.store.state.installation.control_revision});
                if self.store.state.session_continuity_version == Some(3) {
                    if self.indexed_session_continuity_available(&actor, time)? { result["session_continuity"] = json!("session-continuity/3"); }
                } else if self.session_continuity_available(&actor, time) { result["session_continuity"] = json!("session-continuity/2"); }
                Ok(result)
            }
            Command::Capabilities { target, resource } => {
                use climax_contracts::authorization as az;
                self.online_target(&target)?;
                climax_contracts::native::validate(&resource, "resource")?;
                require(
                    ["host", "workspace"].contains(&string(&resource["kind"])?)
                        && resource["host_ref"] == target["host_ref"]
                        && resource["host_generation"] == target["host_generation"],
                    "binding_mismatch",
                )?;
                self.local_resource(&actor, &json!({"kind":"host","host_ref":target["host_ref"],"host_generation":target["host_generation"],"include_descendants":false}), time)?;
                let actor = self.online_actor(&actor, time)?;
                let policy = self.selected_online_policy(&target)?;
                let clock = az::Time {
                    now_ms: time.now_ms,
                    skew_ms: time.uncertainty_ms,
                };
                policy.actor(&actor, clock)?;
                let host = json!({"kind":"host","host_ref":target["host_ref"],"host_generation":target["host_generation"],"include_descendants":false});
                let read = policy
                    .authorize(az::Input {
                        actor: &actor,
                        action: "inventory.read",
                        resource: &host,
                        history: None,
                        execution: None,
                        time: clock,
                    })
                    .is_ok();
                let execute = policy.value()["entitlements"]
                    .as_object()
                    .ok_or("schema_invalid")?
                    .values()
                    .any(|row| {
                        policy
                            .authorize(az::Input {
                                actor: &actor,
                                action: "execution.submit",
                                resource: &resource,
                                history: None,
                                execution: Some(az::Execution {
                                    target: &target,
                                    bounds: &row["contract"]["bounds"],
                                }),
                                time: clock,
                            })
                            .is_ok()
                    });
                // Historical control is authorized against an actual signed owner,
                // not a fabricated initiator during capability discovery.
                Ok(
                    json!({"read":read,"execute":execute,"control":"requires_operation",
                    "revision":self.store.state.installation.control_revision,
                    "reason":if execute {"requires_current_host_admission"} else {"no_current_execution_entitlement"}}),
                )
            }
            Command::AuthorizeFiles { request } => {
                require(request.file.is_some(), "permission_denied")?;
                let authorization = self.authorize_host_action(&actor, request.clone(), time)?;
                Ok(json!({"request":request,"authorization":authorization}))
            }
            Command::AuthorizeInventory { request, preparation_revision } => {
                require(request.action == "inventory.read", "permission_denied")?;
                // dispatch authenticated the current session and its socket
                // peer above. Derive the adopted profile from this same state
                // before signing. Keep the ordinary inventory reply unchanged.
                let profile = preparation_revision.map(|revision|
                    self.preparation_profile(&actor, &a, revision, &request.target)).transpose()?;
                let authorization = self.authorize_host_action(&actor, request.clone(), time)?;
                let mut reply = json!({"request":request,"authorization":authorization});
                if let Some(profile) = profile { reply["configuration"] = profile; }
                Ok(reply)
            }
            Command::PrepareLink {
                profile,
                evidence,
                context,
            } => {
                require(
                    application == Some(context.frontend.as_str()),
                    "authentication",
                )?;
                require(self.local_session_record(&actor).is_none(), "permission_denied")?;
                self.pending_links.retain(|_, (_, p)| {
                    p.expires_ms > time.now_ms.saturating_add(time.uncertainty_ms)
                });
                require(self.pending_links.len() < 32, "backpressure")?;
                let mut proof =
                    self.prove_login(&profile, &canonical(&value(evidence)?)?, &context, credential_time)?;
                proof.expires_ms = proof.expires_ms.min(time.now_ms.saturating_add(300_000));
                let transaction = random_id()?;
                self.pending_links
                    .insert(transaction.clone(), (a.principal, proof));
                Ok(json!({"transaction":transaction}))
            }
            Command::ConfirmOwnLink {
                request_id,
                expected_revision,
                transaction,
                replace,
            } => {
                require(
                    time.now_ms.saturating_sub(a.authenticated_ms) <= 300_000,
                    "fresh_principal_proof_required",
                )?;
                let digest = Self::body(
                    "confirm-own-link",
                    &json!({"transaction":transaction,"replace":replace,"principal":a.principal}),
                )?;
                if let Some(r) =
                    self.prior(&a.principal, &request_id, expected_revision, &digest)?
                {
                    return value(r);
                }
                let (owner, proof) = self
                    .pending_links
                    .get(&transaction)
                    .ok_or("authentication")?;
                require(*owner == a.principal, "authentication")?;
                let mutation = Mutation::LinkLogin {
                    principal: a.principal.clone(),
                    proof: proof.clone(),
                    replace,
                    owner_recovery_reason: None,
                };
                let mut next = self.candidate(time)?;
                let objects = apply(&mut next, &a, &mutation, self.verifier.as_ref(), time)?;
                last_path_guard(&next, time)?;
                let result = self.commit(
                    next,
                    &a.principal,
                    &request_id,
                    expected_revision,
                    &digest,
                    objects,
                )?;
                self.pending_links.remove(&transaction);
                value(result)
            }
            Command::Inspect {
                view,
                principal,
                after,
            } => self.inspect_service(
                &actor,
                &a,
                &view,
                principal.as_deref(),
                after.as_deref(),
                time,
            ),
            Command::DeriveInstalledProfile { source, principal } => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(&self.store.state, "policy.manage")?;
                a.require(&self.store.state, "hosts.enroll")?;
                let profile=installed_profile::derive(&self.store.state,&source,&principal)?;
                Ok(json!({"schema":"climax.installed-profile-result/1", "revision":self.store.state.installation.control_revision,
                    "profile":profile,"source_sha256":hash(&canonical(&serde_json::to_value(source).map_err(|_|"schema_invalid")?)?)}))
            }
            Command::ValidateConfiguration { configuration } => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(&self.store.state, "policy.manage")?;
                configuration.validate(&self.store.state)?;
                Ok(json!({"schema":"climax.configuration-validation/1", "valid":true,
                    "revision":self.store.state.installation.control_revision,
                    "connections":configuration.connections.keys().collect::<Vec<_>>() }))
            }
            Command::Manage {
                request_id,
                expected_revision,
                mutation,
            } => {
                let mutation = match mutation {
                    ManagementCommand::LinkLogin {
                        principal,
                        profile,
                        evidence,
                        context,
                        replace,
                        owner_recovery_reason,
                    } => {
                        let mut proof = self.prove_login(
                            &profile,
                            &canonical(&value(evidence)?)?,
                            &context,
                            credential_time,
                        )?;
                        let m = self.store.state.eligible(&principal)?;
                        if proof.profile["token_type"] == "cloudflare-access-service/1" {
                            require(m.principal["kind"] == "service", "authentication")?;
                        }
                        if proof.profile["token_type"] == "cloudflare-access-human/1" {
                            require(m.principal["kind"] == "human", "authentication")?;
                        }
                        // Stable proof identity for this exact authenticated management
                        // request, including after a lost reply/restart. No bearer stored.
                        proof.nonce = hash(&canonical(
                            &json!({"domain":"climax.link-request-proof/1","actor":a.principal,"request_id":request_id,"profile":proof.profile,"account":proof.account,"context":proof.context,"issued":proof.issued_ms,"expires":proof.expires_ms,"ceiling":proof.ceiling}),
                        )?);
                        Mutation::LinkLogin {
                            principal,
                            proof,
                            replace,
                            owner_recovery_reason,
                        }
                    }
                    ManagementCommand::EnableSessionContinuity => Mutation::EnableSessionContinuity,
                    ManagementCommand::EnableIndexedSessionContinuity => Mutation::EnableIndexedSessionContinuity,
                    ManagementCommand::ReplaceGroup { group } => Mutation::ReplaceGroup { group },
                    ManagementCommand::RetireGroup { group } => Mutation::RetireGroup { group },
                    ManagementCommand::AuthorizeProfile { profile, profile_sha256 } => Mutation::AuthorizeProfile { profile, profile_sha256 },
                    ManagementCommand::AuthorizeConnection { connection } => Mutation::AuthorizeConnection { connection },
                    ManagementCommand::Configure { configuration } => Mutation::Configure { configuration },
                    ManagementCommand::ConfigurationApplied { component, desired_revision, error } => Mutation::ConfigurationApplied { component, desired_revision, error },
                    ManagementCommand::CreatePrincipal { kind, display_name } => {
                        Mutation::CreatePrincipal { kind, display_name }
                    }
                    ManagementCommand::PrincipalLifecycle { principal, status } => {
                        Mutation::PrincipalLifecycle { principal, status }
                    }
                    ManagementCommand::MembershipLifecycle { principal, status } => {
                        Mutation::MembershipLifecycle { principal, status }
                    }
                    ManagementCommand::RevokeLogin { link } => Mutation::RevokeLogin { link },
                    ManagementCommand::AddProvider { profile } => Mutation::AddProvider { profile },
                    ManagementCommand::RotateProvider {
                        profile,
                        overlap_until_ms,
                    } => Mutation::RotateProvider {
                        profile,
                        overlap_until_ms,
                    },
                    ManagementCommand::ReplaceProvider {
                        old_profile,
                        successor,
                    } => Mutation::ReplaceProvider {
                        old_profile,
                        successor,
                    },
                    ManagementCommand::RetireProvider { profile } => {
                        Mutation::RetireProvider { profile }
                    }
                    ManagementCommand::AdmitLocalApplication { admission } => Mutation::AdmitLocalApplication { admission },
                    ManagementCommand::RevokeLocalApplication { admission } => Mutation::RevokeLocalApplication { admission },
                    ManagementCommand::ApplicationGeneration {
                        application,
                        generation,
                    } => Mutation::ApplicationGeneration {
                        application,
                        generation,
                    },
                    ManagementCommand::AssignAccess { binding } => {
                        Mutation::AssignAccess { binding }
                    }
                    ManagementCommand::RevokeAccess { binding } => {
                        Mutation::RevokeAccess { binding }
                    }
                    ManagementCommand::CreateEntitlement { entitlement } => {
                        Mutation::CreateEntitlement { entitlement }
                    }
                    ManagementCommand::RevokeEntitlement { entitlement } => {
                        Mutation::RevokeEntitlement { entitlement }
                    }
                    ManagementCommand::BeginHostEnrollment {
                        target,
                        evidence_key,
                        expires_ms,
                    } => Mutation::BeginHostEnrollment {
                        target,
                        evidence_key,
                        expires_ms,
                    },
                    ManagementCommand::RegisterHost { registration } => {
                        Mutation::RegisterHost { registration }
                    }
                    ManagementCommand::RevokeHost { host } => Mutation::RevokeHost { host },
                    ManagementCommand::SetMode {
                        mode,
                        offline_window_ms,
                    } => Mutation::SetMode {
                        mode,
                        offline_window_ms,
                    },
                    ManagementCommand::RevokeSession { verifier } => {
                        Mutation::RevokeSession { verifier }
                    }
                    ManagementCommand::EnterMaintenance { reason } => {
                        Mutation::EnterMaintenance { reason }
                    }
                    ManagementCommand::PrepareRelocation { reason } => {
                        Mutation::PrepareRelocation { reason }
                    }
                };
                value(self.manage(&actor, &request_id, expected_revision, mutation, time)?)
            }
            Command::Logout {
                request_id,
                expected_revision,
            } => value(self.logout(&actor, &request_id, expected_revision, time)?),
            Command::AuthorizeRetryQuery { query } => {
                let admission=self.authorize_retry_query(&actor,&query,time)?;
                Ok(json!({"admission":admission,"subject":self.online_actor(&actor,time)?["subject"]}))
            }
            Command::AuthorizeRetryOwner { query,context } => self.authorize_retry_owner(&actor,&query,&context,time),
            Command::AuthorizeOperation {
                mut request,
                history,
            } => {
                require(request.get("actor").is_none(), "actor_assertion_forbidden")?;
                request.as_object_mut().ok_or("schema_invalid")?.insert(
                    "actor".into(),
                    self.online_actor(&actor, time)?["subject"].clone(),
                );
                let record = climax_contracts::native::Record::from_value(
                    request.clone(),
                    "ingress-control",
                )?;
                let authorization = self.authorize_operation(&actor, &record, &history, time)?;
                // Only after S3 authenticated the original host history. This
                // backend-only projection additionally binds Workspace isolation.
                let verified_history = parse(&history.payload)?;
                Ok(
                    json!({"request":request,"authorization":authorization.value(),"context":{"target":verified_history["target"],"workspace":verified_history["workspace"]}}),
                )
            }
            Command::AuthorizeExecution { mut request } => {
                // Frontends choose workload/resource, never a native identity.
                let i = request
                    .get_mut("target_identity")
                    .and_then(Value::as_object_mut)
                    .ok_or("schema_invalid")?;
                require(
                    [
                        "principal",
                        "principal_generation",
                        "membership_revision",
                        "authority_generation",
                    ]
                    .iter()
                    .all(|k| !i.contains_key(*k)),
                    "actor_assertion_forbidden",
                )?;
                let authenticated = self.online_actor(&actor, time)?;
                i.insert("principal".into(), authenticated["subject"].clone());
                i.insert(
                    "principal_generation".into(),
                    authenticated["principal_generation"].clone(),
                );
                i.insert(
                    "membership_revision".into(),
                    authenticated["membership_revision"].clone(),
                );
                i.insert(
                    "authority_generation".into(),
                    json!(
                        self.store
                            .state
                            .installation
                            .authority_generation
                            .to_string()
                    ),
                );
                let retry = request
                    .get_mut("retry")
                    .and_then(Value::as_object_mut)
                    .ok_or("schema_invalid")?;
                require(
                    !retry.contains_key("principal"),
                    "actor_assertion_forbidden",
                )?;
                retry.insert("principal".into(), authenticated["subject"].clone());
                let record = climax_contracts::native::Record::from_value(
                    request.clone(),
                    "public-request",
                )?;
                let evidence = self.authorize_execution(&actor, &record, None, None, time)?;
                Ok(json!({"request":request,"authorization":evidence.value()}))
            }
            _ => Err("permission_denied"),
        }
    }
    fn inspect_service(
        &mut self,
        actor: &Actor,
        a: &CurrentActor,
        view: &str,
        principal: Option<&str>,
        after: Option<&str>,
        time: Time,
    ) -> Result<Value> {
        let s = &self.store.state;
        match view {
            "current_principal" => {
                current_principal(s, a)
            }
            "groups" => {
                a.require(s, "access.assign")?;
                page(s.groups.iter().filter(|(_, g)| principal.is_none_or(|p| g.definition.members.contains(p)))
                    .map(|(id, g)| (id.as_str(), groups::view(g))), after, s.installation.control_revision)
            }
            "self" => {
                let m = s.eligible(&a.principal)?;
                let actions: BTreeSet<_> = ACTIONS
                    .iter().chain(FILE_ACTIONS)
                    .copied()
                    .filter(|action| a.ceiling.contains(*action) && s.allows(&a.principal, action))
                    .collect();
                let active_execution = |id: &String, b: &Value| {
                    a.ceiling.contains("execution.submit")
                        && !s.revoked_access.contains(id)
                        && !s.revalidation_required.contains(id)
                        && b["subject"] == s.subject(&a.principal)
                        && contains(&b["actions"], "execution.submit")
                };
                let has_permission = s.access.iter().any(|(id, b)| active_execution(id, b));
                let has_entitlement = s
                    .access
                    .iter()
                    .filter(|(id, b)| active_execution(id, b))
                    .any(|(_, b)| {
                        s.entitlements.iter().any(|(id, e)| {
                            contains(&b["entitlement_ids"], id)
                                && !e.revoked
                                && e.contract["subject"] == s.subject(&a.principal)
                                && climax_contracts::validity::entitlement(&e.contract).is_ok_and(|v|
                                    v.contains(0, time.now_ms, time.uncertainty_ms).is_ok())
                        })
                    });
                Ok(
                    json!({"revision":s.installation.control_revision,"display_name":m.principal["display_name"],"actions":actions,"execution":{"assigned":has_permission&&has_entitlement,"reason":if !has_permission{"permission_denied"}else if !has_entitlement{"execution_entitlement_required"}else{"requires_current_host_admission"}}}),
                )
            }
            "connection_configuration" => {
                let session = self.local_session_record(actor).ok_or("authentication")?;
                let config = s.configuration.as_ref().ok_or("config_missing")?;
                let (id,c) = config.desired.connections.iter().find(|(_,c)| c.application == session.application).ok_or("config_connection_denied")?;
                require(c.principal == a.principal && c.enabled, "config_connection_denied")?;
                Ok(json!({"revision":config.desired_revision,"connection":id,
                    "profile_id":c.profile,"profile":config.desired.profiles[&c.profile],"diagnostics":config.desired.diagnostics}))
            }
            "configuration_removed" => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(s, "policy.manage")?;
                require(principal.is_none(), "schema_invalid")?;
                let revision=s.installation.control_revision;
                let Some(c)=s.configuration.as_ref() else {
                    require(after.is_none(), "stale_revision")?;
                    return Ok(json!({"revision":revision,"items":[],"next":null}));
                };
                use std::ops::Bound::{Excluded,Unbounded};
                let start=if let Some(cursor)=after {
                    let (at,id)=cursor.split_once(':').ok_or("schema_invalid")?;
                    require(at==revision.to_string(),"stale_revision")?;
                    require(c.components.contains_key(id) && !c.desired.connections.contains_key(id),"schema_invalid")?;
                    Excluded(id)
                } else {Unbounded};
                let rows=c.components.range::<str,_>((start,Unbounded))
                    .filter(|(id,_)|!c.desired.connections.contains_key(*id))
                    .map(|(id,status)|(id.as_str(),json!(status)));
                let mut result=page(rows,None,revision)?;
                if let Some(id)=result["next"].as_str() {result["next"]=json!(format!("{revision}:{id}"));}
                Ok(result)
            }
            "configuration" | "configuration_active" => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(s, "policy.manage")?;
                let mut config=if view=="configuration_active" {
                    require(after.is_none() && principal.is_none(),"schema_invalid")?;
                    s.configuration.as_ref().map(|c| -> Result<_> {
                        let components=c.desired.connections.keys().map(|id|
                            Ok((id.clone(),c.components.get(id).ok_or("recovery_required")?.clone())))
                            .collect::<Result<_>>()?;
                        Ok(configuration::ManagedConfiguration{desired_revision:c.desired_revision,
                            desired:c.desired.clone(),components})
                    }).transpose()?
                } else {s.configuration.clone()};
                if let Some(c)=&mut config {for (id,status) in &mut c.components {
                    // Project the durable fence on this authenticated snapshot only.
                    // Neither an application nor a management error can set this code.
                    if let Some(connection)=c.desired.connections.get(id) {
                        configuration::project_retirement(s,connection,status);
                        if connection.enabled && status.runtime_digest.is_none() {
                            status.applied_revision=None;
                        }
                    }
                }}
                Ok(json!({"revision":s.installation.control_revision,"configuration":config}))
            }
            "local_admissions" => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(s, "policy.manage")?;
                page(s.local_admissions.iter().map(|(id,v)| (id.as_str(),json!(v))),after,s.installation.control_revision)
            }
            "installation" => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                value(self.inspect_installation(actor, time)?)
            }
            // The host consent contract needs the exact current policy identity,
            // not disclosure of the policy image or a caller-chosen digest.
            "enrollment" => {
                a.require(s, "hosts.enroll")?;
                Ok(json!({"authority_id":s.installation.authority_id,
                    "authority_generation":s.installation.authority_generation.to_string(),
                    "control_revision":s.installation.control_revision.to_string(),
                    "policy_semantics":s.installation.semantics,
                    "policy_digest":hash(&climax_contracts::authorization::snapshot_bytes(&s.policy())?)}))
            }
            "principals" => {
                a.require(s, "users.manage")?;
                page(
                    s.members.iter().map(|(id, m)| {
                        (
                            id.as_str(),
                            json!({"principal":m.principal,"membership":m.membership}),
                        )
                    }),
                    after,
                    s.installation.control_revision,
                )
            }
            "access" => {
                let principal = principal.ok_or("schema_invalid")?;
                if principal != a.principal {
                    a.require(s, "access.assign")?;
                }
                page(s.access.iter().filter(|(_,b)| b["subject"] == s.subject(principal)).map(|(id,b)| (id.as_str(),json!({"binding":b,"revoked":s.revoked_access.contains(id),"requires_revalidation":s.revalidation_required.contains(id)}))),after,s.installation.control_revision)
            }
            "providers" => {
                a.require(s, "policy.manage")?;
                page(
                    s.profiles.iter().map(|(id, p)| (id.as_str(), json!(p))),
                    after,
                    s.installation.control_revision,
                )
            }
            "links" => {
                a.require(s, "users.manage")?;
                page(s.links.iter().map(|(id,l)| (id.as_str(),json!({"id":id,"subject":l["subject"],"generation":l["generation"],"status":l["status"],"profile_ids":l["profile_ids"]}))),after,s.installation.control_revision)
            }
            "entitlements" => {
                a.require(s, "access.assign")?;
                page(
                    s.entitlements.iter().map(|(id, e)| (id.as_str(), json!(e))),
                    after,
                    s.installation.control_revision,
                )
            }
            "session_continuity" => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(s, "policy.manage")?;
                require(principal.is_none() && after.is_none(), "schema_invalid")?;
                Ok(json!({"schema":"climax.session-continuity-observation/1",
                    "control_revision":s.installation.control_revision,"actor":a.principal,
                    "version":s.session_continuity_version,
                    "fence_revision":s.session_continuity_revision}))
            }
            "sessions" => {
                a.require(s, "policy.manage")?;
                page(s.sessions.iter().map(|(id,v)| (id.as_str(),json!({"id":id,"principal_id":v.principal_id,"application":v.application,"expires_ms":v.expires_ms,"revoked":v.revocation_revision.is_some()}))),after,s.installation.control_revision)
            }
            "hosts" => {
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(s, "hosts.enroll")?;
                let mut rows=Vec::new();
                for (id,h) in &s.hosts {
                    let mut value=json!(h);
                    let expiry=self.store.policy_lease_expiry(&h.registration.enrollment["target"],&self.signing)?;
                    value["last_evidence_expiry_ms"]=json!(h.last_evidence_expiry_ms.into_iter().chain(expiry).max());
                    rows.push((id.as_str(),value));
                }
                page(rows.into_iter(),after,s.installation.control_revision)
            }
            "application_generation" => {
                // Inspect uses its optional selector for one specific subject,
                // as in the host publication view. Do not enumerate admissions.
                require(matches!(actor.authentication, Authentication::Local { .. }), "local_operator_required")?;
                a.require(s, "policy.manage")?;
                let application = principal.ok_or("schema_invalid")?;
                scalar(application, "id")?;
                require(after.is_none(), "schema_invalid")?;
                Ok(json!({"application":application, "generation":s.applications.get(application),
                    "revision":s.installation.control_revision}))
            }
            "application" => {
                value(self.inspect_application(actor, principal.ok_or("schema_invalid")?, time)?)
            }
            _ => Err("schema_invalid"),
        }
    }
}
pub(super) fn current_principal(s: &State, actor: &CurrentActor) -> Result<Value> {
    let member = s.eligible(&actor.principal)?;
    Ok(json!({"revision":s.installation.control_revision,
        "principal":member.principal,"membership":member.membership}))
}

// Pagination bounds disclosure/transport, never retained security history. The
// cursor is an exclusive stable key, not a second authority or snapshot token.
pub(super) fn page<'a>(
    rows: impl Iterator<Item = (&'a str, Value)>,
    after: Option<&str>,
    revision: u64,
) -> Result<Value> {
    let mut items = Vec::new();
    let mut last = None;
    let mut next = None;
    for (id, v) in rows.filter(|(id, _)| after.is_none_or(|a| *id > a)) {
        if items.len() == 16 {
            next = last;
            break;
        }
        let row = json!({"id":id,"value":v});
        items.push(row);
        if canonical(&json!({"items":items,"next":id,"revision":revision}))
            .map_or(true, |b| b.len() > MAX_FRAME - 1024)
        {
            items.pop();
            require(!items.is_empty(), "backpressure")?;
            next = last;
            break;
        }
        last = Some(id.to_owned());
    }
    Ok(json!({"items":items,"next":next,"revision":revision}))
}
/// One bounded frame per connection; no logs, generic command interpreter or
/// request-selected paths. Canonical JSON is checked before typed decoding.
pub fn serve_one(
    core: &mut ControlAuthority,
    stream: &mut UnixStream,
    lane: Lane<'_>,
    time: Time,
) -> Result<()> {
    serve_one_with_clock(core, stream, lane, || Ok(time))
}
/// Production samples trusted time after the bounded read, before authentication.
pub fn serve_one_with_clock(
    core: &mut ControlAuthority,
    stream: &mut UnixStream,
    lane: Lane<'_>,
    clock: impl FnOnce() -> Result<Time>,
) -> Result<()> {
    let peer = LocalPeer::from_stream(stream)?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| "transport")?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| "transport")?;
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).map_err(|_| "transport")?;
    let size = u32::from_be_bytes(length) as usize;
    require(size > 0 && size <= MAX_FRAME, "backpressure")?;
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).map_err(|_| "transport")?;
    let response = dispatch_frame_with_clock(core, &peer, lane, &mut bytes, clock);
    bytes.fill(0);
    let mut bytes = response?;
    let result = stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(&bytes))
        .map_err(|_| "transport");
    bytes.fill(0);
    result
}

/// Complete bounded frame only. The transport owns all reads and writes; this
/// synchronous call alone borrows the original canonical Authority. Production
/// resamples endpoint custody, kernel peer identity and time at this boundary.
pub fn dispatch_frame_with_clock(
    core: &mut ControlAuthority,
    peer: &LocalPeer,
    lane: Lane<'_>,
    bytes: &mut [u8],
    clock: impl FnOnce() -> Result<Time>,
) -> Result<Vec<u8>> {
    require(!bytes.is_empty() && bytes.len() <= MAX_FRAME, "backpressure")?;
    let mut correlation=None;
    let result = parse(bytes)
        .and_then(|v| serde_json::from_value::<Request>(v).map_err(|_| "schema_invalid"))
        .and_then(|r| {
            if let Some(id)=&r.correlation_id {scalar(id,"id")?;correlation=Some(id.clone());}
            core.dispatch(peer, lane, r, clock()?)
        });
    bytes.fill(0);
    let mut response = match result {
        Ok(v) => json!({"ok":v}),
        Err(code) => json!({"error":code}),
    };
    if let Some(id)=correlation {response["correlation_id"]=json!(id);}
    let bytes = canonical(&response)?;
    require(bytes.len() <= MAX_FRAME, "backpressure")?;
    Ok(bytes)
}

/// Own original management receipt lookup. This has no mutation/replay effect.
pub(super) fn management_receipt(state:&State,actor:&Actor,request_id:&str,time:Time)->Result<Value> {
    let current=authenticate(state,actor,time)?;
    require(matches!(actor.authentication,Authentication::Local { .. }),"local_operator_required")?;
    scalar(request_id,"id")?;
    Ok(json!({"revision":state.installation.control_revision,
        "result":state.results.get(&State::result_key(&current.principal,request_id))}))
}
