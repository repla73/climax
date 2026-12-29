use super::*;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    Service,
}
/// Typed protected-core operations. Native contract fields are validated by S1;
/// no arbitrary table, database path, actor ID, or signing key is accepted here.
#[derive(Clone, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Mutation {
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
        proof: LoginProof,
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
impl Mutation {
    pub(super) fn reduces_authority(&self, old: &State, next: &State) -> bool {
        // Projections can withdraw rights and add replacements in the same
        // CAS. A net count of active grants would miss these reductions.
        let revision = next.installation.control_revision;
        matches!(self, Self::RevokeAccess { .. } | Self::RevokeEntitlement { .. }
            | Self::RevokeHost { .. } | Self::RevokeSession { .. } | Self::RevokeLogin { .. }
            | Self::RevokeLocalApplication { .. } | Self::RetireGroup { .. } | Self::RetireProvider { .. }
            | Self::LinkLogin { replace: Some(_), .. } | Self::ReplaceProvider { .. }
            | Self::RotateProvider { .. }
            | Self::EnterMaintenance { .. } | Self::PrepareRelocation { .. }
            | Self::PrincipalLifecycle { status: Lifecycle::Suspended | Lifecycle::Retired, .. }
            | Self::MembershipLifecycle { status: Lifecycle::Suspended | Lifecycle::Retired, .. })
            || next.revoked_access.len() > old.revoked_access.len()
            || next.local_admissions.values().any(|a| a.revocation_revision == Some(revision))
            || next.sessions.values().any(|s| s.revocation_revision == Some(revision))
            || next.entitlements.iter().any(|(id, e)|
                e.revoked && old.entitlements.get(id).is_some_and(|previous| !previous.revoked))
            || matches!(self, Self::ApplicationGeneration { application, .. }
                if old.applications.contains_key(application))
            || matches!(self, Self::SetMode { .. } if old.installation.mode == Mode::BoundedOffline
                && (next.installation.mode == Mode::Online
                    || next.installation.offline_window_ms < old.installation.offline_window_ms))
    }
    pub(super) fn action(&self) -> &'static str {
        match self {
            Self::CreatePrincipal { .. }
            | Self::PrincipalLifecycle { .. }
            | Self::MembershipLifecycle { .. }
            | Self::LinkLogin { .. }
            | Self::RevokeLogin { .. } => "users.manage",
            Self::ReplaceGroup { .. }
            | Self::RetireGroup { .. }
            | Self::AuthorizeProfile { .. }
            | Self::AssignAccess { .. }
            | Self::RevokeAccess { .. }
            | Self::CreateEntitlement { .. }
            | Self::RevokeEntitlement { .. } => "access.assign",
            Self::BeginHostEnrollment { .. }
            | Self::RegisterHost { .. }
            | Self::RevokeHost { .. } => "hosts.enroll",
            _ => "policy.manage",
        }
    }
}
pub(super) fn require_local_operator(s:&State,actor:&Actor,current:&CurrentActor)->Result<()> {
    require(matches!(actor.authentication,Authentication::Local { .. }) && s.owner(&current.principal),"local_operator_required")
}
pub(super) fn create_member(s: &mut State, kind: PrincipalKind, name: &str) -> Result<String> {
    let id = random_id()?;
    require(!s.members.contains_key(&id), "identity_conflict")?;
    let principal = json!({"schema":"climax.principal/1","subject":s.subject(&id),"kind":kind,"status":"active","generation":"1","display_name":name});
    native(&principal, "principal")?;
    s.members.insert(id.clone(),Member{principal,membership:json!({"schema":"climax.membership/1","subject":s.subject(&id),"status":"eligible","revision":s.installation.control_revision.to_string()})});
    Ok(id)
}
pub(super) fn add_owner(s: &mut State, principal: &str) -> Result<()> {
    let id = random_id()?;
    s.access.insert(id.clone(),json!({"schema":"climax.access-binding/1","id":id,"subject":s.subject(principal),"revision":s.installation.control_revision.to_string(),"resource":{"kind":"installation","authority_id":s.installation.authority_id},"actions":ADMIN,"initiator":"any","entitlement_ids":[],"assignable_actions":ACTIONS}));
    Ok(())
}
pub(super) fn add_link(
    s: &mut State,
    principal: &str,
    account: Value,
    profiles: Vec<String>,
    context: &str,
    provenance: &str,
) -> Result<String> {
    let previous = s
        .links
        .values()
        .filter(|l| l["account"] == account)
        .collect::<Vec<_>>();
    require(
        previous
            .iter()
            .all(|l| l["subject"] == s.subject(principal) && l["status"] == "revoked"),
        "account_conflict",
    )?;
    let generation = previous
        .iter()
        .map(|l| number(&l["generation"]))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .max()
        .unwrap_or(0)
        + 1;
    let id = random_id()?;
    s.links.insert(id.clone(),json!({"schema":"climax.login-link/1","id":id,"subject":s.subject(principal),"generation":generation.to_string(),"status":"active","account":account,"profile_ids":profiles,"context_digest":context,"provenance_digest":provenance}));
    Ok(id)
}
fn invalidate_profile(s: &mut State, id: &str, retire: bool) {
    s.revoke_sessions(None, Some(id), None);
    if retire {
        s.profiles.get_mut(id).unwrap().retired = true;
        for l in s.links.values_mut() {
            if contains(&l["profile_ids"], id) {
                l["status"] = json!("revoked");
                l["generation"] = json!((number(&l["generation"]).unwrap() + 1).to_string());
            }
        }
    }
}
fn target_guard(s: &State, actor: &CurrentActor, principal: &str) -> Result<()> {
    require(s.members.contains_key(principal), "not_admitted")?;
    require(
        !s.retained_privilege(principal) || s.owner(&actor.principal),
        "permission_denied",
    )
}
fn unaffected(actor: &CurrentActor, profile: &str) -> Result<()> {
    require(
        actor.profile.as_deref() != Some(profile),
        "unaffected_authentication_required",
    )
}
fn profile_candidate(
    s: &State,
    p: &Value,
    verifier: &dyn ProviderVerifier,
    provenance: &str,
) -> Result<()> {
    native(p, "provider-profile")?;
    require(
        p["provenance"] == provenance
            && p["mechanism"] != "native_local"
            && p["generation"] == "1"
            && !s.profiles.contains_key(string(&p["id"])?),
        "profile_conflict",
    )?;
    verifier.validate_profile(p)
}
fn install_profile(s: &mut State, p: Value) -> Result<String> {
    let id = string(&p["id"])?.to_owned();
    s.profiles.insert(
        id.clone(),
        Profile {
            contract: p,
            retired: false,
            successor: None,
            changed_revision: s.installation.control_revision,
            overlap_expires_ms: None,
        },
    );
    Ok(id)
}
fn scope_contains(parent: &Value, child: &Value, authority: &str) -> bool {
    climax_contracts::authorization::scope_contains(parent, child, authority, None)
}

fn delegable(s: &State, actor: &CurrentActor, binding: &Value) -> bool {
    // A role grants delegation policy, never a missing credential scope. This
    // applies to grant actions, onward delegation and execution references alike.
    if !["actions", "assignable_actions"].iter().all(|field| {
        strings(&binding[*field])
            .is_ok_and(|actions| actions.iter().all(|a| actor.ceiling.contains(*a)))
    }) || (!binding["entitlement_ids"]
        .as_array()
        .is_some_and(Vec::is_empty)
        && !actor.ceiling.contains("execution.submit"))
    {
        return false;
    }
    if s.owner(&actor.principal) {
        return true;
    }
    s.access.iter().any(|(id, b)| {
        !s.revoked_access.contains(id)
            && !s.revalidation_required.contains(id)
            && b["subject"] == s.subject(&actor.principal)
            && scope_contains(
                &b["resource"],
                &binding["resource"],
                &s.installation.authority_id,
            )
            && (b["initiator"] == "any" || binding["initiator"] == "self")
            && strings(&binding["actions"]).is_ok_and(|aa| {
                aa.iter()
                    .all(|a| contains(&b["assignable_actions"], a) && actor.ceiling.contains(*a))
            })
            && strings(&binding["assignable_actions"])
                .is_ok_and(|aa| aa.iter().all(|a| contains(&b["assignable_actions"], a)))
            && strings(&binding["entitlement_ids"]).is_ok_and(|ee| {
                ee.iter().all(|id| {
                    s.entitlements.get(*id).is_some_and(|e| {
                        strings(&b["entitlement_ids"]).is_ok_and(|owned| {
                            owned.iter().any(|old| {
                                s.entitlements.get(*old).is_some_and(|o| {
                                    !o.revoked
                                        && !e.revoked
                                        && entitlement_narrows(&o.contract, &e.contract)
                                })
                            })
                        })
                    })
                })
            })
    })
}
fn entitlement_narrows(parent: &Value, child: &Value) -> bool {
    // Deliberately exact bounds: no union or inferred filesystem containment.
    parent["bounds"] == child["bounds"]
        && parent["resource"] == child["resource"]
        && parent["target"] == child["target"]
        && (parent["approval"] == "standing" || child["approval"] == "exact_plan")
        && number(&child["not_before_ms"]).unwrap_or(0)
            >= number(&parent["not_before_ms"]).unwrap_or(u64::MAX)
        && climax_contracts::validity::entitlement(child).is_ok_and(|c|
            climax_contracts::validity::entitlement(parent).is_ok_and(|p| c.narrows(&p)))
}
fn entitlement_delegable(s: &State, actor: &CurrentActor, entitlement: &Value) -> bool {
    actor.ceiling.contains("execution.submit")
        && (s.owner(&actor.principal)
            || s.access.iter().any(|(id, b)| {
                !s.revoked_access.contains(id)
                    && !s.revalidation_required.contains(id)
                    && b["subject"] == s.subject(&actor.principal)
                    && contains(&b["assignable_actions"], "execution.submit")
                    && scope_contains(
                        &b["resource"],
                        &entitlement["resource"],
                        &s.installation.authority_id,
                    )
                    && strings(&b["entitlement_ids"]).is_ok_and(|ids| {
                        ids.iter().any(|id| {
                            s.entitlements.get(*id).is_some_and(|e| {
                                !e.revoked && entitlement_narrows(&e.contract, entitlement)
                            })
                        })
                    })
            }))
}
pub(super) fn authorize(s: &State, actor: &CurrentActor, mutation: &Mutation) -> Result<()> {
    match mutation {
        Mutation::EnableSessionContinuity | Mutation::EnableIndexedSessionContinuity => require(s.owner(&actor.principal), "permission_denied"),
        Mutation::AssignAccess { binding } => {
            require(delegable(s, actor, binding), "permission_denied")
        }
        Mutation::RevokeAccess { binding } => require(
            s.access
                .get(binding)
                .is_some_and(|b| delegable(s, actor, b)),
            "permission_denied",
        ),
        Mutation::CreateEntitlement { entitlement } => require(
            entitlement_delegable(s, actor, entitlement),
            "permission_denied",
        ),
        Mutation::RevokeEntitlement { entitlement } => require(
            s.entitlements.get(entitlement).is_some_and(|e| {
                s.owner(&actor.principal) || e.contract["subject"] == s.subject(&actor.principal)
            }),
            "permission_denied",
        ),
        Mutation::RotateProvider { profile, .. } => unaffected(actor, string(&profile["id"])?),
        Mutation::RetireProvider { profile } => unaffected(actor, profile),
        Mutation::ReplaceProvider { old_profile, .. } => unaffected(actor, old_profile),
        Mutation::LinkLogin { principal, .. } if principal != &actor.principal => target_guard(s, actor, principal),
        Mutation::RevokeLogin { link } => target_guard(
            s,
            actor,
            string(&s.links.get(link).ok_or("authentication")?["subject"]["principal_id"])?,
        ),
        Mutation::PrincipalLifecycle { principal, .. }
        | Mutation::MembershipLifecycle { principal, .. } => target_guard(s, actor, principal),
        _ => Ok(()),
    }
}
pub(super) fn advance_application(s: &mut State, application: &str, generation: u64) -> Result<Vec<String>> {
    scalar(application, "id")?;
    require(s.applications.get(application).copied().unwrap_or(0).checked_add(1) == Some(generation),
        "stale_generation")?;
    s.applications.insert(application.to_owned(), generation);
    for session in s.sessions.values_mut().filter(|v| v.application == application) {
        session.revocation_revision.get_or_insert(s.installation.control_revision);
    }
    Ok(vec![application.to_owned()])
}

pub(super) fn apply(
    s: &mut State,
    actor: &CurrentActor,
    mutation: &Mutation,
    verifier: &dyn ProviderVerifier,
    time: Time,
) -> Result<Vec<String>> {
    let rev = s.installation.control_revision;
    match mutation {
        Mutation::ReplaceGroup { group } => groups::replace(s, actor, group, verifier, time),
        Mutation::RetireGroup { group } => groups::retire(s, actor, group, verifier, time),
        Mutation::AuthorizeProfile { profile, profile_sha256 } => configuration::authorize_profile(s, actor, profile, profile_sha256, verifier, time),
        Mutation::AuthorizeConnection { connection } => configuration::authorize_connection(s, actor, connection, verifier, time),
        Mutation::Configure { configuration } => configuration::replace(s, configuration, actor, verifier, time),
        Mutation::ConfigurationApplied { component, desired_revision, error } => configuration::applied(s, component, *desired_revision, error),
        Mutation::CreatePrincipal { kind, display_name } => {
            Ok(vec![create_member(s, *kind, display_name)?])
        }
        Mutation::PrincipalLifecycle { principal, status }
        | Mutation::MembershipLifecycle { principal, status } => {
            target_guard(s, actor, principal)?;
            let m = s.members.get_mut(principal).ok_or("not_admitted")?;
            let is_principal = matches!(mutation, Mutation::PrincipalLifecycle { .. });
            let record = if is_principal {
                &mut m.principal
            } else {
                &mut m.membership
            };
            require(record["status"] != "retired", "retired")?;
            record["status"] = json!(match status {
                Lifecycle::Active =>
                    if is_principal {
                        "active"
                    } else {
                        "eligible"
                    },
                Lifecycle::Suspended => "suspended",
                Lifecycle::Retired => "retired",
            });
            if is_principal {
                record["generation"] = json!((number(&record["generation"])? + 1).to_string());
            } else {
                record["revision"] = json!(rev.to_string());
            }
            s.revoke_sessions(Some(principal), None, None);
            if *status == Lifecycle::Retired {
                for l in s.links.values_mut() {
                    if l["subject"]["principal_id"] == *principal {
                        l["status"] = json!("revoked");
                        l["generation"] = json!((number(&l["generation"])? + 1).to_string());
                    }
                }
            }
            Ok(vec![principal.clone()])
        }
        Mutation::LinkLogin {
            principal,
            proof,
            replace,
            owner_recovery_reason,
        } => {
            if principal != &actor.principal {
                target_guard(s, actor, principal)?;
            }
            s.eligible(principal)?;
            proof.validate(s, time)?;
            if proof.profile["token_type"] == "cloudflare-access-service/1" {
                require(
                    s.eligible(principal)?.principal["kind"] == "service",
                    "authentication",
                )?;
            }
            if proof.profile["token_type"] == "cloudflare-access-human/1" {
                require(
                    s.eligible(principal)?.principal["kind"] == "human",
                    "authentication",
                )?;
            }
            let self_link = actor.principal == *principal
                && time.now_ms.saturating_sub(actor.authenticated_ms) <= 300_000;
            let owner_recovery = owner_recovery_reason
                .as_ref()
                .is_some_and(|r| !r.is_empty() && r.len() <= 1024)
                && s.owner(&actor.principal)
                && actor.profile.is_none();
            require(
                self_link || owner_recovery,
                "fresh_principal_proof_required",
            )?;
            if let Some(id) = replace {
                let old = s.links.get_mut(id).ok_or("authentication")?;
                require(
                    old["subject"]["principal_id"] == *principal && old["status"] == "active",
                    "authentication",
                )?;
                old["status"] = json!("revoked");
                old["generation"] = json!((number(&old["generation"])? + 1).to_string());
                s.revoke_sessions(None, None, Some(id));
            }
            let id = add_link(
                s,
                principal,
                proof.account.clone(),
                vec![string(&proof.profile["id"])?.into()],
                &proof.context.context_digest,
                &hash(&encode(proof)?),
            )?;
            require(s.used_proofs.insert(proof.nonce.clone()), "replay")?;
            Ok(vec![id])
        }
        Mutation::RevokeLogin { link } => {
            let l = s.links.get(link).ok_or("authentication")?;
            let p = string(&l["subject"]["principal_id"])?.to_owned();
            target_guard(s, actor, &p)?;
            let l = s.links.get_mut(link).unwrap();
            require(l["status"] == "active", "revoked")?;
            l["status"] = json!("revoked");
            l["generation"] = json!((number(&l["generation"])? + 1).to_string());
            s.revoke_sessions(None, None, Some(link));
            Ok(vec![link.clone()])
        }
        Mutation::AddProvider { profile } => {
            profile_candidate(s, profile, verifier, "policy_mutation")?;
            Ok(vec![install_profile(s, profile.clone())?])
        }
        Mutation::RotateProvider {
            profile,
            overlap_until_ms,
        } => {
            native(profile, "provider-profile")?;
            let id = string(&profile["id"])?;
            unaffected(actor, id)?;
            let old = s.profiles.get(id).ok_or("authentication")?;
            require(!old.retired, "retired")?;
            let mut a = old.contract.clone();
            let mut b = profile.clone();
            for k in ["generation", "public_keys", "verification_expires_ms"] {
                a.as_object_mut().unwrap().remove(k);
                b.as_object_mut().unwrap().remove(k);
            }
            require(
                a == b
                    && number(&profile["generation"])? == number(&old.contract["generation"])? + 1
                    && *overlap_until_ms > time.now_ms
                    && *overlap_until_ms <= number(&old.contract["verification_expires_ms"])?,
                "profile_conflict",
            )?;
            verifier.validate_profile(profile)?;
            // A rotation is either overlap or removal of expired overlap keys,
            // never an unreviewed issuer/client/context substitution.
            let old_keys = old.contract["public_keys"]
                .as_array()
                .ok_or("schema_invalid")?;
            let new_keys = profile["public_keys"].as_array().ok_or("schema_invalid")?;
            let overlapping = old_keys.iter().all(|k| new_keys.contains(k));
            require(
                if overlapping {
                    old.overlap_expires_ms.is_none_or(|end| *overlap_until_ms <= end)
                } else {
                    old.overlap_expires_ms.is_some_and(|end|
                        time.now_ms.checked_sub(time.uncertainty_ms).is_some_and(|earliest| earliest >= end))
                },
                "key_overlap_required",
            )?;
            let p = s.profiles.get_mut(id).unwrap();
            p.contract = profile.clone();
            p.changed_revision = rev;
            p.overlap_expires_ms = if overlapping {
                Some(*overlap_until_ms)
            } else {
                None
            };
            invalidate_profile(s, id, false);
            Ok(vec![id.into()])
        }
        Mutation::ReplaceProvider {
            old_profile,
            successor,
        } => {
            unaffected(actor, old_profile)?;
            require(
                s.profiles.get(old_profile).is_some_and(|p| !p.retired),
                "retired",
            )?;
            profile_candidate(s, successor, verifier, "policy_mutation")?;
            let new = install_profile(s, successor.clone())?;
            invalidate_profile(s, old_profile, true);
            s.profiles.get_mut(old_profile).unwrap().successor = Some(new.clone());
            Ok(vec![old_profile.clone(), new])
        }
        Mutation::RetireProvider { profile } => {
            unaffected(actor, profile)?;
            require(
                s.profiles.get(profile).is_some_and(|p| !p.retired),
                "retired",
            )?;
            invalidate_profile(s, profile, true);
            Ok(vec![profile.clone()])
        }
        Mutation::ApplicationGeneration {
            application,
            generation,
        } => advance_application(s, application, *generation),
        Mutation::AdmitLocalApplication { admission } => super::local_session::admit(s, admission, time),
        Mutation::RevokeLocalApplication { admission } => {
            let row = s.local_admissions.get_mut(admission).ok_or("not_admitted")?;
            require(row.revocation_revision.is_none(), "revoked")?;
            row.revocation_revision = Some(rev);
            for session in s.sessions.values_mut().filter(|v| v.local_admission.as_ref() == Some(admission)) { session.revocation_revision.get_or_insert(rev); }
            Ok(vec![admission.clone()])
        }
        Mutation::AssignAccess { binding } => {
            native(binding, "access-binding")?;
            let p = string(&binding["subject"]["principal_id"])?;
            s.eligible(p)?;
            require(
                binding["subject"] == s.subject(p)
                    && number(&binding["revision"])? == rev
                    && !s.access.contains_key(string(&binding["id"])?)
                    && delegable(s, actor, binding),
                "permission_denied",
            )?;
            require(
                p != actor.principal || s.owner(&actor.principal),
                "self_assignment_denied",
            )?;
            for id in strings(&binding["entitlement_ids"])? {
                require(
                    s.entitlements.get(id).is_some_and(|e| !e.revoked),
                    "revoked",
                )?;
            }
            let id = string(&binding["id"])?.to_owned();
            s.access.insert(id.clone(), binding.clone());
            Ok(vec![id])
        }
        Mutation::RevokeAccess { binding } => {
            let b = s.access.get(binding).ok_or("not_admitted")?;
            require(delegable(s, actor, b), "permission_denied")?;
            require(s.revoked_access.insert(binding.clone()), "revoked")?;
            s.revalidation_required.remove(binding);
            Ok(vec![binding.clone()])
        }
        Mutation::CreateEntitlement { entitlement } => {
            native(entitlement, "execution-entitlement")?;
            let p = string(&entitlement["subject"]["principal_id"])?;
            s.eligible(p)?;
            require(
                entitlement["subject"] == s.subject(p)
                    && number(&entitlement["revision"])? == rev
                    && climax_contracts::validity::entitlement(entitlement)?.contains(number(&entitlement["not_before_ms"])?, time.now_ms, time.uncertainty_ms).is_ok(),
                "binding_mismatch",
            )?;
            require(
                entitlement_delegable(s, actor, entitlement),
                "permission_denied",
            )?;
            let id = string(&entitlement["id"])?.to_owned();
            require(!s.entitlements.contains_key(&id), "identity_conflict")?;
            s.entitlements.insert(
                id.clone(),
                Entitlement {
                    contract: entitlement.clone(),
                    revoked: false,
                },
            );
            Ok(vec![id])
        }
        Mutation::RevokeEntitlement { entitlement } => {
            let e = s.entitlements.get(entitlement).ok_or("not_admitted")?;
            require(
                s.owner(&actor.principal) || e.contract["subject"] == s.subject(&actor.principal),
                "permission_denied",
            )?;
            s.entitlements.get_mut(entitlement).unwrap().revoked = true;
            Ok(vec![entitlement.clone()])
        }
        Mutation::BeginHostEnrollment {
            target,
            evidence_key,
            expires_ms,
        } => {
            native(target, "target")?;
            require(
                evidence_key.len() == 32
                    && *expires_ms > time.now_ms
                    && expires_ms.saturating_sub(time.now_ms) <= 300_000,
                "authentication",
            )?;
            let id = random_id()?;
            s.host_challenges.insert(id.clone(),json!({"target":target,"evidence_key":evidence_key,"expires_ms":expires_ms,"authority_generation":s.installation.authority_generation}));
            Ok(vec![id])
        }
        Mutation::RegisterHost { registration: r } => {
            native(&r.enrollment, "host-enrollment")?;
            let id = string(&r.enrollment["target"]["host_ref"])?.to_owned();
            require(
                !s.hosts.contains_key(&id)
                    && r.enrollment["policy"]["authority_id"] == s.installation.authority_id
                    && number(&r.enrollment["policy"]["authority_generation"])?
                        == s.installation.authority_generation
                    && r.evidence_key.len() == 32
                    && r.supported_modes.contains("online")
                    && r.supported_modes
                        .iter()
                        .all(|m| m == "online" || m == "bounded_offline"),
                "binding_mismatch",
            )?;
            let mut previous_policy = s.policy();
            previous_policy["installation"]["control_revision"] = json!(rev - 1);
            require(
                r.enrollment["policy"]["policy_semantics"] == SEMANTICS
                    && number(&r.enrollment["policy"]["control_revision"])? == rev - 1
                    && r.enrollment["policy"]["policy_digest"]
                        == hash(&climax_contracts::authorization::snapshot_bytes(&previous_policy)?)
                    && contains(&r.enrollment["supported_contracts"], UPDATE_DOMAIN)
                    && r.supported_modes.contains(string(&r.enrollment["mode"])?),
                "binding_mismatch",
            )?;
            let expected = json!({"target":r.enrollment["target"],"evidence_key":r.evidence_key,"expires_ms":r.expires_ms,"authority_generation":s.installation.authority_generation});
            require(
                s.host_challenges.get(&r.challenge) == Some(&expected),
                "authentication",
            )?;
            time.interval(
                time.now_ms.saturating_sub(time.uncertainty_ms),
                r.expires_ms,
            )?;
            require(
                r.expires_ms.saturating_sub(time.now_ms) <= 300_000,
                "expired",
            )?;
            scalar(&r.challenge, "id")?;
            scalar(&r.channel_fingerprint, "digest")?;
            let consent: Value = r.consent.verify(HOST_PROOF_DOMAIN, &r.evidence_key)?;
            require(
                consent
                    == json!({"enrollment":r.enrollment,"channel_fingerprint":r.channel_fingerprint,"supported_modes":r.supported_modes,"challenge":r.challenge,"expires_ms":r.expires_ms}),
                "authentication",
            )?;
            require(
                s.used_proofs.insert(format!("host:{}", r.challenge)),
                "replay",
            )?;
            s.host_challenges.remove(&r.challenge);
            s.hosts.insert(
                id.clone(),
                HostRecord {
                    registration: r.clone(),
                    revoked: false,
                    revocation_update: None,
                    last_application_observed_ms: None,
                    accepted_generation: None,
                    applied_revision: None,
                    applied_digest: None,
                    last_evidence_expiry_ms: None,
                    policy_lease_retained: None,
                },
            );
            Ok(vec![id])
        }
        Mutation::RevokeHost { host } => {
            let h = s.hosts.get_mut(host).ok_or("unknown_host")?;
            require(!h.revoked, "revoked")?;
            h.revoked = true;
            h.last_application_observed_ms = None;
            Ok(vec![host.clone()])
        }
        Mutation::SetMode {
            mode,
            offline_window_ms,
        } => {
            require(
                (1000..=86_400_000).contains(offline_window_ms),
                "unsupported_window",
            )?;
            s.installation.mode = *mode;
            s.installation.offline_window_ms = *offline_window_ms;
            Ok(vec![])
        }
        Mutation::EnableSessionContinuity => {
            // Forward-only /2 admission preserves every retained family. A /1
            // fence can be upgraded without moving its already-authenticated epoch.
            require(s.session_continuity_version.is_none(), "legacy_session_continuity_unqualified")?;
            s.session_continuity_revision.get_or_insert(rev);
            s.session_continuity_version = Some(2);
            Ok(vec![])
        }
        Mutation::EnableIndexedSessionContinuity => {
            require(s.session_continuity_version != Some(3), "legacy_session_continuity_unqualified")?;
            s.session_continuity_revision.get_or_insert(rev);
            s.session_continuity_version = Some(3);
            Ok(vec![])
        }
        Mutation::RevokeSession { verifier } => {
            let session = s.sessions.get_mut(verifier).ok_or("authentication")?;
            session.revocation_revision.get_or_insert(rev);
            Ok(vec![])
        }
        Mutation::EnterMaintenance { reason } | Mutation::PrepareRelocation { reason } => {
            require(!reason.is_empty() && reason.len() <= 1024, "schema_invalid")?;
            s.installation.maintenance = true;
            s.installation.issuer_fenced = matches!(mutation, Mutation::PrepareRelocation { .. });
            s.recovery_reason = Some(reason.clone());
            s.revoke_sessions(None, None, None);
            Ok(vec![])
        }
    }
}
pub(super) fn last_path_guard(s: &State, time: Time) -> Result<()> {
    let owner = s.members.keys().any(|id| {
        s.owner(id)
            && s.links.values().any(|l| {
                l["subject"]["principal_id"] == *id
                    && l["status"] == "active"
                    && (l["account"] == local_account(s, s.local_uid)
                        || strings(&l["profile_ids"]).is_ok_and(|ids| {
                            ids.iter().any(|p| {
                                s.profiles.get(*p).is_some_and(|p| {
                                    !p.retired
                                        && number(&p.contract["verification_expires_ms"]).is_ok_and(
                                            |end| {
                                                end > time
                                                    .now_ms
                                                    .saturating_add(time.uncertainty_ms)
                                            },
                                        )
                                        && p.overlap_expires_ms.is_none_or(|end| {
                                            end > time.now_ms.saturating_add(time.uncertainty_ms)
                                        })
                                })
                            })
                        }))
            })
    });
    // Ordinary administration cannot remove the final usable owner. The separately
    // authenticated local recovery ceremony handles owner/provider loss.
    require(owner, "last_owner_path")
}
