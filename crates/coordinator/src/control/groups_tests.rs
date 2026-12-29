use super::*;

fn current(actor: &CurrentActor) -> CurrentActor {
    CurrentActor { principal: actor.principal.clone(), profile: actor.profile.clone(), ceiling: actor.ceiling.clone(), authenticated_ms: actor.authenticated_ms }
}

struct PortableGroup {
    state: State,
    actor: CurrentActor,
}
impl PortableGroup {
    fn new() -> Self {
        let mut state = State::new("a".repeat(32), 1001, "b".repeat(64), fixture_key().public_key());
        state.installation.initialized = true;
        state.installation.control_revision = 1;
        state.last_now_ms = clock().now_ms;
        let owner = create_member(&mut state, PrincipalKind::Human, "Owner").unwrap();
        add_owner(&mut state, &owner).unwrap();
        let account = local_account(&state, 1001);
        add_link(&mut state, &owner, account, vec![], &hash(b"peer"), &hash(b"setup")).unwrap();
        let actor = authenticate(&state, &Actor { authentication: Authentication::Local {
            uid: 1001, authority: state.installation.authority_id.clone(), credential_generation: 1,
        }}, clock()).unwrap();
        state.validate().unwrap();
        Self { state, actor }
    }
    fn change_as(&mut self, actor: &CurrentActor, mutation: Mutation) -> Result<Vec<String>> {
        actor.require(&self.state, mutation.action())?;
        authorize(&self.state, actor, &mutation)?;
        let mut next = self.state.clone();
        next.installation.control_revision += 1;
        let objects = apply(&mut next, actor, &mutation, &NoExternalProviders, clock())?;
        last_path_guard(&next, clock())?;
        next.validate()?;
        next.successor(&self.state)?;
        self.state = next;
        Ok(objects)
    }
    fn change(&mut self, mutation: Mutation) -> Result<Vec<String>> {
        self.change_as(&current(&self.actor), mutation)
    }
    fn user(&mut self, name: &str) -> String {
        self.change(Mutation::CreatePrincipal { kind: PrincipalKind::Human, display_name: name.into() }).unwrap()[0].clone()
    }
    fn read_group(&self, id: &str, members: &[&str]) -> GroupDefinition {
        GroupDefinition { id: id.into(), display_name: id.into(), members: members.iter().map(|p| p.to_string()).collect(),
            access: BTreeMap::from([("read".into(), json!({"resource":{"kind":"installation","authority_id":self.state.installation.authority_id},
                "actions":["inventory.read"],"initiator":"any","entitlement_ids":[],"assignable_actions":[]}))]), entitlements: BTreeMap::new() }
    }
    fn execution_group(&self, id: &str, members: &[&str]) -> GroupDefinition {
        let corpus: Value = serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut entitlement = corpus["fixtures"]["execution-entitlement"].clone();
        for key in ["id", "subject", "revision", "expires_ms"] { entitlement.as_object_mut().unwrap().remove(key); }
        entitlement["schema"] = json!("climax.execution-entitlement/2");
        entitlement["validity"] = json!({"kind":"until_revoked"});
        entitlement["not_before_ms"] = json!(1000);
        let mut group = self.read_group(id, members);
        group.access = BTreeMap::from([("execute".into(), json!({"resource":entitlement["resource"],
            "actions":["execution.submit"],"initiator":"any","entitlement_ids":["execute"],"assignable_actions":[]}))]);
        group.entitlements.insert("execute".into(), entitlement);
        group
    }
    fn replace(&mut self, group: GroupDefinition) -> Result<Vec<String>> { self.change(Mutation::ReplaceGroup { group }) }
    fn binding(&self, id: &str, user: &str, actions: &[&str], assignable: &[&str]) -> Value {
        json!({"schema":"climax.access-binding/1","id":id,"subject":self.state.subject(user),
            "revision":(self.state.installation.control_revision+1).to_string(),"resource":{"kind":"installation","authority_id":self.state.installation.authority_id},
            "actions":actions,"initiator":"any","entitlement_ids":[],"assignable_actions":assignable})
    }
}
#[test]
fn group_additive_overlap_removal_retirement_preserve_direct_and_other_group() {
    let mut f = PortableGroup::new(); let user = f.user("User");
    let direct = f.binding("direct", &user, &["inventory.read"], &[]);
    f.change(Mutation::AssignAccess { binding: direct.clone() }).unwrap();
    let first = f.read_group("first", &[&user]); let second = f.read_group("second", &[&user]);
    f.replace(first.clone()).unwrap(); f.replace(second).unwrap();
    let first_id = f.state.groups["first"].grants[&user].access["read"].clone();
    let second_id = f.state.groups["second"].grants[&user].access["read"].clone();
    assert_ne!(first_id, second_id); assert!(f.state.allows(&user, "inventory.read"));
    let mut removal = first; removal.members.clear(); f.replace(removal).unwrap();
    assert!(f.state.revoked_access.contains(&first_id));
    assert!(!f.state.revoked_access.contains(&second_id)); assert_eq!(f.state.access["direct"], direct);
    f.change(Mutation::RetireGroup { group: "second".into() }).unwrap();
    assert!(f.state.revoked_access.contains(&second_id)); assert!(f.state.allows(&user, "inventory.read"));
    assert!(f.state.groups["second"].retired);
    assert_eq!(f.replace(f.read_group("second", &[&user])), Err("retired"));
}
#[test]
fn group_delta_is_atomic_and_unchanged_grants_and_explicit_revocations_stay_unchanged() {
    let mut f = PortableGroup::new(); let a = f.user("A"); let b = f.user("B");
    let mut group = f.read_group("readers", &[&a]); f.replace(group.clone()).unwrap();
    let id = f.state.groups["readers"].grants[&a].access["read"].clone();
    f.change(Mutation::RevokeAccess { binding: id.clone() }).unwrap();
    let rows = f.state.access.clone(); f.replace(group.clone()).unwrap();
    assert_eq!(f.state.access, rows); assert!(f.state.revoked_access.contains(&id));
    group.members.insert(b.clone()); f.replace(group.clone()).unwrap();
    assert_eq!(f.state.groups["readers"].grants[&a].access["read"], id);
    assert!(!f.state.allows(&a, "inventory.read")); assert!(f.state.allows(&b, "inventory.read"));
    let before = f.state.clone(); group.members.insert("missing".into());
    assert_eq!(f.replace(group), Err("not_admitted")); assert_eq!(f.state, before);
}
#[test]
fn group_policy_replacement_revokes_only_changed_templates_in_one_revision() {
    let mut f = PortableGroup::new(); let a = f.user("A"); let b = f.user("B");
    let mut group = f.read_group("readers", &[&a, &b]);
    group.access.insert("identity".into(), json!({"resource":{"kind":"installation","authority_id":f.state.installation.authority_id},
        "actions":["identity.self"],"initiator":"any","entitlement_ids":[],"assignable_actions":[]}));
    f.replace(group.clone()).unwrap(); let old = f.state.groups["readers"].clone(); let revision = f.state.installation.control_revision;
    group.access.get_mut("read").unwrap()["actions"] = json!(["operation.read"]);
    f.replace(group).unwrap(); assert_eq!(f.state.installation.control_revision, revision + 1);
    for member in [&a, &b] {
        assert!(f.state.revoked_access.contains(&old.grants[member].access["read"]));
        assert_eq!(f.state.groups["readers"].grants[member].access["identity"], old.grants[member].access["identity"]);
        assert!(!f.state.allows(member, "inventory.read")); assert!(f.state.allows(member, "operation.read"));
    }
}
#[test]
fn group_suspended_members_remain_inert_and_cannot_receive_new_policy() {
    let mut f = PortableGroup::new(); let user = f.user("Suspended"); let mut group = f.read_group("readers", &[&user]);
    f.replace(group.clone()).unwrap();
    f.change(Mutation::PrincipalLifecycle { principal: user.clone(), status: Lifecycle::Suspended }).unwrap();
    assert!(!f.state.allows(&user, "inventory.read")); f.replace(group.clone()).unwrap();
    let before = f.state.clone(); group.access.get_mut("read").unwrap()["actions"] = json!(["operation.read"]);
    assert_eq!(f.replace(group.clone()), Err("not_admitted")); assert_eq!(f.state, before);
    group.members.clear(); f.replace(group).unwrap();
    f.change(Mutation::PrincipalLifecycle { principal: user.clone(), status: Lifecycle::Active }).unwrap();
    assert!(!f.state.allows(&user, "inventory.read"));
}
#[test]
fn group_delegation_checks_every_new_grant_and_never_bootstraps_self_authority() {
    let mut f = PortableGroup::new(); let manager = f.user("Manager"); let user = f.user("User");
    let binding = f.binding("delegation", &manager, &["access.assign"], &["inventory.read", "access.assign"]);
    f.change(Mutation::AssignAccess { binding }).unwrap();
    let mut actor = current(&f.actor); actor.principal = manager.clone();
    let group = f.read_group("delegated", &[&user]);
    f.change_as(&actor, Mutation::ReplaceGroup { group: group.clone() }).unwrap();
    let mut self_grant = group.clone(); self_grant.members.insert(manager);
    let before = f.state.clone();
    assert_eq!(f.change_as(&actor, Mutation::ReplaceGroup { group: self_grant }), Err("self_assignment_denied"));
    assert_eq!(f.state, before);
    let mut forbidden = group; forbidden.access.get_mut("read").unwrap()["actions"] = json!(["users.manage"]);
    assert_eq!(f.change_as(&actor, Mutation::ReplaceGroup { group: forbidden }), Err("permission_denied")); assert_eq!(f.state, before);
    actor.ceiling.remove("inventory.read");
    assert_eq!(f.change_as(&actor, Mutation::RetireGroup { group: "delegated".into() }), Err("permission_denied"));
}
#[test]
fn group_last_usable_owner_path_is_guarded_for_membership_policy_and_retirement() {
    let mut f = PortableGroup::new(); let owner = f.actor.principal.clone();
    let bootstrap = f.state.access.keys().next().unwrap().clone();
    let mut group = f.read_group("owners", &[&owner]);
    group.access.get_mut("read").unwrap()["actions"] = json!(ADMIN);
    group.access.get_mut("read").unwrap()["assignable_actions"] = json!(ACTIONS);
    f.replace(group.clone()).unwrap(); f.change(Mutation::RevokeAccess { binding: bootstrap }).unwrap();
    let before = f.state.clone();
    assert_eq!(f.change(Mutation::RetireGroup { group: "owners".into() }), Err("last_owner_path")); assert_eq!(f.state, before);
    group.members.clear(); assert_eq!(f.replace(group), Err("last_owner_path")); assert_eq!(f.state, before);
}
#[test]
fn group_templates_validate_even_when_empty_and_cannot_claim_native_identity() {
    let mut f = PortableGroup::new(); let mut group = f.read_group("empty", &[]);
    group.access.get_mut("read").unwrap()["subject"] = f.state.subject(&f.actor.principal);
    assert_eq!(f.replace(group.clone()), Err("group_template_identity"));
    group.access.get_mut("read").unwrap().as_object_mut().unwrap().remove("subject");
    group.access.get_mut("read").unwrap()["actions"] = json!(["fabricated.permission"]);
    assert!(f.replace(group).is_err()); assert!(f.state.groups.is_empty());
}
#[test]
fn group_owned_provenance_survives_serialization_and_rejects_forged_or_stolen_rows() {
    let mut f = PortableGroup::new(); let user = f.user("User"); f.replace(f.read_group("readers", &[&user])).unwrap();
    let encoded = serde_json::to_value(&f.state).unwrap();
    let restored: State = serde_json::from_value(encoded.clone()).unwrap(); restored.validate().unwrap(); assert_eq!(restored, f.state);
    let mut forged = f.state.clone(); let id = forged.groups["readers"].grants[&user].access["read"].clone();
    forged.groups.get_mut("readers").unwrap().owned_access.get_mut(&id).unwrap().principal = f.actor.principal.clone();
    assert_eq!(forged.validate(), Err("group_provenance"));
    let mut stolen = f.state.clone(); stolen.groups.clear();
    let mut next = f.state.clone(); next.installation.control_revision += 1;
    next.groups.get_mut("readers").unwrap().changed_revision = next.installation.control_revision;
    assert_eq!(next.successor(&stolen), Err("group_provenance"));
    let mut removed = f.state.clone(); removed.groups.clear(); assert_eq!(removed.successor(&f.state), Err("group_provenance"));
    let clean = PortableGroup::new().state; let old = serde_json::to_value(&clean).unwrap(); assert!(old.get("groups").is_none());
    assert_eq!(serde_json::from_value::<State>(old).unwrap(), clean);
}
#[test]
fn group_execution_uses_native_entitlement_and_revokes_only_owned_rows() {
    let mut f = PortableGroup::new(); let user = f.user("Executor"); let group = f.execution_group("executors", &[&user]);
    f.replace(group.clone()).unwrap();
    let grants = f.state.groups["executors"].grants[&user].clone();
    let entitlement = f.state.entitlements[&grants.entitlements["execute"]].contract.clone();
    assert_eq!(entitlement["validity"], json!({"kind":"until_revoked"}));
    assert_eq!(f.state.access[&grants.access["execute"]]["entitlement_ids"], json!([grants.entitlements["execute"]]));
    f.change(Mutation::RevokeEntitlement { entitlement: grants.entitlements["execute"].clone() }).unwrap();
    f.replace(group).unwrap(); assert!(f.state.entitlements[&grants.entitlements["execute"]].revoked);
    f.change(Mutation::RetireGroup { group: "executors".into() }).unwrap();
    assert!(f.state.revoked_access.contains(&grants.access["execute"]));
    assert_eq!(f.state.entitlements[&grants.entitlements["execute"]].contract, entitlement);
}
#[test]
fn group_execution_overlap_and_foreign_borrowing_reject_atomically() {
    let mut f = PortableGroup::new(); let user = f.user("Executor");
    f.replace(f.execution_group("first", &[&user])).unwrap(); let before = f.state.clone();
    assert_eq!(f.replace(f.execution_group("second", &[&user])), Err("group_execution_conflict")); assert_eq!(f.state, before);
    let mut binding = f.state.access[&f.state.groups["first"].grants[&user].access["execute"]].clone();
    binding["id"] = json!("direct-borrow"); binding["revision"] = json!((f.state.installation.control_revision + 1).to_string());
    assert_eq!(f.change(Mutation::AssignAccess { binding }), Err("group_owned_entitlement")); assert_eq!(f.state, before);
    f.change(Mutation::RetireGroup { group: "first".into() }).unwrap();
    f.replace(f.execution_group("second", &[&user])).unwrap();
}
#[test]
fn group_command_wire_rejects_unknown_fields_and_preserves_exact_intent() {
    let f = PortableGroup::new(); let group = f.read_group("readers", &[]);
    let wire = json!({"operation":"replace_group","group":group});
    let command: service::ManagementCommand = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(command).unwrap(), wire);
    let mut extra = wire; extra["group"]["provider_claim"] = json!("admins");
    assert!(serde_json::from_value::<service::ManagementCommand>(extra).is_err());
}

pub(super) fn member_removal() -> (Fixture, Mutation) {
    let mut f = Fixture::new().admitted();
    let user = f.user("Member");
    let mut group = GroupDefinition {
        id: "readers".into(), display_name: "Readers".into(), members: BTreeSet::from([user]),
        access: BTreeMap::from([("read".into(), json!({
            "resource":{"kind":"installation","authority_id":f.c.store.state.installation.authority_id},
            "actions":["inventory.read"],"initiator":"any","entitlement_ids":[],"assignable_actions":[]}))]),
        entitlements: BTreeMap::new(),
    };
    f.act(Mutation::ReplaceGroup { group: group.clone() }).unwrap();
    group.members.clear();
    (f, Mutation::ReplaceGroup { group })
}

#[test]
fn funded_revocation_recovers_group_member_removal() {
    let (mut f, request) = member_removal();
    let actor = f.c.local_actor(&peer()).unwrap();
    let rev = f.revision();
    let before = f.c.floor();
    let revoked = f.c.store.state.revoked_access.clone();
    assert_eq!(crate::store::control::with_restore_fault("before_commit", ||
        f.c.manage(&actor, "remove-member", rev, request.clone(), clock())),
        Err("recovery_required"));
    f = f.reopen();
    assert_eq!(f.c.store.state.revoked_access.len(), revoked.len() + 1);
    assert!(f.c.store.state.revoked_access.is_superset(&revoked));
    let selected = f.c.floor();
    assert_eq!(selected.sequence, before.sequence + 1);
    let result = f.c.manage(&actor, "remove-member", rev, request, clock()).unwrap();
    assert_eq!(result.committed_revision, rev + 1);
    assert_eq!(f.reopen().c.floor(), selected);
}

// Filesystem-backed qualification of the unchanged native journal/CAS/result path.
#[test]
#[ignore = "requires qualified ext4/XFS/Btrfs and private CLIMAX_TEST_ROOT; no filesystem bypass"]
fn group_native_cas_response_loss_replay_and_current_principal_inspection() {
    let mut f = Fixture::new().admitted(); let user = f.user("Member");
    let group = GroupDefinition { id:"readers".into(), display_name:"Readers".into(), members:BTreeSet::from([user.clone()]),
        access:BTreeMap::from([("read".into(),json!({"resource":{"kind":"installation","authority_id":f.c.store.state.installation.authority_id},
            "actions":["inventory.read"],"initiator":"any","entitlement_ids":[],"assignable_actions":[]}))]),entitlements:BTreeMap::new() };
    let actor = f.c.local_actor(&peer()).unwrap(); let revision = f.revision();
    let mutation = Mutation::ReplaceGroup { group: group.clone() };
    let result = f.c.manage(&actor, "group-once", revision, mutation.clone(), clock()).unwrap();
    let after = f.c.store.state.clone(); let mut f = f.reopen(); let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(f.c.manage(&actor, "group-once", revision, mutation.clone(), clock()).unwrap(), result);
    assert_eq!(f.c.store.state, after);
    assert_eq!(f.c.manage(&actor, "other-request", revision, mutation, clock()), Err("revision_conflict"));
    let mut changed = group; changed.display_name = "Changed".into();
    assert_eq!(f.c.manage(&actor, "group-once", revision, Mutation::ReplaceGroup { group: changed }, clock()), Err("request_conflict"));
    let request = service::Request { schema:"climax.control-service/1".into(), correlation_id:None, session:None,
        body:service::Command::Inspect { view:"current_principal".into(), principal:None, after:None } };
    let identity = f.c.dispatch(&peer(), service::Lane::Local, request, clock()).unwrap();
    assert_eq!(identity["principal"]["subject"]["principal_id"], f.owner);
    assert_eq!(identity["membership"]["subject"]["principal_id"], f.owner);
    assert_eq!(identity["revision"], f.revision());
    let request = service::Request { schema:"climax.control-service/1".into(), correlation_id:None, session:None,
        body:service::Command::Inspect { view:"groups".into(), principal:Some(user), after:None } };
    let view = f.c.dispatch(&peer(), service::Lane::Local, request, clock()).unwrap();
    assert_eq!(view["items"][0]["value"]["definition"]["id"], "readers");
    assert!(view["items"][0]["value"].get("owned_access").is_none());
}

#[test]
fn group_native_receipt_cas_survives_response_loss_without_reapplying() {
    let mut f = PortableGroup::new(); let user = f.user("Member");
    let mutation = Mutation::ReplaceGroup { group: f.read_group("once", &[&user]) };
    let actor = f.actor.principal.clone(); let revision = f.state.installation.control_revision;
    let digest = ControlAuthority::body("mutation", &mutation).unwrap();
    assert_eq!(f.state.prior_result(&actor, "once", revision, &digest), Ok(None));
    let objects = f.change(mutation.clone()).unwrap();
    let result = ManagementResult { schema:"climax.management-result/1".into(), actor:actor.clone(), request_id:"once".into(),
        change_digest:digest.clone(),expected_revision:revision,committed_revision:f.state.installation.control_revision,object_ids:objects };
    f.state.results.insert(State::result_key(&actor,"once"),result.clone());
    f.state.publish(&fixture_key(),result.object_ids.iter().cloned().collect()).unwrap();
    let bytes = serde_json::to_vec(&f.state).unwrap();
    let restored: State = serde_json::from_slice(&bytes).unwrap(); restored.validate().unwrap();
    assert_eq!(restored.prior_result(&actor,"once",revision,&digest),Ok(Some(result)));
    assert_eq!(restored.prior_result(&actor,"another",revision,&digest),Err("revision_conflict"));
    assert_eq!(restored.prior_result(&actor,"once",revision,&hash(b"changed")),Err("request_conflict"));
    assert_eq!(serde_json::to_vec(&restored).unwrap(),bytes);
}
#[test]
fn group_current_principal_view_needs_no_administrative_permission() {
    let mut f = PortableGroup::new(); let user = f.user("No access");
    let mut actor = current(&f.actor); actor.principal = user.clone(); actor.ceiling.clear();
    let view = service::current_principal(&f.state,&actor).unwrap();
    assert_eq!(view["principal"]["subject"]["principal_id"],user);
    assert_eq!(view["membership"]["subject"]["principal_id"],user);
    assert_eq!(view["revision"],f.state.installation.control_revision);
    assert_eq!(view.as_object().unwrap().len(),3);
    f.change(Mutation::MembershipLifecycle {principal:user,status:Lifecycle::Suspended}).unwrap();
    assert_eq!(service::current_principal(&f.state,&actor),Err("not_admitted"));
}
