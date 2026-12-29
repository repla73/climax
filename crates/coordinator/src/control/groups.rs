//! Flat permission groups materialize ordinary per-principal native grants.
//! This is ownership bookkeeping in ControlAuthority, never an evaluator.
use super::*;

const MAX_TEMPLATES: usize = 16;
const MAX_DEFINITION_BYTES: usize = 65_536;

/// Native identity fields are generated, never copied from the templates.
/// Access template entitlement_ids refer only to this definition's template keys.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GroupDefinition {
    pub id: String,
    pub display_name: String,
    pub members: BTreeSet<String>,
    pub access: BTreeMap<String, Value>,
    pub entitlements: BTreeMap<String, Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberGrants {
    pub access: BTreeMap<String, String>,
    pub entitlements: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Origin {
    pub principal: String,
    pub template: String,
    pub revision: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PermissionGroup {
    pub definition: GroupDefinition,
    pub retired: bool,
    pub changed_revision: u64,
    pub grants: BTreeMap<String, MemberGrants>,
    // Immutable provenance survives member removal, policy replacement and retirement.
    pub owned_access: BTreeMap<String, Origin>,
    pub owned_entitlements: BTreeMap<String, Origin>,
}
fn row_id(group: &str, kind: &str, origin: &Origin) -> String {
    hash(format!("climax.permission-group-grant/1\0{group}\0{kind}\0{}\0{}\0{}",
        origin.principal, origin.template, origin.revision).as_bytes())
}
fn instantiate(s: &State, template: &Value, principal: &str, id: &str, revision: u64,
    entitlement_ids: Option<&BTreeMap<String, String>>) -> Result<Value> {
    let mut value = template.clone();
    let object = value.as_object_mut().ok_or("schema_invalid")?;
    require(["id", "subject", "revision"].iter().all(|k| !object.contains_key(*k)), "group_template_identity")?;
    if let Some(ids) = entitlement_ids {
        require(!object.contains_key("schema"), "group_template_identity")?;
        let references = strings(object.get("entitlement_ids").ok_or("schema_invalid")?)?
            .into_iter().map(|key| ids.get(key).cloned().ok_or("group_entitlement_reference"))
            .collect::<Result<Vec<_>>>()?;
        object.insert("schema".into(), json!("climax.access-binding/1"));
        object.insert("entitlement_ids".into(), json!(references));
    }
    object.insert("id".into(), json!(id));
    object.insert("subject".into(), s.subject(principal));
    object.insert("revision".into(), json!(revision.to_string()));
    native(&value, if entitlement_ids.is_some() { "access-binding" } else { "execution-entitlement" })?;
    Ok(value)
}
fn definition(s: &State, group: &GroupDefinition) -> Result<()> {
    scalar(&group.id, "id")?;
    require(!group.display_name.trim().is_empty() && group.display_name.len() <= 256,
        "schema_invalid")?;
    require(group.members.len() <= MAX_RECORDS && group.access.len() <= MAX_TEMPLATES
        && group.entitlements.len() <= MAX_TEMPLATES
        && group.members.len().saturating_mul(group.access.len() + group.entitlements.len()) <= MAX_RECORDS
        && encode(group)?.len() <= MAX_DEFINITION_BYTES, "group_limit")?;
    for principal in &group.members {
        scalar(principal, "id")?;
        require(s.members.contains_key(principal), "not_admitted")?;
    }
    // Empty groups cannot store malformed or identity-bearing future policy.
    let ids: BTreeMap<_, _> = group.entitlements.keys().map(|key| (key.clone(), key.clone())).collect();
    let subject = "00000000000000000000000000000000";
    for (key, template) in &group.entitlements {
        scalar(key, "id")?;
        instantiate(s, template, subject, key, 1, None)?;
    }
    for (key, template) in &group.access {
        scalar(key, "id")?;
        let binding = instantiate(s, template, subject, key, 1, Some(&ids))?;
        for entitlement in strings(&binding["entitlement_ids"])? {
            require(group.entitlements[entitlement]["resource"] == binding["resource"], "binding_mismatch")?;
        }
    }
    Ok(())
}
pub(super) fn owns_entitlement(s: &State, id: &str) -> bool {
    s.groups.values().any(|g| g.owned_entitlements.contains_key(id))
}
pub(super) fn view(group: &PermissionGroup) -> Value {
    json!({"definition":group.definition,"retired":group.retired,
        "changed_revision":group.changed_revision,"grants":group.grants,
        "owned_access_count":group.owned_access.len(),"owned_entitlements_count":group.owned_entitlements.len()})
}
/// Apply each primitive against one immutable authorization snapshot. New group
/// grants must not make their own later delegation/self-assignment checks pass.
fn checked(s: &State, actor: &CurrentActor, mutation: Mutation,
    verifier: &dyn ProviderVerifier, time: Time) -> Result<State> {
    management::authorize(s, actor, &mutation)?;
    let mut next = s.clone();
    management::apply(&mut next, actor, &mutation, verifier, time)?;
    Ok(next)
}
pub(super) fn replace(s: &mut State, actor: &CurrentActor, desired: &GroupDefinition,
    verifier: &dyn ProviderVerifier, time: Time) -> Result<Vec<String>> {
    definition(s, desired)?;
    let old = s.groups.get(&desired.id).cloned();
    require(old.as_ref().is_none_or(|g| !g.retired), "retired")?;
    require(old.is_some() || s.groups.values().filter(|g| !g.retired).count() < MAX_RECORDS, "group_limit")?;
    let authority = s.clone();
    let revision = s.installation.control_revision;
    let mut group = old.clone().unwrap_or_else(|| PermissionGroup {
        definition: desired.clone(), retired: false, changed_revision: revision,
        grants: BTreeMap::new(), owned_access: BTreeMap::new(), owned_entitlements: BTreeMap::new(),
    });
    group.definition = desired.clone();
    group.changed_revision = revision;
    group.grants.clear();
    let mut new_entitlements = BTreeMap::new();
    let mut new_access = BTreeMap::new();
    for principal in &desired.members {
        let previous = old.as_ref().and_then(|g| g.grants.get(principal));
        let mut grants = MemberGrants::default();
        for (key, template) in &desired.entitlements {
            let retained = previous.and_then(|grants| grants.entitlements.get(key))
                .filter(|_| old.as_ref().is_some_and(|g| g.definition.entitlements.get(key) == Some(template)));
            let id = if let Some(id) = retained { id.clone() } else {
                let origin = Origin { principal: principal.clone(), template: key.clone(), revision };
                let id = row_id(&desired.id, "entitlement", &origin);
                let contract = instantiate(s, template, principal, &id, revision, None)?;
                new_entitlements.insert(id.clone(), contract);
                group.owned_entitlements.insert(id.clone(), origin);
                id
            };
            grants.entitlements.insert(key.clone(), id);
        }
        for (key, template) in &desired.access {
            let retained = previous.and_then(|grants| grants.access.get(key)).filter(|id| {
                old.as_ref().is_some_and(|g| g.definition.access.get(key) == Some(template))
                    && instantiate(s, template, principal, id, number(&s.access[*id]["revision"]).unwrap_or(0), Some(&grants.entitlements))
                        .is_ok_and(|expected| s.access.get(*id) == Some(&expected))
            });
            let id = if let Some(id) = retained { id.clone() } else {
                let origin = Origin { principal: principal.clone(), template: key.clone(), revision };
                let id = row_id(&desired.id, "access", &origin);
                let binding = instantiate(s, template, principal, &id, revision, Some(&grants.entitlements))?;
                new_access.insert(id.clone(), binding);
                group.owned_access.insert(id.clone(), origin);
                id
            };
            grants.access.insert(key.clone(), id);
        }
        group.grants.insert(principal.clone(), grants);
    }
    let retained_access: BTreeSet<_> = group.grants.values().flat_map(|g| g.access.values().cloned()).collect();
    let retained_entitlements: BTreeSet<_> = group.grants.values().flat_map(|g| g.entitlements.values().cloned()).collect();
    let mut objects = vec![desired.id.clone()];
    if let Some(old) = &old {
        for grants in old.grants.values() {
            for id in grants.access.values().filter(|id| !retained_access.contains(*id)) {
                let mutation = Mutation::RevokeAccess { binding: id.clone() };
                // Existing explicit revocation is preserved, never re-created consent.
                management::authorize(&authority, actor, &mutation)?;
                if !authority.revoked_access.contains(id) { checked(&authority, actor, mutation, verifier, time)?; }
                s.revoked_access.insert(id.clone());
                s.revalidation_required.remove(id);
                objects.push(id.clone());
            }
            for id in grants.entitlements.values().filter(|id| !retained_entitlements.contains(*id)) {
                checked(&authority, actor, Mutation::RevokeEntitlement { entitlement: id.clone() }, verifier, time)?;
                s.entitlements.get_mut(id).ok_or("binding_mismatch")?.revoked = true;
                objects.push(id.clone());
            }
        }
    }
    // Only new entitlements join the frozen checking image; no new access does.
    let mut access_authority = authority.clone();
    for (id, contract) in new_entitlements {
        let checked = checked(&authority, actor, Mutation::CreateEntitlement { entitlement: contract }, verifier, time)?;
        let row = checked.entitlements[&id].clone();
        access_authority.entitlements.insert(id.clone(), row.clone());
        s.entitlements.insert(id.clone(), row);
        objects.push(id);
    }
    for (id, binding) in new_access {
        let checked = checked(&access_authority, actor, Mutation::AssignAccess { binding }, verifier, time)?;
        s.access.insert(id.clone(), checked.access[&id].clone());
        objects.push(id);
    }
    s.groups.insert(desired.id.clone(), group);
    validate(s)?;
    Ok(objects)
}
pub(super) fn retire(s: &mut State, actor: &CurrentActor, id: &str,
    verifier: &dyn ProviderVerifier, time: Time) -> Result<Vec<String>> {
    let mut desired = s.groups.get(id).ok_or("not_admitted")?.definition.clone();
    desired.members.clear();
    let objects = replace(s, actor, &desired, verifier, time)?;
    s.groups.get_mut(id).unwrap().retired = true;
    Ok(objects)
}

pub(super) fn validate(s: &State) -> Result<()> {
    require(s.groups.values().filter(|g| !g.retired).count() <= MAX_RECORDS, "group_limit")?;
    let mut owned_access = BTreeSet::new();
    let mut owned_entitlements = BTreeSet::new();
    for (id, group) in &s.groups {
        definition(s, &group.definition)?;
        require(id == &group.definition.id && group.changed_revision > 0
            && group.changed_revision <= s.installation.control_revision
            && (!group.retired || (group.grants.is_empty() && group.definition.members.is_empty()))
            && group.grants.keys().eq(group.definition.members.iter()), "group_provenance")?;
        let current_access: BTreeSet<_> = group.grants.values().flat_map(|g| g.access.values()).collect();
        let current_entitlements: BTreeSet<_> = group.grants.values().flat_map(|g| g.entitlements.values()).collect();
        for (row, origin) in &group.owned_access {
            let binding = s.access.get(row).ok_or("group_provenance")?;
            require(owned_access.insert(row.clone()) && *row == row_id(id, "access", origin)
                && binding["subject"] == s.subject(&origin.principal)
                && number(&binding["revision"])? == origin.revision
                && origin.revision > 0 && origin.revision <= group.changed_revision
                && (current_access.contains(row) || s.revoked_access.contains(row)), "group_provenance")?;
        }
        for (row, origin) in &group.owned_entitlements {
            let entitlement = s.entitlements.get(row).ok_or("group_provenance")?;
            require(owned_entitlements.insert(row.clone()) && *row == row_id(id, "entitlement", origin)
                && entitlement.contract["subject"] == s.subject(&origin.principal)
                && number(&entitlement.contract["revision"])? == origin.revision
                && origin.revision > 0 && origin.revision <= group.changed_revision
                && (current_entitlements.contains(row) || entitlement.revoked), "group_provenance")?;
            // Borrowing would couple another grant to this group's future revocation.
            require(s.access.iter().all(|(bid, binding)| !contains(&binding["entitlement_ids"], row)
                || group.owned_access.contains_key(bid)), "group_owned_entitlement")?;
        }
        for (principal, grants) in &group.grants {
            require(grants.access.keys().eq(group.definition.access.keys())
                && grants.entitlements.keys().eq(group.definition.entitlements.keys()), "group_provenance")?;
            for (key, row) in &grants.entitlements {
                let origin = group.owned_entitlements.get(row).ok_or("group_provenance")?;
                require(origin.principal == *principal && origin.template == *key
                    && s.entitlements[row].contract == instantiate(s, &group.definition.entitlements[key], principal, row, origin.revision, None)?, "group_provenance")?;
            }
            for (key, row) in &grants.access {
                let origin = group.owned_access.get(row).ok_or("group_provenance")?;
                require(origin.principal == *principal && origin.template == *key
                    && s.access[row] == instantiate(s, &group.definition.access[key], principal, row, origin.revision, Some(&grants.entitlements))?, "group_provenance")?;
            }
        }
    }
    // Existing evaluator deliberately rejects multiple sufficient entitlements.
    // Preserve that rule and independent ownership; reject intersecting materialization.
    let active: Vec<_> = s.entitlements.iter().filter(|(id, e)| !e.revoked
        && climax_contracts::validity::entitlement(&e.contract).is_ok_and(|v|
            v.contains(e.contract["not_before_ms"].as_u64().unwrap_or(u64::MAX), s.last_now_ms, 0).is_ok())
        && s.access.iter().any(|(bid, b)| !s.revoked_access.contains(bid)
            && !s.revalidation_required.contains(bid) && contains(&b["entitlement_ids"], id))).collect();
    for (index, (id, e)) in active.iter().enumerate() {
        for (other, f) in &active[index + 1..] {
            if !(owned_entitlements.contains(*id) || owned_entitlements.contains(*other)) { continue; }
            let e = &e.contract; let f = &f.contract;
            require(e["subject"] != f["subject"] || e["target"] != f["target"] || e["resource"] != f["resource"]
                || (climax_contracts::authorization::intersect(&e["bounds"], &[f["bounds"].clone()]).is_err()
                    && climax_contracts::authorization::intersect(&f["bounds"], &[e["bounds"].clone()]).is_err()), "group_execution_conflict")?;
        }
    }
    Ok(())
}
pub(super) fn successor(next: &State, old: &State) -> Result<()> {
    for (id, group) in &old.groups {
        let new = next.groups.get(id).ok_or("group_provenance")?;
        require((!group.retired || new.retired) && new.changed_revision >= group.changed_revision
            && group.owned_access.iter().all(|(id, origin)| new.owned_access.get(id) == Some(origin))
            && group.owned_entitlements.iter().all(|(id, origin)| new.owned_entitlements.get(id) == Some(origin)), "group_provenance")?;
    }
    for (id, group) in &next.groups {
        let previous = old.groups.get(id);
        if previous != Some(group) {
            require(group.changed_revision == next.installation.control_revision, "group_provenance")?;
        }
        for (row, origin) in &group.owned_access {
            if !previous.is_some_and(|g| g.owned_access.contains_key(row)) {
                require(!old.access.contains_key(row) && origin.revision == next.installation.control_revision, "group_provenance")?;
            }
        }
        for (row, origin) in &group.owned_entitlements {
            if !previous.is_some_and(|g| g.owned_entitlements.contains_key(row)) {
                require(!old.entitlements.contains_key(row) && origin.revision == next.installation.control_revision, "group_provenance")?;
            }
        }
    }
    Ok(())
}
