//! Config-backed external identity mapping for the production broker.
//! External evidence is already JOSE-verified by the broker-owned verifier child;
//! this module owns strict host policy parsing, privacy fingerprints and mapping.
//! It issues no grant, retry identity, T0/T1/T2, receipt or supervisor authority.
use aws_lc_rs::hmac;
use climax_contracts::{
    canonical::{canonical, hex, raw_digest},
    schema::validate,
};
use climax_ipc::{self as ipc, Result, keys, need, text, uint};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
};
use url::Url;

const CONFIG_SCHEMA: &str = "climax.external-identity-config/1";
const VERIFIED_SCHEMA: &str = "climax.verified-external/1";
const PROJECTION_SCHEMA: &str = "climax.identity-projection/1";
const MAX_CONFIG: usize = 65_536;
const MAX_BINDINGS: usize = 64;
const MAX_PROVIDERS: usize = 8;
const MAX_TARGETS: usize = 16;
const MAX_SCOPES: usize = 32;

fn ascii_printable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 2048
        && value.as_bytes().iter().all(|b| (0x20..=0x7e).contains(b))
}
fn id(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/+-".contains(&b))
}
fn basename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn generation(value: &Value) -> Result<&str> {
    let value = text(value)?;
    need(
        value == "0"
            || (value.len() <= 20
                && !value.starts_with('0')
                && value.bytes().all(|b| b.is_ascii_digit())),
        "schema_invalid",
    )?;
    Ok(value)
}
fn fingerprint_text(value: &Value, nullable: bool) -> Result<Option<&str>> {
    if nullable && value.is_null() {
        return Ok(None);
    }
    let value = text(value)?;
    need(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "schema_invalid",
    )?;
    Ok(Some(value))
}
fn https(value: &Value) -> Result<&str> {
    let raw = text(value)?;
    let parsed = Url::parse(raw).map_err(|_| "schema_invalid")?;
    need(
        parsed.scheme() == "https"
            && parsed.host_str().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "schema_invalid",
    )?;
    Ok(raw)
}
fn scopes(value: &Value, min: usize, max: usize) -> Result<Vec<String>> {
    let rows = value.as_array().ok_or("schema_invalid")?;
    need((min..=max).contains(&rows.len()), "bounds_exceeded")?;
    let mut out = Vec::with_capacity(rows.len());
    let mut unique = BTreeSet::new();
    for row in rows {
        let scope = text(row)?;
        need(
            !scope.is_empty()
                && scope.len() <= 128
                && scope
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
                && unique.insert(scope.to_owned()),
            "schema_invalid",
        )?;
        out.push(scope.to_owned());
    }
    Ok(out)
}
pub(crate) fn target(value: &Value) -> Result<()> {
    keys(value, &["project_id", "host_ref", "host_generation"])?;
    need(
        id(text(&value["project_id"])?, 128) && id(text(&value["host_ref"])?, 128),
        "schema_invalid",
    )?;
    generation(&value["host_generation"])?;
    Ok(())
}
fn same_physical_identity(a: &Value, b: &Value) -> bool {
    [
        "host_ref",
        "host_generation",
        "workspace",
        "run_as",
        "profile",
        "broker",
    ]
    .iter()
    .all(|field| a[*field] == b[*field])
}
fn now_active(value: &Value, now: u64) -> Result<()> {
    let not_before = uint(&value["not_before"])?;
    let expires = uint(&value["expires"])?;
    need(not_before < expires && not_before <= now && now < expires, "not_admitted")
}
fn config(enrollment: &Value) -> Result<&Value> {
    let value = enrollment.get("external_identity").ok_or("configuration_unavailable")?;
    need(canonical(value)?.len() <= MAX_CONFIG, "bounds_exceeded")?;
    keys(
        value,
        &[
            "schema",
            "policy_epoch",
            "fingerprint_key_id",
            "not_before",
            "expires",
            "providers",
            "bindings",
        ],
    )?;
    need(value["schema"] == CONFIG_SCHEMA, "unsupported_version")?;
    uint(&value["policy_epoch"])?;
    need(id(text(&value["fingerprint_key_id"])?, 128), "schema_invalid")?;
    uint(&value["not_before"])?;
    uint(&value["expires"])?;
    Ok(value)
}
fn provider<'a>(cfg: &'a Value, provider_id: &str) -> Result<&'a Value> {
    let rows = cfg["providers"].as_array().ok_or("schema_invalid")?;
    let found: Vec<_> = rows.iter().filter(|p| p["id"] == provider_id).collect();
    need(found.len() == 1, "provider_mismatch")?;
    Ok(found[0])
}
fn provider_map(cfg: &Value) -> Result<BTreeMap<String, &Value>> {
    let rows = cfg["providers"].as_array().ok_or("schema_invalid")?;
    need((1..=MAX_PROVIDERS).contains(&rows.len()), "bounds_exceeded")?;
    let mut result = BTreeMap::new();
    let mut trust = BTreeSet::new();
    for p in rows {
        keys(
            p,
            &[
                "id",
                "issuer",
                "resource",
                "key_snapshot",
                "client_claim",
                "workspace_claim",
                "discovery_scopes",
                "read_scope",
            ],
        )?;
        let pid = text(&p["id"])?;
        need(id(pid, 128) && result.insert(pid.to_owned(), p).is_none(), "schema_invalid")?;
        let issuer = https(&p["issuer"])?;
        let resource = https(&p["resource"])?;
        need(trust.insert((issuer.to_owned(), resource.to_owned())), "ambiguous_policy")?;
        need(basename(text(&p["key_snapshot"])?), "schema_invalid")?;
        need(
            p["client_claim"] == "azp" || p["client_claim"] == "client_id",
            "schema_invalid",
        )?;
        if !p["workspace_claim"].is_null() {
            let claim = text(&p["workspace_claim"])?;
            need(
                !claim.is_empty()
                    && claim.len() <= 64
                    && claim.as_bytes()[0].is_ascii_alphabetic()
                    && claim.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && ![
                        "iss", "sub", "aud", "exp", "iat", "nbf", "scope", "dct", "azp",
                        "client_id",
                    ]
                    .contains(&claim),
                "schema_invalid",
            )?;
        }
        scopes(&p["discovery_scopes"], 1, 8)?;
        let read_scope = text(&p["read_scope"])?;
        need(
            !["climax:execute", "climax:control"].contains(&read_scope)
                && scopes(&json!([read_scope]), 1, 1).is_ok(),
            "scope_promotion",
        )?;
    }
    Ok(result)
}
fn validate_native_authorities(enrollment: &Value, cfg: &Value) -> Result<()> {
    let rows = enrollment["native_authorities"]
        .as_array()
        .ok_or("schema_invalid")?;
    need(rows.len() <= MAX_BINDINGS, "bounds_exceeded")?;
    let epoch = uint(&cfg["policy_epoch"])?.to_string();
    let mut principals = BTreeSet::new();
    for row in rows {
        keys(row, &["identity", "authority"])?;
        validate(&row["identity"], "identity")?;
        validate(&row["authority"], "authority_snapshot")?;
        need(
            same_physical_identity(&row["identity"], &enrollment["identity"])
                && row["identity"]["policy_epoch"] == epoch
                && row["authority"]["membership_mode"] == "standalone"
                && row["authority"]["approval"] == "standing"
                && row["authority"]["grant"]["principal"] == row["identity"]["principal"]
                && row["authority"]["grant"]["host_ref"] == row["identity"]["host_ref"]
                && row["authority"]["grant"]["host_generation"] == row["identity"]["host_generation"]
                && row["authority"]["grant"]["policy_epoch"] == row["identity"]["policy_epoch"],
            "binding_mismatch",
        )?;
        need(
            principals.insert(canonical(&row["identity"]["principal"])?),
            "ambiguous_policy",
        )?;
    }
    Ok(())
}

/// Strictly validate the versioned host-owned enrollment extension. Historical
/// bootstrap identity/authority remain present and are never rewritten by mapping.
pub fn validate_enrollment(enrollment: &Value) -> Result<()> {
    need(enrollment["schema"] == "climax.host-enrollment/2", "unsupported_enrollment")?;
    let cfg = config(enrollment)?;
    need(
        uint(&cfg["not_before"])? < uint(&cfg["expires"])?,
        "schema_invalid",
    )?;
    let providers = provider_map(cfg)?;
    validate_native_authorities(enrollment, cfg)?;
    let bindings = cfg["bindings"].as_array().ok_or("schema_invalid")?;
    need(bindings.len() <= MAX_BINDINGS, "bounds_exceeded")?;
    let mut ids = BTreeSet::new();
    let mut aliases = BTreeMap::<Vec<u8>, Vec<u8>>::new();
    let mut target_matches = BTreeSet::new();
    for row in bindings {
        keys(
            row,
            &[
                "id",
                "provider",
                "match",
                "principal",
                "targets",
                "capabilities",
                "enabled",
                "not_before",
                "expires",
            ],
        )?;
        need(id(text(&row["id"])?, 128) && ids.insert(text(&row["id"])?.to_owned()), "schema_invalid")?;
        let pid = text(&row["provider"])?;
        let p = providers.get(pid).ok_or("schema_invalid")?;
        keys(&row["match"], &["subject", "tenant", "client", "workspace"])?;
        fingerprint_text(&row["match"]["subject"], false)?;
        fingerprint_text(&row["match"]["tenant"], false)?;
        fingerprint_text(&row["match"]["client"], false)?;
        fingerprint_text(&row["match"]["workspace"], true)?;
        need(
            !p["workspace_claim"].is_null() || row["match"]["workspace"].is_null(),
            "binding_mismatch",
        )?;
        validate(&row["principal"], "principal")?;
        keys(&row["capabilities"], &["read", "execute", "control"])?;
        need(
            ["read", "execute", "control"]
                .iter()
                .all(|k| row["capabilities"][*k].is_boolean()),
            "schema_invalid",
        )?;
        need(row["enabled"].is_boolean(), "schema_invalid")?;
        let nb = uint(&row["not_before"])?;
        let ex = uint(&row["expires"])?;
        need(nb < ex, "schema_invalid")?;
        let targets = row["targets"].as_array().ok_or("schema_invalid")?;
        need((1..=MAX_TARGETS).contains(&targets.len()), "bounds_exceeded")?;
        let principal = canonical(&row["principal"])?;
        let external = canonical(&json!([p["issuer"], row["match"]]))?;
        if let Some(old) = aliases.insert(principal.clone(), external.clone()) {
            need(old == external, "principal_alias")?;
        }
        for t in targets {
            target(t)?;
            need(t["project_id"] == row["principal"]["project"], "binding_mismatch")?;
            let k = canonical(&json!([row["provider"], row["match"], t]))?;
            need(target_matches.insert(k), "ambiguous_policy")?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExternal {
    pub provider: String,
    pub issuer: String,
    pub resource: String,
    pub subject: String,
    pub tenant: Option<String>,
    pub client: Option<String>,
    pub workspace: Option<String>,
    pub scopes: Vec<String>,
}
impl VerifiedExternal {
    pub fn decode(value: &Value) -> Result<Self> {
        keys(
            value,
            &[
                "schema",
                "provider",
                "issuer",
                "resource",
                "subject",
                "tenant",
                "client",
                "workspace",
                "scopes",
            ],
        )?;
        need(value["schema"] == VERIFIED_SCHEMA, "verified_input_required")?;
        let required = |v: &Value| -> Result<String> {
            let s = text(v)?;
            need(ascii_printable(s), "verified_input_required")?;
            Ok(s.to_owned())
        };
        let optional = |v: &Value| -> Result<Option<String>> {
            if v.is_null() {
                Ok(None)
            } else {
                required(v).map(Some)
            }
        };
        let provider = text(&value["provider"])?;
        need(id(provider, 128), "verified_input_required")?;
        Ok(Self {
            provider: provider.to_owned(),
            issuer: required(&value["issuer"])?,
            resource: required(&value["resource"])?,
            subject: required(&value["subject"])?,
            tenant: optional(&value["tenant"])?,
            client: optional(&value["client"])?,
            workspace: optional(&value["workspace"])?,
            scopes: scopes(&value["scopes"], 0, MAX_SCOPES)?,
        })
    }
}

fn identity_dir(enrollment_path: &Path) -> Result<std::path::PathBuf> {
    let config = enrollment_path.parent().ok_or("unsafe_root")?;
    let dir = config.join("identity");
    ipc::private_root(&dir)?;
    Ok(dir)
}
pub fn fingerprint_key(enrollment_path: &Path, enrollment: &Value) -> Result<Vec<u8>> {
    let cfg = config(enrollment)?;
    let key_id = text(&cfg["fingerprint_key_id"])?;
    need(basename(key_id), "privacy_key")?;
    let path = identity_dir(enrollment_path)?.join(format!("{key_id}.key"));
    let m = fs::symlink_metadata(&path).map_err(ipc::err)?;
    need(
        m.is_file()
            && !m.file_type().is_symlink()
            && m.nlink() == 1
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o777 == 0o600,
        "privacy_key",
    )?;
    let raw = ipc::read_regular(&path, 32)?;
    need(raw.len() == 32, "privacy_key")?;
    Ok(raw)
}
pub fn verifier_inputs(enrollment_path: &Path, enrollment: &Value) -> Result<Vec<(Value, Value)>> {
    let cfg = config(enrollment)?;
    let mut out = Vec::new();
    let dir = identity_dir(enrollment_path)?;
    for p in cfg["providers"].as_array().ok_or("schema_invalid")? {
        let path = dir.join(text(&p["key_snapshot"])?);
        let jwks = ipc::production::load(&path)?;
        need(canonical(&jwks)?.len() <= MAX_CONFIG, "bounds_exceeded")?;
        out.push((p.clone(), jwks));
    }
    Ok(out)
}
fn fingerprint(key: &[u8], issuer: &str, claim: &str, value: &str) -> Result<String> {
    need(key.len() == 32, "privacy_key")?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"climax.identity-fingerprint/1\0");
    ctx.update(&canonical(&json!([issuer, claim, value]))?);
    Ok(hex(ctx.sign().as_ref()))
}
fn facts(verified: &VerifiedExternal, p: &Value, key: &[u8]) -> Result<Value> {
    need(
        verified.issuer == text(&p["issuer"])? && verified.resource == text(&p["resource"])?,
        "provider_mismatch",
    )?;
    need(
        verified
            .scopes
            .iter()
            .any(|s| p["discovery_scopes"].as_array().unwrap().iter().any(|d| d.as_str() == Some(s.as_str()))),
        "discovery_scope",
    )?;
    if p["workspace_claim"].is_null() {
        need(verified.workspace.is_none(), "provider_mismatch")?;
    }
    let client_claim = text(&p["client_claim"])?;
    Ok(json!({
        "subject":fingerprint(key,&verified.issuer,"sub",&verified.subject)?,
        "tenant":verified.tenant.as_ref().map(|v|fingerprint(key,&verified.issuer,"dct",v)).transpose()?,
        "client":verified.client.as_ref().map(|v|fingerprint(key,&verified.issuer,client_claim,v)).transpose()?,
        "workspace":match (&verified.workspace,&p["workspace_claim"]) {
            (Some(v),claim) if !claim.is_null()=>Some(fingerprint(key,&verified.issuer,text(claim)?,v)?),
            (None,_)=>None,
            _=>return Err("provider_mismatch".into()),
        }
    }))
}

#[derive(Clone, Debug)]
pub struct MappedExternal {
    pub verified: VerifiedExternal,
    pub identity: Value,
    pub authority: Value,
    pub principal: Value,
    pub target: Value,
    pub capabilities: Vec<String>,
    pub provider: String,
    pub match_facts: Value,
}
fn same_native_authority_except_policy_epoch(old: &Value, new: &Value) -> Result<bool> {
    keys(old, &["identity", "authority"])?;
    keys(new, &["identity", "authority"])?;
    let old_identity = old["identity"].clone();
    let mut new_identity = new["identity"].clone();
    let old_authority = old["authority"].clone();
    let mut new_authority = new["authority"].clone();
    new_identity["policy_epoch"] = old_identity["policy_epoch"].clone();
    new_authority["grant"]["policy_epoch"] = old_authority["grant"]["policy_epoch"].clone();
    Ok(old_identity == new_identity && old_authority == new_authority)
}
fn current_native(enrollment: &Value, principal: &Value) -> Result<(Value, Value)> {
    let rows = enrollment["native_authorities"].as_array().ok_or("schema_invalid")?;
    let found: Vec<_> = rows
        .iter()
        .filter(|row| row["identity"]["principal"] == *principal)
        .collect();
    need(found.len() == 1, "native_authority_denied")?;
    Ok((found[0]["identity"].clone(), found[0]["authority"].clone()))
}
pub fn map(
    enrollment: &Value,
    verified: VerifiedExternal,
    key: &[u8],
    target_value: &Value,
    peer_scopes: &[String],
    now: u64,
) -> Result<MappedExternal> {
    validate_enrollment(enrollment)?;
    let cfg = config(enrollment)?;
    now_active(cfg, now)?;
    let p = provider(cfg, &verified.provider)?;
    let match_facts = facts(&verified, p, key)?;
    need(
        match_facts["tenant"].is_string() && match_facts["client"].is_string(),
        "missing_context",
    )?;
    target(target_value)?;
    let rows = cfg["bindings"].as_array().ok_or("schema_invalid")?;
    let found: Vec<_> = rows
        .iter()
        .filter(|row| {
            row["provider"] == verified.provider
                && row["match"] == match_facts
                && row["targets"]
                    .as_array()
                    .is_some_and(|targets| targets.contains(target_value))
        })
        .collect();
    need(found.len() == 1, "not_admitted")?;
    let row = found[0];
    need(row["enabled"] == true, "not_admitted")?;
    now_active(row, now)?;
    let mut capabilities = Vec::new();
    let token_has = |scope: &str| verified.scopes.iter().any(|s| s == scope);
    let peer_has = |scope: &str| peer_scopes.iter().any(|s| s == scope);
    let read_scope = text(&p["read_scope"])?;
    for (name, token_scope) in [
        ("read", read_scope),
        ("execute", "climax:execute"),
        ("control", "climax:control"),
    ] {
        let scope = format!("climax:{name}");
        if row["capabilities"][name] == true && token_has(token_scope) && peer_has(&scope) {
            capabilities.push(scope);
        }
    }
    let principal = row["principal"].clone();
    let (identity, authority) = current_native(enrollment, &principal)?;
    need(
        identity["principal"] == principal
            && identity["host_ref"] == target_value["host_ref"]
            && identity["host_generation"] == target_value["host_generation"]
            && identity["principal"]["project"] == target_value["project_id"]
            && identity["policy_epoch"].as_str() == Some(uint(&cfg["policy_epoch"])?.to_string().as_str()),
        "native_authority_denied",
    )?;
    Ok(MappedExternal {
        verified,
        identity,
        authority,
        principal,
        target: target_value.clone(),
        capabilities,
        provider: text(&row["provider"])?.to_owned(),
        match_facts,
    })
}

pub fn effective_enrollment(enrollment: &Value, mapped: &MappedExternal) -> Value {
    let mut value = enrollment.clone();
    value["identity"] = mapped.identity.clone();
    value["authority"] = mapped.authority.clone();
    value
}
pub fn policy_binding(enrollment: &Value) -> Result<(u64, String)> {
    let cfg = config(enrollment)?;
    Ok((uint(&cfg["policy_epoch"])?, raw_digest(&canonical(enrollment)?)))
}
pub fn legacy_policy_binding(enrollment: &Value) -> Result<(u64, String)> {
    need(enrollment["schema"] == "climax.host-enrollment/1", "unsupported_enrollment")?;
    let epoch = text(&enrollment["identity"]["policy_epoch"])?
        .parse::<u64>()
        .map_err(|_| "schema_invalid")?;
    need(epoch <= 9_007_199_254_740_991, "schema_invalid")?;
    Ok((epoch, raw_digest(&canonical(enrollment)?)))
}
pub fn initial_policy_successor(previous: &Value, candidate: &Value, now: u64) -> Result<(u64, String)> {
    let old = legacy_policy_binding(previous)?;
    validate_enrollment(candidate)?;
    let next = policy_binding(candidate)?;
    need(next.0 > old.0, "stale_policy")?;
    now_active(config(candidate)?, now)?;
    let native = candidate["native_authorities"].as_array().ok_or("schema_invalid")?;
    need(native.len() == 1, "native_enrollment_change")?;
    let old_native = json!({"identity":previous["identity"],"authority":previous["authority"]});
    need(
        native[0]["identity"]["principal"] == previous["identity"]["principal"]
            && same_native_authority_except_policy_epoch(&old_native, &native[0])?,
        "native_enrollment_change",
    )?;
    Ok(next)
}
pub fn policy_successor(previous: &Value, candidate: &Value, now: u64) -> Result<(u64, String)> {
    validate_enrollment(previous)?;
    validate_enrollment(candidate)?;
    let old = config(previous)?;
    let new = config(candidate)?;
    need(uint(&new["policy_epoch"])? > uint(&old["policy_epoch"])?, "stale_policy")?;
    need(
        old["fingerprint_key_id"] == new["fingerprint_key_id"],
        "key_migration_required",
    )?;
    now_active(new, now)?;
    let old_providers = provider_map(old)?;
    let new_providers = provider_map(new)?;
    let new_rows: BTreeMap<_, _> = new["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (text(&r["id"]).unwrap().to_owned(), r))
        .collect();
    let old_native = previous["native_authorities"].as_array().ok_or("schema_invalid")?;
    let candidate_native = candidate["native_authorities"].as_array().ok_or("schema_invalid")?;
    need(candidate_native.len() == old_native.len(), "native_enrollment_change")?;
    for old_row in old_native {
        let found: Vec<_> = candidate_native
            .iter()
            .filter(|row| row["identity"]["principal"] == old_row["identity"]["principal"])
            .collect();
        need(
            found.len() == 1 && same_native_authority_except_policy_epoch(old_row, found[0])?,
            "native_enrollment_change",
        )?;
    }
    for row in old["bindings"].as_array().unwrap() {
        let id = text(&row["id"])?;
        let next = new_rows.get(id).ok_or("association_tombstone_required")?;
        need(
            row["provider"] == next["provider"]
                && row["match"] == next["match"]
                && row["principal"] == next["principal"],
            "association_reassignment",
        )?;
        let op = old_providers.get(text(&row["provider"])?).ok_or("schema_invalid")?;
        let np = new_providers.get(text(&next["provider"])?).ok_or("schema_invalid")?;
        need(
            ["issuer", "resource", "client_claim", "workspace_claim"]
                .iter()
                .all(|field| op[*field] == np[*field]),
            "provider_reassignment",
        )?;
    }
    policy_binding(candidate)
}

pub fn whoami(
    enrollment: &Value,
    verified: &VerifiedExternal,
    key: &[u8],
    observed_target: &Value,
    now: u64,
) -> Result<Value> {
    validate_enrollment(enrollment)?;
    let cfg = config(enrollment)?;
    now_active(cfg, now)?;
    let p = provider(cfg, &verified.provider)?;
    let f = facts(verified, p, key)?;
    target(observed_target)?;
    let mut projected_target = observed_target.clone();
    let mapping = if f["tenant"].is_string() && f["client"].is_string() {
        let rows = cfg["bindings"].as_array().ok_or("schema_invalid")?;
        let candidates: Vec<_> = rows
            .iter()
            .filter(|row| {
                row["provider"] == verified.provider
                    && row["match"] == f
                    && row["enabled"] == true
                    && row["not_before"].as_u64().is_some_and(|v| v <= now)
                    && row["expires"].as_u64().is_some_and(|v| now < v)
            })
            .flat_map(|row| row["targets"].as_array().into_iter().flatten())
            .filter(|target| {
                target["host_ref"] == observed_target["host_ref"]
                    && target["host_generation"] == observed_target["host_generation"]
            })
            .collect();
        if candidates.len() == 1 {
            projected_target = candidates[0].clone();
            "matched"
        } else {
            "not_admitted"
        }
    } else {
        "not_admitted"
    };
    let mut verified_scopes = verified.scopes.clone();
    verified_scopes.sort();
    let missing_claims = [
        if f["tenant"].is_null() { Some("tenant") } else { None },
        if f["client"].is_null() { Some("client") } else { None },
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let value = json!({
        "schema":PROJECTION_SCHEMA,
        "authority":"identity_projection_only",
        "provider":verified.provider,
        "mechanism":"oauth_jwt",
        "issuer":verified.issuer,
        "resource":verified.resource,
        "fingerprint_key_id":cfg["fingerprint_key_id"],
        "subject":f["subject"],
        "tenant":f["tenant"],
        "client":f["client"],
        "workspace":f["workspace"],
        "scopes":verified_scopes,
        "missing_claims":missing_claims,
        "mapping":mapping,
        "target":{
            "hostname":enrollment["hostname"],
            "project_id":projected_target["project_id"],
            "host_ref":projected_target["host_ref"],
            "host_generation":projected_target["host_generation"]
        }
    });
    need(canonical(&value)?.len() <= 8192, "projection_limit")?;
    Ok(value)

}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(subject: &str) -> Value {
        json!({"issuer":"climax:external","subject":subject,"tenant":"team","project":"project"})
    }
    fn identity(subject: &str) -> Value {
        let value: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v1/corpus.json"
        ))
        .unwrap();
        let mut i = value["fixtures"]["plan"]["identity"].clone();
        i["principal"] = principal(subject);
        i["host_ref"] = json!("host");
        i["host_generation"] = json!("9");
        i["policy_epoch"] = json!("7");
        i["principal_generation"] = json!("1");
        i["membership_generation"] = json!("1");
        i
    }
    fn authority(subject: &str) -> Value {
        let value: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v1/corpus.json"
        ))
        .unwrap();
        let mut a = value["fixtures"]["plan"]["authority"].clone();
        a["grant"]["principal"] = principal(subject);
        a["grant"]["host_ref"] = json!("host");
        a["grant"]["host_generation"] = json!("9");
        a["grant"]["policy_epoch"] = json!("7");
        a
    }
    fn fixture() -> (Value, VerifiedExternal, Vec<u8>, Value) {
        let key = (0u8..32).collect::<Vec<_>>();
        let verified = VerifiedExternal {
            provider:"provider".into(),issuer:"https://issuer.example".into(),
            resource:"https://resource.example/mcp".into(),subject:"alice".into(),
            tenant:Some("tenant".into()),client:Some("client".into()),workspace:None,
            scopes:vec!["climax:read".into(),"climax:execute".into(),"climax:control".into()],
        };
        let p = json!({"id":"provider","issuer":verified.issuer,"resource":verified.resource,
            "key_snapshot":"provider.jwks.json","client_claim":"azp","workspace_claim":null,
            "discovery_scopes":["climax:read"],"read_scope":"climax:read"});
        let target = json!({"project_id":"project","host_ref":"host","host_generation":"9"});
        let f = facts(&verified,&p,&key).unwrap();
        let binding = json!({"id":"alice","provider":"provider","match":f,"principal":principal("alice"),
            "targets":[target.clone()],"capabilities":{"read":true,"execute":true,"control":false},
            "enabled":true,"not_before":0,"expires":200});
        let base = identity("bootstrap");
        let e = json!({"schema":"climax.host-enrollment/2","hostname":"host","identity":base,
            "components":{},"authority":authority("bootstrap"),"native_authorities":[
                {"identity":identity("bootstrap"),"authority":authority("bootstrap")},
                {"identity":identity("alice"),"authority":authority("alice")},
                {"identity":identity("bob"),"authority":authority("bob")}
            ],"external_identity":{"schema":CONFIG_SCHEMA,"policy_epoch":7,"fingerprint_key_id":"key-1",
                "not_before":0,"expires":200,"providers":[p],"bindings":[binding]},
            "workspace":"/tmp/example","executables":[],"execution_store":null,"admissions":false,"new_retry_domain":true});
        (e,verified,key,target)
    }
    #[test]
    fn discovery_mapping_intersects_all_three_scope_sources() {
        let (mut e, verified, key, target) = fixture();
        let names = ["read", "execute", "control"];
        for policy in 0..8 {
            for token in 0..8 {
                for peer in 0..8 {
                    let mut evidence = verified.clone();
                    evidence.scopes.clear();
                    let mut local = Vec::new();
                    let mut expected = Vec::new();
                    for (bit, name) in names.iter().enumerate() {
                        let scope = format!("climax:{name}");
                        e["external_identity"]["bindings"][0]["capabilities"][*name] = json!(policy & (1 << bit) != 0);
                        if token & (1 << bit) != 0 { evidence.scopes.push(scope.clone()); }
                        if peer & (1 << bit) != 0 { local.push(scope.clone()); }
                        if (policy & token & peer) & (1 << bit) != 0 { expected.push(scope); }
                    }
                    let before = e.clone();
                    let mapped = map(&e, evidence, &key, &target, &local, 100);
                    if token & 1 == 0 {
                        assert_eq!(mapped.err().as_deref(), Some("discovery_scope"));
                    } else {
                        let mapped = mapped.unwrap();
                        assert_eq!(mapped.capabilities, expected);
                        assert_eq!(mapped.target, target);
                    }
                    assert_eq!(e, before);
                }
            }
        }
    }

    #[test]
    fn discovery_mapping_rechecks_expiry_revocation_and_native_binding() {
        let (e, verified, key, target) = fixture();
        let peer = vec!["climax:read".into(), "climax:execute".into(), "climax:control".into()];
        for change in 0..7 {
            let mut current = e.clone();
            match change {
                0 => current["external_identity"]["bindings"] = json!([]),
                1 => current["external_identity"]["bindings"][0]["enabled"] = json!(false),
                2 => current["external_identity"]["bindings"][0]["expires"] = json!(100),
                3 => current["external_identity"]["bindings"][0]["not_before"] = json!(101),
                4 => current["external_identity"]["expires"] = json!(100),
                5 => current["native_authorities"] = json!([]),
                _ => current["native_authorities"][1]["authority"]["grant"]["principal"]["subject"] = json!("foreign"),
            }
            assert!(map(&current, verified.clone(), &key, &target, &peer, 100).is_err(), "change {change}");
        }
        for field in ["project_id", "host_ref", "host_generation"] {
            let mut foreign = target.clone(); foreign[field] = json!("10");
            assert!(map(&e, verified.clone(), &key, &foreign, &peer, 100).is_err());
        }
    }

    #[test]
    fn shared_adapter_users_keep_independent_capabilities_and_principals() {
        let (mut e,verified,key,target)=fixture();
        validate_enrollment(&e).unwrap();
        let peer=vec!["climax:read".into(),"climax:execute".into(),"climax:control".into()];
        let mapped=map(&e,verified.clone(),&key,&target,&peer,100).unwrap();
        assert_eq!(mapped.principal,principal("alice"));
        assert_eq!(mapped.capabilities,vec!["climax:read".to_owned(),"climax:execute".to_owned()]);
        let p=e["external_identity"]["providers"][0].clone();
        let bob=VerifiedExternal{subject:"bob".into(),..verified};
        let f=facts(&bob,&p,&key).unwrap();
        e["external_identity"]["bindings"].as_array_mut().unwrap().push(json!({
            "id":"bob","provider":"provider","match":f,"principal":principal("bob"),
            "targets":[target.clone()],"capabilities":{"read":true,"execute":false,"control":true},
            "enabled":true,"not_before":0,"expires":200
        }));
        validate_enrollment(&e).unwrap();
        let mapped_bob=map(&e,bob,&key,&target,&peer,100).unwrap();
        assert_eq!(mapped_bob.principal,principal("bob"));
        assert_eq!(mapped_bob.capabilities,vec!["climax:read".to_owned(),"climax:control".to_owned()]);
    }
    #[test]
    fn wrong_target_revocation_and_native_grant_fail_closed() {
        let (mut e,verified,key,target)=fixture();
        let peer=vec!["climax:read".into(),"climax:execute".into()];
        assert!(map(&e,verified.clone(),&key,&json!({"project_id":"project","host_ref":"host","host_generation":"10"}),&peer,100).is_err());
        e["external_identity"]["bindings"][0]["enabled"]=json!(false);
        assert!(map(&e,verified.clone(),&key,&target,&peer,100).is_err());
        e["external_identity"]["bindings"][0]["enabled"]=json!(true);
        e["native_authorities"].as_array_mut().unwrap().remove(1);
        assert!(map(&e,verified,&key,&target,&peer,100).is_err());
    }
    #[test]
    fn forward_epoch_preserves_association_and_rejects_rollback() {
        let (e,_,_,_)=fixture();
        let mut next=e.clone();
        next["external_identity"]["policy_epoch"]=json!(8);
        next["external_identity"]["bindings"][0]["enabled"]=json!(false);
        for row in next["native_authorities"].as_array_mut().unwrap() {
            row["identity"]["policy_epoch"]=json!("8");
            row["authority"]["grant"]["policy_epoch"]=json!("8");
        }
        assert_eq!(policy_successor(&e,&next,100).unwrap().0,8);
        assert!(policy_successor(&next,&e,100).is_err());
        let mut reassigned=next.clone();
        reassigned["external_identity"]["policy_epoch"]=json!(9);
        reassigned["external_identity"]["bindings"][0]["principal"]=principal("bob");
        for row in reassigned["native_authorities"].as_array_mut().unwrap() {
            row["identity"]["policy_epoch"]=json!("9");
            row["authority"]["grant"]["policy_epoch"]=json!("9");
        }
        assert!(policy_successor(&next,&reassigned,100).is_err());
    }
    #[test]
    fn malformed_ambiguous_and_coordinated_policy_fail_closed() {
        let (e,verified,key,target)=fixture();

        let mut duplicate=e.clone();
        let mut provider=duplicate["external_identity"]["providers"][0].clone();
        provider["id"]=json!("provider-2");
        duplicate["external_identity"]["providers"].as_array_mut().unwrap().push(provider);
        assert!(validate_enrollment(&duplicate).is_err());

        let mut ambiguous=e.clone();
        let mut row=ambiguous["external_identity"]["bindings"][0].clone();
        row["id"]=json!("ambiguous");
        ambiguous["external_identity"]["bindings"].as_array_mut().unwrap().push(row);
        assert!(validate_enrollment(&ambiguous).is_err());

        let mut alias=e.clone();
        let p=alias["external_identity"]["providers"][0].clone();
        let bob=VerifiedExternal{subject:"bob".into(),..verified};
        let bob_facts=facts(&bob,&p,&key).unwrap();
        alias["external_identity"]["bindings"].as_array_mut().unwrap().push(json!({
            "id":"bob","provider":"provider","match":bob_facts,"principal":principal("alice"),
            "targets":[target],"capabilities":{"read":true,"execute":false,"control":false},
            "enabled":true,"not_before":0,"expires":200
        }));
        assert!(validate_enrollment(&alias).is_err());

        let mut coordinated=e.clone();
        coordinated["native_authorities"][0]["authority"]["membership_mode"]=json!("coordinated");
        assert!(validate_enrollment(&coordinated).is_err());
    }

    #[test]
    fn principal_is_part_of_retry_slot_and_unknown_whoami_has_no_authority() {
        let (mut e,verified,key,target)=fixture();
        let peer=vec!["climax:read".into(),"climax:execute".into(),"climax:control".into()];
        let alice=map(&e,verified.clone(),&key,&target,&peer,100).unwrap();

        let p=e["external_identity"]["providers"][0].clone();
        let bob=VerifiedExternal{subject:"bob".into(),..verified.clone()};
        let bob_facts=facts(&bob,&p,&key).unwrap();
        e["external_identity"]["bindings"].as_array_mut().unwrap().push(json!({
            "id":"bob","provider":"provider","match":bob_facts,"principal":principal("bob"),
            "targets":[target.clone()],"capabilities":{"read":true,"execute":true,"control":true},
            "enabled":true,"not_before":0,"expires":200
        }));
        let bob_map=map(&e,bob,&key,&target,&peer,100).unwrap();

        let corpus:Value=serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v1/corpus.json"
        )).unwrap();
        let mut retry_a=corpus["fixtures"]["public-request"]["retry"].clone();
        retry_a["principal"]=alice.principal;
        let mut retry_b=retry_a.clone();
        retry_b["principal"]=bob_map.principal;
        assert_ne!(
            crate::decisions::retry_slot(&retry_a).unwrap(),
            crate::decisions::retry_slot(&retry_b).unwrap()
        );

        let unknown=VerifiedExternal{subject:"unknown".into(),..verified};
        let projection=whoami(&e,&unknown,&key,&target,100).unwrap();
        assert_eq!(projection["mapping"],"not_admitted");
        let raw=canonical(&projection).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("unknown"));
        assert!(projection.get("principal").is_none());
    }

    #[test]
    fn existing_v1_policy_is_anchored_before_forward_v2_epoch() {
        let (candidate,_,_,_)=fixture();
        let mut previous=candidate.clone();
        previous["schema"]=json!("climax.host-enrollment/1");
        previous.as_object_mut().unwrap().remove("native_authorities");
        previous.as_object_mut().unwrap().remove("external_identity");

        let mut next=candidate.clone();
        next["external_identity"]["policy_epoch"]=json!(8);
        next["external_identity"]["bindings"]=json!([]);
        next["native_authorities"]=json!([next["native_authorities"][0].clone()]);
        for row in next["native_authorities"].as_array_mut().unwrap() {
            row["identity"]["policy_epoch"]=json!("8");
            row["authority"]["grant"]["policy_epoch"]=json!("8");
        }
        let old=legacy_policy_binding(&previous).unwrap();
        assert_eq!(old.0,7);
        let selected=initial_policy_successor(&previous,&next,100).unwrap();
        assert_eq!(selected.0,8);
        assert_ne!(selected.1,old.1);
    }

}