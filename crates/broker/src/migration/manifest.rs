fn source(v: &Value) -> Result<&Value> {
    exact(
        v,
        &[
            "repository", "commit", "path", "blob_digest", "store_uuid", "store_generation",
            "schema_version", "owner_claim_high_water", "operation_high_water", "archive_digest",
            "broker_ref", "broker_generation", "route_generation",
        ],
    )?;
    for k in ["repository", "path", "store_uuid", "schema_version", "broker_ref"] {
        is_id(&v[k])?;
    }
    is_generation(&v["store_generation"])?;
    is_generation(&v["broker_generation"])?;
    is_generation(&v["route_generation"])?;
    is_digest(&v["blob_digest"])?;
    is_digest(&v["archive_digest"])?;
    validate(&v["owner_claim_high_water"], "uint")?;
    validate(&v["operation_high_water"], "uint")?;
    let commit = text(&v["commit"], "schema_invalid")?;
    require(commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "schema_invalid")?;
    require(v["schema_version"] == LEGACY_SCHEMA_VERSION, "unsupported_version")?;
    Ok(v)
}
fn checkpoint(v: &Value) -> Result<()> {
    exact(v, &["ref", "digest", "high_water"])?;
    is_id(&v["ref"])?;
    is_digest(&v["digest"])?;
    validate(&v["high_water"], "uint")
}
fn validate_manifest(v: &Value) -> Result<()> {
    exact(
        v,
        &[
            "schema", "source", "snapshot_method", "legacy_admission_disabled", "legacy_t1_disabled",
            "legacy_drain_available", "clone_restore_unambiguous", "monotonic_freshness_proven",
            "audit_checkpoint", "evidence_checkpoint", "target", "import_ledger", "mappings",
        ],
    )?;
    require(v["schema"] == SNAPSHOT_SCHEMA, "unsupported_version")?;
    source(&v["source"])?;
    is_id(&v["snapshot_method"])?;
    require(v["legacy_admission_disabled"] == true && v["legacy_t1_disabled"] == true, "quarantined")?;
    require(v["clone_restore_unambiguous"] == true && v["monotonic_freshness_proven"] == true, "quarantined")?;
    checkpoint(&v["audit_checkpoint"])?;
    checkpoint(&v["evidence_checkpoint"])?;
    exact(&v["target"], &["store_uuid","store_generation","broker_ref","broker_generation"])?;
    is_id(&v["target"]["store_uuid"])?; is_generation(&v["target"]["store_generation"])?;
    is_id(&v["target"]["broker_ref"])?; is_generation(&v["target"]["broker_generation"])?;
    require(v["target"]["store_uuid"] != v["source"]["store_uuid"], "quarantined")?;
    if v["target"]["broker_ref"] == v["source"]["broker_ref"] {
        require(generation_gt(&v["target"]["broker_generation"], &v["source"]["broker_generation"])?, "stale_identity")?;
    }
    validate_import_ledger_binding(&v["import_ledger"])?;
    for mapping in array(&v["mappings"], "schema_invalid")? {
        exact(mapping, &["legacy", "principal_mapping_evidence_digest", "collision_coverage_evidence_digest", "claims"])?;
        let old = &mapping["legacy"];
        exact(old, &["principal_id", "tenant_id", "project_id", "idempotency_key", "operation_id"])?;
        for k in ["principal_id", "tenant_id", "project_id", "idempotency_key", "operation_id"] {
            is_id(&old[k])?;
        }
        is_digest(&mapping["principal_mapping_evidence_digest"])?;
        is_digest(&mapping["collision_coverage_evidence_digest"])?;
        require(!array(&mapping["claims"], "schema_invalid")?.is_empty(), "quarantined")?;
        for retry in array(&mapping["claims"], "schema_invalid")? {
            validate(retry, "retry_identity")?;
            require(
                retry["principal"]["tenant"] == old["tenant_id"]
                    && retry["principal"]["project"] == old["project_id"]
                    && retry["key"] == old["idempotency_key"],
                "binding_mismatch",
            )?;
        }
    }
    Ok(())
}
fn parse_manifest(raw: &[u8]) -> Result<Value> {
    let v = climax_contracts::canonical::parse(raw)?;
    validate_manifest(&v)?;
    Ok(v)
}

#[derive(Clone)]
struct LegacyOperation {
    id: String,
    principal_id: String,
    tenant_id: String,
    project_id: String,
    idempotency_key: Option<String>,
    replay_policy: String,
    reservation_sequence: u64,
    t0_digest: String,
    plan_digest: String,
    invocation_commitment: String,
    t1_count: u64,
    consumed_count: u64,
    max_t1_sequence: u64,
    t2_digest: Option<String>,
    t2_sequence: u64,
    classification: &'static str,
}
fn json_record(raw: &[u8], expected_type: &str, expected_owner: &str) -> Result<Value> {
    let v = climax_contracts::canonical::committed(raw).map_err(|_| "quarantined")?;
    let fields: &[&str] = match expected_type {
        "t0_reservation_v1" => &["record_type","operation_id","correlation_id","plan_digest","invocation_commitment","authority_snapshot_digest","identity","replay_policy","idempotency_key","resolved_profile_id","profile_policy_digest","risk_class","effect_class","managed_sink","reservation_sequence","reserved_at_ns","owner"],
        "start_permit_v1" => &["record_type","permit_id","operation_id","t0_sequence","plan_digest","invocation_commitment","resolved_profile_id","profile_policy_digest","host_ref","host_generation","executor_instance_id","executor_build_digest","readiness_report_digest","issued_at_ns","expires_at_ns","nonce","start_sequence","single_use","replay_disposition","owner"],
        "t2_settlement_v1" => &["record_type","operation_id","t0_sequence","start_sequence","plan_digest","invocation_commitment","resolved_profile_id","profile_policy_digest","terminal_evidence_digest","start_certainty","exit_certainty","cleanup_certainty","residue_certainty","publication_certainty","output_integrity","settlement","uncertainty_reason","settlement_sequence","settled_at_ns","owner"],
        _ => return Err("unsupported_version"),
    };
    exact(&v, fields).map_err(|_| "quarantined")?;
    let m = object(&v, "quarantined")?;
    require(m.get("record_type") == Some(&json!(expected_type)), "quarantined")?;
    require(m.get("owner") == Some(&json!(expected_owner)), "quarantined")?;
    if expected_type == "t0_reservation_v1" {
        exact(&v["identity"], &["principal_id","principal_generation","tenant_id","project_id","membership_generation","workspace_ref","workspace_generation","host_ref","host_generation","execution_identity","execution_identity_generation","run_as_identity","run_as_generation","elevation_grant_ref"]).map_err(|_| "quarantined")?;
    }
    Ok(v)
}
