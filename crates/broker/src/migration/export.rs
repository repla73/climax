pub fn inventory(source_path: &Path, manifest_raw: &[u8]) -> Result<Value> {
    let manifest = parse_manifest(manifest_raw)?;
    let before = file_digest(source_path)?;
    require(before == manifest["source"]["archive_digest"] && before == manifest["source"]["blob_digest"], "quarantined")?;
    regular_file(source_path)?;
    let conn = db(Connection::open_with_flags(source_path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW))?;
    db(conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; BEGIN;"))?;
    let integrity: String = db(conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)))?;
    if integrity != "ok" {
        drop(conn);
        return Ok(json!({"schema":"climax.m14-inventory/1","recognized_schema":null,"archive_digest":before,
            "operation_state_counts":{"terminal":0,"pre_t1":0,"post_t1":0,"uncertain":0,"corrupt":1,"unknown_version":0,"orphaned":0},
            "read_only":true,"exportable":false,"reason":"corrupt"}));
    }
    if recognize_schema(&conn) == Err("unsupported_version") {
        drop(conn);
        return Ok(json!({"schema":"climax.m14-inventory/1","recognized_schema":null,"archive_digest":before,
            "operation_state_counts":{"terminal":0,"pre_t1":0,"post_t1":0,"uncertain":0,"corrupt":0,"unknown_version":1,"orphaned":0},
            "read_only":true,"exportable":false,"reason":"unknown_version"}));
    }
    recognize_schema(&conn)?;
    let tables = table_summary(&conn)?;
    let orphans = orphan_count(&conn)?;
    let ops = match inspect_operations(&conn) {
        Ok(v) => v,
        Err(_) => {
            drop(conn);
            return Ok(json!({"schema":"climax.m14-inventory/1","recognized_schema":LEGACY_SCHEMA_VERSION,"archive_digest":before,"tables":tables,
                "operation_state_counts":{"terminal":0,"pre_t1":0,"post_t1":0,"uncertain":0,"corrupt":1,"unknown_version":0,"orphaned":orphans},
                "read_only":true,"exportable":false,"reason":"corrupt"}));
        }
    };
    let bindings = binding_rows(&conn)?;
    let writer: Option<String> = db(conn.query_row("SELECT writer_id FROM v2_writer_slot WHERE singleton=1", [], |r| r.get(0)).optional())?;
    db(conn.execute_batch("COMMIT"))?;
    drop(conn);
    let after = file_digest(source_path)?;
    require(before == after, "quarantined")?;
    let max_operation = ops.iter().map(|o| o.reservation_sequence.max(o.max_t1_sequence).max(o.t2_sequence)).max().unwrap_or(0);
    require(uint(&manifest["source"]["operation_high_water"], "schema_invalid")? == max_operation, "quarantined")?;
    require(uint(&manifest["source"]["owner_claim_high_water"], "schema_invalid")? == bindings.len() as u64, "quarantined")?;
    Ok(json!({
        "schema":"climax.m14-inventory/1","recognized_schema":LEGACY_SCHEMA_VERSION,"source_store_uuid":manifest["source"]["store_uuid"],
        "source_store_generation":manifest["source"]["store_generation"],"archive_digest":before,"snapshot_method":manifest["snapshot_method"],
        "tables":tables,"operation_state_counts":class_counts(&ops,orphans),"writer_owner":writer,
        "public_retry_binding_count":bindings.len(),"operation_high_water":manifest["source"]["operation_high_water"],
        "owner_claim_high_water":manifest["source"]["owner_claim_high_water"],
        "audit_high_water":manifest["audit_checkpoint"]["high_water"],"evidence_high_water":manifest["evidence_checkpoint"]["high_water"],
        "audit_checkpoint":manifest["audit_checkpoint"],"evidence_checkpoint":manifest["evidence_checkpoint"],
        "canonical_provenance":{"legacy_version":"arch-gpt-canonical-json-v1","legacy_plan_domain":LEGACY_DIGEST_DOMAIN,"archive_digest":before},
        "read_only":true,"exportable":orphans==0
    }))
}

pub fn export(source_path: &Path, manifest_raw: &[u8]) -> Result<PreparedMigration> {
    let manifest = parse_manifest(manifest_raw)?;
    verify_import_ledger_binding(&manifest["import_ledger"])?;
    let before = file_digest(source_path)?;
    require(before == manifest["source"]["archive_digest"] && before == manifest["source"]["blob_digest"], "quarantined")?;
    let conn = open_source(source_path)?;
    let tables = table_summary(&conn)?;
    let orphans = orphan_count(&conn)?;
    require(orphans == 0, "quarantined")?;
    let ops = inspect_operations(&conn)?;
    let bindings = binding_rows(&conn)?;
    let max_operation = ops.iter().map(|o| o.reservation_sequence.max(o.max_t1_sequence).max(o.t2_sequence)).max().unwrap_or(0);
    require(uint(&manifest["source"]["operation_high_water"], "schema_invalid")? == max_operation, "quarantined")?;
    require(uint(&manifest["source"]["owner_claim_high_water"], "schema_invalid")? == bindings.len() as u64, "quarantined")?;
    let claims = generated_claims(&manifest, &bindings, &ops)?;
    let claim_values = Value::Array(claims.iter().map(|c| c.value().clone()).collect());
    let operation_values = enrich_operation_evidence(&conn, &operation_records(&ops))?;
    let outstanding: Vec<_> = ops.iter().filter(|o| o.classification != "terminal").map(|o| owner(&manifest,&o.id)).collect();
    if !outstanding.is_empty() {
        require(manifest["legacy_drain_available"] == true, "quarantined")?;
    }
    let export = Record::from_value(json!({
        "schema":"climax.export/1","source":provenance(&manifest),"snapshot_method":manifest["snapshot_method"],
        "legacy_admission_disabled":true,"legacy_t1_disabled":true,"legacy_drain_available":manifest["legacy_drain_available"],
        "owner_claim_count":claims.len(),"owner_claims_digest":m14_digest("claims",&claim_values)?,
        "operation_count":ops.len(),"operations_digest":m14_digest("operations",&operation_values)?,"outstanding":outstanding,"secrets_included":false
    }), "export")?;
    let routes = Value::Array(claims.iter().map(|c| json!({
        "slot_digest":c.value()["slot_digest"],"owner":c.value()["owner"],"terminal_projection":c.value()["terminal_projection"],
        "source_route_generation":c.value()["source_route_generation"],"runnable":false
    })).collect());
    let bundle = json!({
        "schema":BUNDLE_SCHEMA,
        "source_manifest":manifest.clone(),"source_manifest_digest":m14_digest("snapshot",&manifest)?,
        "export":export.value(),"claims":claim_values,"operations":operation_values,
        "canonical_provenance":{"legacy_version":"arch-gpt-canonical-json-v1","legacy_plan_domain":LEGACY_DIGEST_DOMAIN,"target_version":climax_contracts::CANONICAL_VERSION,"m14_domains":"Climax\0m14-<domain>\0v1\0"},
        "classifications":class_counts(&ops,0),"tables":tables,"owner_routes":routes,
        "audit":{"high_water":manifest["audit_checkpoint"]["high_water"],"ownership":"legacy","checkpoint_ref":manifest["audit_checkpoint"]["ref"],"checkpoint_digest":manifest["audit_checkpoint"]["digest"]},
        "evidence":{"high_water":manifest["evidence_checkpoint"]["high_water"],"ownership":"legacy-physical-owner","checkpoint_ref":manifest["evidence_checkpoint"]["ref"],"checkpoint_digest":manifest["evidence_checkpoint"]["digest"]},
        "conversion":{"version":"climax-m14-converter/1","converter_build_digest":converter_build_digest()?,"target_disposition":"fence_only","target_schema":"climax.m04.sqlite/2","target":manifest["target"],"import_ledger":manifest["import_ledger"],"inherited_defaults":false},
        "quarantine":[],"secrets_included":false
    });
    validate_bundle(&bundle)?;
    canonical(&bundle)?;
    db(conn.execute_batch("COMMIT"))?;
    drop(conn);
    require(file_digest(source_path)? == before, "quarantined")?;
    Ok(PreparedMigration { bundle, claims })
}

pub fn dry_run(source_path: &Path, manifest_raw: &[u8]) -> Result<Value> {
    let prepared = export(source_path, manifest_raw)?;
    let source=&prepared.bundle["export"]["source"];
    let report = json!({
        "schema":REPORT_SCHEMA,"bundle_digest":prepared.digest()?,"source_export_digest":digest("export",&prepared.bundle["export"] )?,
        "source_manifest_digest":prepared.bundle["source_manifest_digest"],"mapping_proofs_digest":mapping_proofs_digest(&prepared.bundle)?,
        "source":source,"target":prepared.bundle["conversion"]["target"],"target_schema":"climax.m04.sqlite/2",
        "high_water":{"owner_claim":source["owner_claim_high_water"],"operation":source["operation_high_water"],"audit":prepared.bundle["audit"]["high_water"],"evidence":prepared.bundle["evidence"]["high_water"]},
        "audit_checkpoint":prepared.bundle["audit"],"evidence_checkpoint":prepared.bundle["evidence"],
        "converter_build_digest":prepared.bundle["conversion"]["converter_build_digest"],
        "owner_claim_count":prepared.claims.len(),"operation_state_counts":prepared.bundle["classifications"],
        "owner_routes":prepared.bundle["owner_routes"],"canonical_provenance":prepared.bundle["canonical_provenance"],
        "dispositions":{"target":"fence_only","legacy_outstanding_owner":"legacy","terminal":"reference_only"},
        "quarantined_records":prepared.bundle["quarantine"].as_array().ok_or("schema_invalid")?.len(),"quarantine_reasons":prepared.bundle["quarantine"],
        "receipt_evidence_ownership":"legacy-physical-owner","admission_enabled":false,"secrets_included":false
    });
    canonical(&report)?;
    Ok(report)
}
