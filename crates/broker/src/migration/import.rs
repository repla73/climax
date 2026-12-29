fn validate_bundle(bundle: &Value) -> Result<Vec<Record>> {
    exact(
        bundle,
        &[
            "schema",
            "source_manifest",
            "source_manifest_digest",
            "export",
            "claims",
            "operations",
            "canonical_provenance",
            "classifications",
            "tables",
            "owner_routes",
            "audit",
            "evidence",
            "conversion",
            "quarantine",
            "secrets_included",
        ],
    )?;
    require(
        bundle["schema"] == BUNDLE_SCHEMA && bundle["secrets_included"] == false,
        "unsupported_version",
    )?;
    is_digest(&bundle["source_manifest_digest"])?;
    exact(
        &bundle["conversion"],
        &[
            "version",
            "converter_build_digest",
            "target_disposition",
            "target_schema",
            "target",
            "import_ledger",
            "inherited_defaults",
        ],
    )?;
    require(
        bundle["conversion"]["version"] == "climax-m14-converter/1"
            && bundle["conversion"]["target_schema"] == "climax.m04.sqlite/2"
            && bundle["conversion"]["target_disposition"] == "fence_only"
            && bundle["conversion"]["inherited_defaults"] == false,
        "binding_mismatch",
    )?;
    is_digest(&bundle["conversion"]["converter_build_digest"])?;
    validate_import_ledger_binding(&bundle["conversion"]["import_ledger"])?;
    exact(
        &bundle["conversion"]["target"],
        &[
            "store_uuid",
            "store_generation",
            "broker_ref",
            "broker_generation",
        ],
    )?;
    for k in ["store_uuid", "broker_ref"] {
        is_id(&bundle["conversion"]["target"][k])?;
    }
    for k in ["store_generation", "broker_generation"] {
        is_generation(&bundle["conversion"]["target"][k])?;
    }
    require(
        array(&bundle["quarantine"], "schema_invalid")?.is_empty(),
        "quarantined",
    )?;
    exact(
        &bundle["audit"],
        &[
            "high_water",
            "ownership",
            "checkpoint_ref",
            "checkpoint_digest",
        ],
    )?;
    exact(
        &bundle["evidence"],
        &[
            "high_water",
            "ownership",
            "checkpoint_ref",
            "checkpoint_digest",
        ],
    )?;
    validate(&bundle["audit"]["high_water"], "uint")?;
    validate(&bundle["evidence"]["high_water"], "uint")?;
    is_id(&bundle["audit"]["checkpoint_ref"])?;
    is_id(&bundle["evidence"]["checkpoint_ref"])?;
    is_digest(&bundle["audit"]["checkpoint_digest"])?;
    is_digest(&bundle["evidence"]["checkpoint_digest"])?;
    require(
        bundle["audit"]["ownership"] == "legacy"
            && bundle["evidence"]["ownership"] == "legacy-physical-owner",
        "binding_mismatch",
    )?;
    exact(
        &bundle["canonical_provenance"],
        &[
            "legacy_version",
            "legacy_plan_domain",
            "target_version",
            "m14_domains",
        ],
    )?;
    require(
        bundle["canonical_provenance"]["legacy_version"] == "arch-gpt-canonical-json-v1"
            && bundle["canonical_provenance"]["legacy_plan_domain"] == LEGACY_DIGEST_DOMAIN
            && bundle["canonical_provenance"]["target_version"]
                == climax_contracts::CANONICAL_VERSION
            && bundle["canonical_provenance"]["m14_domains"] == "Climax\0m14-<domain>\0v1\0",
        "binding_mismatch",
    )?;

    let export = Record::from_value(bundle["export"].clone(), "export")?;
    let mut claims = Vec::new();
    let mut slots = BTreeSet::new();
    for value in array(&bundle["claims"], "schema_invalid")? {
        let claim = Record::from_value(value.clone(), "retry-claim")?;
        require(
            claim.value()["kind"] == "foreign_tombstone" && claim.value()["runnable"] == false,
            "foreign_owner",
        )?;
        require(
            slots.insert(text(&claim.value()["slot_digest"], "schema_invalid")?.to_owned()),
            "retry_conflict",
        )?;
        claims.push(claim);
    }
    let values = Value::Array(claims.iter().map(|c| c.value().clone()).collect());
    let operations = array(&bundle["operations"], "schema_invalid")?;
    let mut op_ids = BTreeSet::new();
    let mut counted = BTreeMap::from([
        ("terminal", 0_u64),
        ("pre_t1", 0),
        ("post_t1", 0),
        ("uncertain", 0),
        ("corrupt", 0),
        ("unknown_version", 0),
        ("orphaned", 0),
    ]);
    for op in operations {
        exact(
            op,
            &[
                "operation_id",
                "classification",
                "reservation_sequence",
                "t0_digest",
                "plan_digest",
                "invocation_commitment",
                "t1_count",
                "consumed_permit_count",
                "max_t1_sequence",
                "t2_digest",
                "terminal_evidence_digest",
                "t2_sequence",
                "receipt_store",
                "evidence_store",
            ],
        )?;
        is_id(&op["operation_id"])?;
        require(
            op_ids.insert(text(&op["operation_id"], "schema_invalid")?.to_owned()),
            "retry_conflict",
        )?;
        let class = text(&op["classification"], "schema_invalid")?;
        require(
            ["terminal", "pre_t1", "post_t1", "uncertain"].contains(&class),
            "schema_invalid",
        )?;
        *counted.get_mut(class).ok_or("schema_invalid")? += 1;
        for k in ["t0_digest", "plan_digest", "invocation_commitment"] {
            is_digest(&op[k])?;
        }
        if !op["t2_digest"].is_null() {
            is_digest(&op["t2_digest"])?;
        }
        if !op["terminal_evidence_digest"].is_null() {
            is_digest(&op["terminal_evidence_digest"])?;
        }
        for k in [
            "reservation_sequence",
            "t1_count",
            "consumed_permit_count",
            "max_t1_sequence",
            "t2_sequence",
        ] {
            validate(&op[k], "uint")?;
        }
        let t1_count = uint(&op["t1_count"], "schema_invalid")?;
        let consumed = uint(&op["consumed_permit_count"], "schema_invalid")?;
        let max_t1 = uint(&op["max_t1_sequence"], "schema_invalid")?;
        let t2_seq = uint(&op["t2_sequence"], "schema_invalid")?;
        require(
            uint(&op["reservation_sequence"], "schema_invalid")? > 0 && consumed <= t1_count,
            "quarantined",
        )?;
        match class {
            "pre_t1" => require(
                t1_count == 0
                    && consumed == 0
                    && max_t1 == 0
                    && op["t2_digest"].is_null()
                    && op["terminal_evidence_digest"].is_null()
                    && t2_seq == 0,
                "quarantined",
            )?,
            "post_t1" => require(
                t1_count > 0
                    && max_t1 > 0
                    && op["t2_digest"].is_null()
                    && op["terminal_evidence_digest"].is_null()
                    && t2_seq == 0,
                "quarantined",
            )?,
            "terminal" | "uncertain" => require(
                !op["t2_digest"].is_null()
                    && !op["terminal_evidence_digest"].is_null()
                    && t2_seq > uint(&op["reservation_sequence"], "schema_invalid")?,
                "quarantined",
            )?,
            _ => unreachable!(),
        }
        require(
            op["receipt_store"] == "legacy-physical-owner"
                && op["evidence_store"] == "legacy-physical-owner",
            "binding_mismatch",
        )?;
    }
    require(bundle["classifications"] == json!(counted), "quarantined")?;
    require(
        export.value()["owner_claim_count"] == claims.len()
            && export.value()["owner_claims_digest"] == m14_digest("claims", &values)?
            && export.value()["operation_count"] == operations.len()
            && export.value()["operations_digest"]
                == m14_digest("operations", &bundle["operations"])?
            && export.value()["secrets_included"] == false,
        "quarantined",
    )?;

    let routes = array(&bundle["owner_routes"], "schema_invalid")?;
    require(routes.len() == claims.len(), "quarantined")?;
    let by_slot: BTreeMap<_, _> = claims
        .iter()
        .map(|c| {
            (
                text(&c.value()["slot_digest"], "schema_invalid")
                    .unwrap()
                    .to_owned(),
                c,
            )
        })
        .collect();
    let mut routed = BTreeSet::new();
    for route in routes {
        exact(
            route,
            &[
                "slot_digest",
                "owner",
                "terminal_projection",
                "source_route_generation",
                "runnable",
            ],
        )?;
        is_digest(&route["slot_digest"])?;
        validate(&route["owner"], "owner")?;
        is_generation(&route["source_route_generation"])?;
        require(route["runnable"] == false, "foreign_owner")?;
        if !route["terminal_projection"].is_null() {
            exact(&route["terminal_projection"], &["ref", "digest"])?;
            is_id(&route["terminal_projection"]["ref"])?;
            is_digest(&route["terminal_projection"]["digest"])?;
        }
        let slot = text(&route["slot_digest"], "schema_invalid")?;
        require(routed.insert(slot.to_owned()), "retry_conflict")?;
        let claim = by_slot.get(slot).ok_or("quarantined")?;
        require(
            route["owner"] == claim.value()["owner"]
                && route["terminal_projection"] == claim.value()["terminal_projection"]
                && route["source_route_generation"] == claim.value()["source_route_generation"],
            "binding_mismatch",
        )?;
    }
    validate_bundle_corrections(bundle, &claims)?;
    Ok(claims)
}

fn marker_path(target: &Path) -> PathBuf {
    target.join("M14-IMPORT.json")
}
fn write_marker(target: &Path, marker: &Value) -> Result<()> {
    let bytes = canonical(marker)?;
    let mut file = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker_path(target)))?;
    io(file.write_all(&bytes))?;
    io(file.sync_all())?;
    Ok(())
}
fn read_marker(target: &Path) -> Result<Value> {
    let path = marker_path(target);
    regular_file(&path)?;
    let bytes = io(fs::read(path))?;
    let marker = climax_contracts::canonical::committed(&bytes)?;
    exact(
        &marker,
        &[
            "schema",
            "import",
            "provenance_digest",
            "source_manifest_digest",
            "bundle_digest",
            "converter_build_digest",
            "import_ledger",
            "import_claim",
            "import_key_digest",
            "import_claim_digest",
        ],
    )?;
    require(
        marker["schema"] == IMPORT_MARKER_SCHEMA,
        "unsupported_version",
    )?;
    Record::from_value(marker["import"].clone(), "import")?;
    for key in [
        "provenance_digest",
        "source_manifest_digest",
        "bundle_digest",
        "converter_build_digest",
        "import_key_digest",
        "import_claim_digest",
    ] {
        is_digest(&marker[key])?;
    }
    validate_import_ledger_binding(&marker["import_ledger"])?;
    validate_import_claim(&marker["import_claim"])?;
    require(
        marker["import"]["source_export_digest"] == marker["import_claim"]["source_export_digest"]
            && marker["source_manifest_digest"] == marker["import_claim"]["source_manifest_digest"]
            && marker["bundle_digest"] == marker["import_claim"]["bundle_digest"]
            && marker["converter_build_digest"] == marker["import_claim"]["converter_build_digest"]
            && marker["import_key_digest"] == marker["import_claim"]["import_key_digest"],
        "binding_mismatch",
    )?;
    verify_import_claim(
        &marker["import_ledger"],
        &marker["import_claim"],
        &marker["import_key_digest"],
        &marker["import_claim_digest"],
    )?;
    Ok(marker)
}

pub fn import_fresh(
    bundle_raw: &[u8],
    target: &Path,
    broker: Record,
    import_id: &str,
) -> Result<(SqliteStore, Value)> {
    require(
        !target.try_exists().map_err(|_| "quarantined")?,
        "quarantined",
    )?;
    is_id(&json!(import_id))?;
    let bundle = climax_contracts::canonical::committed(bundle_raw)?;
    let claims = validate_bundle(&bundle)?;
    let export = Record::from_value(bundle["export"].clone(), "export")?;
    require(
        export.value()["source"]["store_uuid"] != broker.value()["store_uuid"],
        "quarantined",
    )?;
    require(
        bundle["conversion"]["target"]["store_uuid"] == broker.value()["store_uuid"]
            && bundle["conversion"]["target"]["store_generation"]
                == broker.value()["store_generation"]
            && bundle["conversion"]["target"]["broker_ref"] == broker.value()["ref"]
            && bundle["conversion"]["target"]["broker_generation"] == broker.value()["generation"],
        "stale_identity",
    )?;
    let source_export_digest = digest("export", export.value())?;
    let claims_digest = text(&export.value()["owner_claims_digest"], "schema_invalid")?;
    let import = Record::from_value(
        json!({
            "schema":"climax.import/1","source_export_digest":source_export_digest,"target_store_uuid":broker.value()["store_uuid"],
            "target_store_generation":broker.value()["store_generation"],"import_id":import_id,
            "source_claim_high_water":export.value()["source"]["owner_claim_high_water"],
            "installed_claim_high_water":export.value()["source"]["owner_claim_high_water"],"installed_claim_count":claims.len(),
            "installed_claims_digest":claims_digest,"quarantined_records":0,"disposition":"fence_only","admission_enabled":false
        }),
        "import",
    )?;
    let provenance_digest = m14_digest("snapshot", &export.value()["source"])?;
    let (import_claim, import_key_digest, import_claim_digest) = consume_import_claim(&bundle)?;
    let store = SqliteStore::create_synthetic(target, broker, claims, false)?;
    let marker = json!({
        "schema":IMPORT_MARKER_SCHEMA,"import":import.value(),"provenance_digest":provenance_digest,
        "source_manifest_digest":bundle["source_manifest_digest"],"bundle_digest":m14_digest("bundle",&bundle)?,
        "converter_build_digest":bundle["conversion"]["converter_build_digest"],"import_ledger":bundle["conversion"]["import_ledger"],
        "import_claim":import_claim,"import_key_digest":import_key_digest,"import_claim_digest":import_claim_digest
    });
    if write_marker(target, &marker).is_err() {
        return Err("quarantined");
    }
    let floor = MigrationFloor {
        store: store.floor()?,
        owner_claim_high_water: uint(
            &export.value()["source"]["owner_claim_high_water"],
            "schema_invalid",
        )?,
        source_export_digest: source_export_digest.clone(),
    };
    let receipt = json!({
        "schema":"climax.m14-import-result/1","import":import.value(),"target_schema":"climax.m04.sqlite/2",
        "recovery_floor":floor_value(&floor),"import_key_digest":marker["import_key_digest"],"import_claim_digest":marker["import_claim_digest"],
        "admission_enabled":false
    });
    canonical(&receipt)?;
    Ok((store, receipt))
}

pub fn verify_import(bundle_raw: &[u8], target: &Path, store: &SqliteStore) -> Result<Value> {
    let bundle = climax_contracts::canonical::committed(bundle_raw)?;
    let claims = validate_bundle(&bundle)?;
    let state = crate::store::DomainStore::snapshot(store)?;
    require(
        !state.fence_complete() && state.operations().is_empty(),
        "quarantined",
    )?;
    require(state.claims().len() == claims.len(), "quarantined")?;
    for claim in &claims {
        let slot = retry_slot(&claim.value()["retry"])?;
        require(state.claims().get(&slot) == Some(claim), "quarantined")?;
    }
    let marker = read_marker(target)?;
    let import = Record::from_value(marker["import"].clone(), "import")?;
    let export = Record::from_value(bundle["export"].clone(), "export")?;
    require(
        import.value()["source_export_digest"] == digest("export", export.value())?,
        "quarantined",
    )?;
    require(
        import.value()["source_claim_high_water"]
            == export.value()["source"]["owner_claim_high_water"]
            && import.value()["installed_claim_high_water"]
                == export.value()["source"]["owner_claim_high_water"],
        "quarantined",
    )?;
    require(
        import.value()["installed_claim_count"] == claims.len(),
        "quarantined",
    )?;
    require(
        import.value()["installed_claims_digest"] == export.value()["owner_claims_digest"],
        "quarantined",
    )?;
    require(
        import.value()["target_store_uuid"] == state.broker().value()["store_uuid"]
            && import.value()["target_store_generation"]
                == state.broker().value()["store_generation"]
            && import.value()["quarantined_records"] == 0
            && import.value()["disposition"] == "fence_only"
            && import.value()["admission_enabled"] == false,
        "quarantined",
    )?;
    let (expected_claim, expected_key_digest, expected_claim_digest) =
        expected_import_claim(&bundle)?;
    require(
        marker["provenance_digest"] == m14_digest("snapshot", &export.value()["source"])?
            && marker["source_manifest_digest"] == bundle["source_manifest_digest"]
            && marker["bundle_digest"] == m14_digest("bundle", &bundle)?
            && marker["converter_build_digest"] == bundle["conversion"]["converter_build_digest"]
            && marker["import_ledger"] == bundle["conversion"]["import_ledger"]
            && marker["import_claim"] == expected_claim
            && marker["import_key_digest"] == expected_key_digest
            && marker["import_claim_digest"] == expected_claim_digest,
        "quarantined",
    )?;
    let terminal_evidence_commitments = Value::Array(array(&bundle["operations"], "schema_invalid")?.iter()
        .filter(|op| !op["terminal_evidence_digest"].is_null())
        .map(|op| json!({"operation_id":op["operation_id"],"terminal_evidence_digest":op["terminal_evidence_digest"]}))
        .collect());
    let report = json!({
        "schema":VERIFY_SCHEMA,"source_export_digest":import.value()["source_export_digest"],"source_manifest_digest":bundle["source_manifest_digest"],
        "mapping_proofs_digest":mapping_proofs_digest(&bundle)?,"target_store_uuid":state.broker().value()["store_uuid"],"target_store_generation":state.broker().value()["store_generation"],
        "installed_claim_count":claims.len(),"operation_count":state.operations().len(),"fence_complete":state.fence_complete(),
        "receipt_evidence_ownership":"legacy-physical-owner","audit_ownership":"legacy","audit_checkpoint":bundle["audit"],"evidence_checkpoint":bundle["evidence"],
        "terminal_evidence_commitments":terminal_evidence_commitments,"converter_build_digest":bundle["conversion"]["converter_build_digest"],
        "import_key_digest":marker["import_key_digest"],"import_claim_digest":marker["import_claim_digest"],
        "owner_routes_digest":m14_digest("routes",&bundle["owner_routes"] )?,"admission_enabled":false,"verified":true
    });
    canonical(&report)?;
    Ok(report)
}

pub fn backup_imported(
    store: &SqliteStore,
    source: &Path,
    destination: &Path,
) -> Result<QuarantinedStore> {
    let marker = read_marker(source)?;
    let backup = store.backup(destination)?;
    write_marker(destination, &marker)?;
    Ok(backup)
}
pub fn restore_imported_quarantined(
    backup: &Path,
    destination: &Path,
    container_id: &str,
) -> Result<QuarantinedStore> {
    let marker = read_marker(backup)?;
    let restored = SqliteStore::restore_quarantined(backup, destination, container_id)?;
    write_marker(destination, &marker)?;
    Ok(restored)
}
pub fn verify_restored_floor(
    target: &Path,
    restored: &QuarantinedStore,
    floor: &MigrationFloor,
) -> Result<Value> {
    let marker = read_marker(target)?;
    require(
        marker["import"]["source_export_digest"] == floor.source_export_digest,
        "quarantined",
    )?;
    require(
        uint(
            &marker["import"]["installed_claim_high_water"],
            "quarantined",
        )? == floor.owner_claim_high_water,
        "quarantined",
    )?;
    restored.meets_floor(&floor.store)?;
    Ok(
        json!({"schema":"climax.m14-restore-verification/1","source_export_digest":marker["import"]["source_export_digest"],
        "owner_claim_high_water":marker["import"]["installed_claim_high_water"],"import_key_digest":marker["import_key_digest"],"import_claim_digest":marker["import_claim_digest"],
        "container_id":restored.container_id,"meets_floor":true,"admission_enabled":false,"quarantined":true}),
    )
}

/// Produce the only M15-consumable durable witness from accepted M14 records.
/// The complete canonical import bundle is revalidated here, preventing an
/// updater from accepting independently invented fence, tombstone, receipt,
/// audit, or effect digest fixtures.
pub fn updater_durable_attestation(
    bundle_raw: &[u8],
    import_result: &Value,
    verification: &Value,
    restore_verification: &Value,
) -> Result<Value> {
    let bundle = climax_contracts::canonical::committed(bundle_raw)?;
    let claims = validate_bundle(&bundle)?;
    exact(
        import_result,
        &[
            "schema",
            "import",
            "target_schema",
            "recovery_floor",
            "import_key_digest",
            "import_claim_digest",
            "admission_enabled",
        ],
    )?;
    require(
        import_result["schema"] == "climax.m14-import-result/1"
            && import_result["target_schema"] == "climax.m04.sqlite/2"
            && import_result["admission_enabled"] == false,
        "binding_mismatch",
    )?;
    let floor = floor_from_value(&import_result["recovery_floor"])?;
    let import = Record::from_value(import_result["import"].clone(), "import")?;
    exact(
        verification,
        &[
            "schema",
            "source_export_digest",
            "source_manifest_digest",
            "mapping_proofs_digest",
            "target_store_uuid",
            "target_store_generation",
            "installed_claim_count",
            "operation_count",
            "fence_complete",
            "receipt_evidence_ownership",
            "audit_ownership",
            "audit_checkpoint",
            "evidence_checkpoint",
            "terminal_evidence_commitments",
            "converter_build_digest",
            "import_key_digest",
            "import_claim_digest",
            "owner_routes_digest",
            "admission_enabled",
            "verified",
        ],
    )?;
    require(
        verification["schema"] == VERIFY_SCHEMA
            && verification["verified"] == true
            && verification["admission_enabled"] == false
            && verification["fence_complete"] == false
            && verification["operation_count"] == 0
            && verification["installed_claim_count"] == claims.len(),
        "binding_mismatch",
    )?;
    exact(
        restore_verification,
        &[
            "schema",
            "source_export_digest",
            "owner_claim_high_water",
            "import_key_digest",
            "import_claim_digest",
            "container_id",
            "meets_floor",
            "admission_enabled",
            "quarantined",
        ],
    )?;
    require(
        restore_verification["schema"] == "climax.m14-restore-verification/1"
            && restore_verification["meets_floor"] == true
            && restore_verification["admission_enabled"] == false
            && restore_verification["quarantined"] == true,
        "binding_mismatch",
    )?;
    require(
        import.value()["source_export_digest"] == floor.source_export_digest
            && verification["source_export_digest"] == floor.source_export_digest
            && restore_verification["source_export_digest"] == floor.source_export_digest
            && restore_verification["owner_claim_high_water"] == floor.owner_claim_high_water
            && import.value()["installed_claim_high_water"] == floor.owner_claim_high_water
            && verification["import_key_digest"] == import_result["import_key_digest"]
            && verification["import_claim_digest"] == import_result["import_claim_digest"]
            && restore_verification["import_key_digest"] == import_result["import_key_digest"]
            && restore_verification["import_claim_digest"] == import_result["import_claim_digest"],
        "binding_mismatch",
    )?;
    // Re-derive every transportable commitment from the accepted canonical
    // bundle. Matching caller strings alone is not proof of an M14 record.
    let export = Record::from_value(bundle["export"].clone(), "export")?;
    let (_, key_digest, claim_digest) = expected_import_claim(&bundle)?;
    let source = &export.value()["source"];
    let target = &bundle["conversion"]["target"];
    require(
        floor.source_export_digest == digest("export", export.value())?
            && import_result["import_key_digest"] == key_digest
            && import_result["import_claim_digest"] == claim_digest
            && import.value()["target_store_uuid"] == target["store_uuid"]
            && import.value()["target_store_generation"] == target["store_generation"]
            && import.value()["source_claim_high_water"] == source["owner_claim_high_water"]
            && import.value()["installed_claim_high_water"] == source["owner_claim_high_water"]
            && import.value()["installed_claim_count"] == claims.len()
            && import.value()["installed_claims_digest"] == export.value()["owner_claims_digest"]
            && import.value()["quarantined_records"] == 0
            && import.value()["disposition"] == "fence_only"
            && import.value()["admission_enabled"] == false,
        "binding_mismatch",
    )?;
    let terminals = Value::Array(array(&bundle["operations"], "schema_invalid")?.iter()
        .filter(|op| !op["terminal_evidence_digest"].is_null())
        .map(|op| json!({"operation_id":op["operation_id"],"terminal_evidence_digest":op["terminal_evidence_digest"]}))
        .collect());
    require(
        verification["source_manifest_digest"] == bundle["source_manifest_digest"]
            && verification["mapping_proofs_digest"] == mapping_proofs_digest(&bundle)?
            && verification["target_store_uuid"] == target["store_uuid"]
            && verification["target_store_generation"] == target["store_generation"]
            && verification["receipt_evidence_ownership"] == "legacy-physical-owner"
            && verification["audit_ownership"] == "legacy"
            && verification["audit_checkpoint"] == bundle["audit"]
            && verification["evidence_checkpoint"] == bundle["evidence"]
            && verification["terminal_evidence_commitments"] == terminals
            && verification["converter_build_digest"]
                == bundle["conversion"]["converter_build_digest"]
            && verification["owner_routes_digest"]
                == m14_digest("routes", &bundle["owner_routes"])?,
        "binding_mismatch",
    )?;
    is_id(&restore_verification["container_id"])?;
    let witness = json!({
        "schema": UPDATE_DURABLE_ATTESTATION_SCHEMA,
        "bundle": bundle,
        "import_result": import_result,
        "verification": verification,
        "restore_verification": restore_verification,
    });
    canonical(&witness)?;
    Ok(witness)
}

/// Validate a transported M14 witness with the very same complete validator
/// used by its producer. No store is opened or mutated by this operation.
pub fn validate_updater_durable_attestation(witness: &Value) -> Result<()> {
    exact(
        witness,
        &[
            "schema",
            "bundle",
            "import_result",
            "verification",
            "restore_verification",
        ],
    )?;
    require(
        witness["schema"] == UPDATE_DURABLE_ATTESTATION_SCHEMA,
        "unsupported_version",
    )?;
    let regenerated = updater_durable_attestation(
        &canonical(&witness["bundle"])?,
        &witness["import_result"],
        &witness["verification"],
        &witness["restore_verification"],
    )?;
    require(regenerated == *witness, "binding_mismatch")
}

pub fn floor_value(floor: &MigrationFloor) -> Value {
    json!({"schema":FLOOR_SCHEMA,"revision":floor.store.revision,"sequence":floor.store.sequence,"claims":floor.store.claims,"attempts":floor.store.attempts,
        "digest":floor.store.digest,"owner_claim_high_water":floor.owner_claim_high_water,"source_export_digest":floor.source_export_digest})
}
pub fn floor_from_value(v: &Value) -> Result<MigrationFloor> {
    exact(
        v,
        &[
            "schema",
            "revision",
            "sequence",
            "claims",
            "attempts",
            "digest",
            "owner_claim_high_water",
            "source_export_digest",
        ],
    )?;
    require(v["schema"] == FLOOR_SCHEMA, "unsupported_version")?;
    is_digest(&v["digest"])?;
    is_digest(&v["source_export_digest"])?;
    let sequence = v["sequence"].as_i64().ok_or("schema_invalid")?;
    require(sequence >= 0, "schema_invalid")?;
    Ok(MigrationFloor {
        store: RecoveryFloor {
            revision: uint(&v["revision"], "schema_invalid")?,
            sequence,
            claims: uint(&v["claims"], "schema_invalid")?,
            attempts: uint(&v["attempts"], "schema_invalid")?,
            digest: text(&v["digest"], "schema_invalid")?.into(),
        },
        owner_claim_high_water: uint(&v["owner_claim_high_water"], "schema_invalid")?,
        source_export_digest: text(&v["source_export_digest"], "schema_invalid")?.into(),
    })
}

pub fn canonical_output(value: &Value) -> Result<String> {
    String::from_utf8(canonical(value)?).map_err(|_| "canonical_mismatch")
}

pub fn owner_route(bundle_raw: &[u8], retry_raw: &[u8]) -> Result<Value> {
    let bundle = climax_contracts::canonical::committed(bundle_raw)?;
    let claims = validate_bundle(&bundle)?;
    let retry = Record::decode(retry_raw, "retry_identity", false)?;
    let slot = retry_slot(retry.value())?;
    let claim = claims
        .iter()
        .find(|c| c.value()["slot_digest"] == slot)
        .ok_or("foreign_owner")?;
    require(
        claim.value()["retry"]["request_contract"] == retry.value()["request_contract"],
        "retry_conflict",
    )?;
    Ok(json!({
        "schema":"climax.m14-owner-route/1","slot_digest":slot,"owner":claim.value()["owner"],
        "terminal_projection":claim.value()["terminal_projection"],"source_route_generation":claim.value()["source_route_generation"],
        "disposition":if claim.value()["terminal_projection"].is_null() {"route_foreign_owner"} else {"reference_foreign_terminal"},
        "runnable":false
    }))
}
