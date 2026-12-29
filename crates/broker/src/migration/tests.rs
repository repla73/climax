use super::*;
use crate::{decisions, store::DomainStore};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

fn root(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let base = PathBuf::from(
        std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit synthetic task root required"),
    );
    fs::create_dir_all(&base).unwrap();
    base.join(format!(
        "m14-{label}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}
fn identity() -> Value {
    json!({
        "principal_id":"principal-a","principal_generation":"1","tenant_id":"tenant-a","project_id":"project-a",
        "membership_generation":"1","workspace_ref":"workspace-a","workspace_generation":"1","host_ref":"host-a","host_generation":"1",
        "execution_identity":"exec-a","execution_identity_generation":"1","run_as_identity":"user-a","run_as_generation":"1","elevation_grant_ref":null
    })
}
fn t0(id: &str, key: &str, seq: u64, d: char) -> Value {
    let h = d.to_string().repeat(64);
    json!({"record_type":"t0_reservation_v1","operation_id":id,"correlation_id":format!("corr-{id}"),
            "plan_digest":h,"invocation_commitment":"2".repeat(64),"authority_snapshot_digest":"3".repeat(64),"identity":identity(),
            "replay_policy":"idempotency_required","idempotency_key":key,"resolved_profile_id":"profile-a","profile_policy_digest":"4".repeat(64),
            "risk_class":"low","effect_class":"observe","managed_sink":null,"reservation_sequence":seq,"reserved_at_ns":1000+seq,"owner":"python_control_plane"})
}
fn t1(id: &str, seq0: u64, seq1: u64, d: char) -> Value {
    json!({"record_type":"start_permit_v1","permit_id":format!("permit-{id}"),"operation_id":id,"t0_sequence":seq0,
            "plan_digest":d.to_string().repeat(64),"invocation_commitment":"2".repeat(64),"resolved_profile_id":"profile-a","profile_policy_digest":"4".repeat(64),
            "host_ref":"host-a","host_generation":"1","executor_instance_id":"executor-a","executor_build_digest":"5".repeat(64),
            "readiness_report_digest":"6".repeat(64),"issued_at_ns":2000+seq1,"expires_at_ns":3000+seq1,"nonce":format!("nonce-{id}"),
            "start_sequence":seq1,"single_use":true,"replay_disposition":"reject","owner":"python_control_plane"})
}
fn t2(id: &str, seq0: u64, start: Option<u64>, seq2: u64, d: char, settlement: &str) -> Value {
    let unknown = settlement == "outcome_unknown";
    json!({"record_type":"t2_settlement_v1","operation_id":id,"t0_sequence":seq0,"start_sequence":start,
            "plan_digest":d.to_string().repeat(64),"invocation_commitment":"2".repeat(64),"resolved_profile_id":"profile-a","profile_policy_digest":"4".repeat(64),
            "terminal_evidence_digest":"7".repeat(64),"start_certainty":if start.is_some(){"started"}else{"unknown"},
            "exit_certainty":if unknown{"unknown"}else{"proven"},"cleanup_certainty":if unknown{"unknown"}else{"proven"},
            "residue_certainty":if unknown{"unknown"}else{"none"},"publication_certainty":"not_applicable","output_integrity":if unknown{"unknown"}else{"proven"},
            "settlement":settlement,"uncertainty_reason":if unknown{Some("exit")}else{None},"settlement_sequence":seq2,"settled_at_ns":4000+seq2,"owner":"python_control_plane"})
}
fn create_legacy(path: &Path) {
    create_legacy_with_completion(path, false);
}
fn create_legacy_with_completion(path: &Path, completed: bool) {
    let db = Connection::open(path).unwrap();
    db.execute_batch(LEGACY_SCHEMA).unwrap();
    for (k, v) in [
        ("engine", "sqlite"),
        ("authoritative_control_plane_writers", "1"),
        ("distributed", "false"),
    ] {
        db.execute("INSERT INTO v2_state_metadata VALUES(?1,?2)", [k, v])
            .unwrap();
    }
    db.execute("INSERT INTO v2_writer_slot VALUES(1,'legacy-writer')", [])
        .unwrap();
    let cases = [
        ("op-pre", "key-pre", 1, 'a', None, None),
        ("op-post", "key-post", 10, 'b', Some((11, false)), None),
        (
            "op-uncertain",
            "key-uncertain",
            20,
            'c',
            Some((21, true)),
            Some((21, 22, "outcome_unknown")),
        ),
        (
            "op-terminal",
            "key-terminal",
            30,
            'd',
            Some((31, true)),
            Some((31, 32, "success")),
        ),
    ];
    for (id, key, s, d, start, end) in cases {
        let (start, end) = if completed {
            (Some((s + 1, true)), Some((s + 1, s + 2, "success")))
        } else {
            (start, end)
        };
        let z = t0(id, key, s, d);
        let raw = canonical(&z).unwrap();
        db.execute("INSERT INTO v2_t0_records VALUES(?1,?2,?3,'principal-a','tenant-a','project-a','idempotency_required',?4)", rusqlite::params![id,raw,i64::try_from(s).expect("synthetic sequence fits SQLite i64"),key]).unwrap();
        db.execute("INSERT INTO v2_idempotency_bindings VALUES('principal-a','tenant-a','project-a',?1,?2,?3,?4,'idempotency_required')",rusqlite::params![key,id,d.to_string().repeat(64),"2".repeat(64)]).unwrap();
        if let Some((ss, consumed)) = start {
            let p = canonical(&t1(id, s, ss, d)).unwrap();
            db.execute(
                "INSERT INTO v2_t1_records VALUES(?1,?2,?3,?4,?5)",
                rusqlite::params![
                    format!("permit-{id}"),
                    id,
                    i64::try_from(ss).expect("synthetic sequence fits SQLite i64"),
                    p,
                    if consumed { Some(2500_i64) } else { None }
                ],
            )
            .unwrap();
        }
        if let Some((start_seq, settle_seq, outcome)) = end {
            let p = canonical(&t2(id, s, Some(start_seq), settle_seq, d, outcome)).unwrap();
            db.execute(
                "INSERT INTO v2_t2_records VALUES(?1,?2,?3)",
                rusqlite::params![
                    id,
                    i64::try_from(settle_seq).expect("synthetic sequence fits SQLite i64"),
                    p
                ],
            )
            .unwrap();
        }
    }
    drop(db);
}
fn broker() -> Record {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    Record::from_value(
        corpus["fixtures"]["plan"]["components"]["broker"].clone(),
        "component",
    )
    .unwrap()
}
fn retry(key: &str) -> Value {
    json!({"schema":"climax.retry-identity/1","principal":{"issuer":"issuer-a","subject":"principal-a","tenant":"tenant-a","project":"project-a"},
            "scope":{"kind":"host","host_ref":"host-a"},"namespace":"legacy-v2","key":key,"request_contract":"legacy-public-v2"})
}
fn manifest(path: &Path, target: &Record) -> Value {
    let archive = file_digest(path).unwrap();
    let ledger = init_import_ledger(&root("ledger"), "ledger-a").unwrap();
    let mappings=[("op-pre","key-pre"),("op-post","key-post"),("op-uncertain","key-uncertain"),("op-terminal","key-terminal")].into_iter().map(|(op,key)| json!({
            "legacy":{"principal_id":"principal-a","tenant_id":"tenant-a","project_id":"project-a","idempotency_key":key,"operation_id":op},
            "principal_mapping_evidence_digest":"8".repeat(64),"collision_coverage_evidence_digest":"9".repeat(64),"claims":[retry(key)]
        })).collect::<Vec<_>>();
    json!({"schema":SNAPSHOT_SCHEMA,"source":{"repository":"example/demo-app","commit":"1111111111111111111111111111111111111111",
            "path":"task-owned-m14-fixture.sqlite3","blob_digest":archive,"store_uuid":"legacy-store-a","store_generation":"1","schema_version":LEGACY_SCHEMA_VERSION,
            "owner_claim_high_water":4,"operation_high_water":32,"archive_digest":archive,"broker_ref":"legacy-broker-a","broker_generation":"1","route_generation":"1"},
            "snapshot_method":"task_owned_sqlite_file","legacy_admission_disabled":true,"legacy_t1_disabled":true,"legacy_drain_available":true,
            "clone_restore_unambiguous":true,"monotonic_freshness_proven":true,
            "audit_checkpoint":{"ref":"legacy-audit-checkpoint","digest":"a".repeat(64),"high_water":0},
            "evidence_checkpoint":{"ref":"legacy-evidence-checkpoint","digest":"b".repeat(64),"high_water":0},
            "target":{"store_uuid":target.value()["store_uuid"],"store_generation":target.value()["store_generation"],"broker_ref":target.value()["ref"],"broker_generation":target.value()["generation"]},
            "import_ledger":ledger,"mappings":mappings})
}
fn setup() -> (PathBuf, Record, Vec<u8>) {
    let source = root("source.sqlite3");
    create_legacy(&source);
    let b = broker();
    let m = canonical(&manifest(&source, &b)).unwrap();
    (source, b, m)
}

#[test]
fn m14_inventory_export_classifies_and_preserves_legacy_owners() {
    let (source, b, m) = setup();
    let i = inventory(&source, &m).unwrap();
    assert_eq!(i["operation_state_counts"]["pre_t1"], 1);
    assert_eq!(i["operation_state_counts"]["post_t1"], 1);
    assert_eq!(i["operation_state_counts"]["uncertain"], 1);
    assert_eq!(i["operation_state_counts"]["terminal"], 1);
    assert_eq!(i["audit_checkpoint"]["ref"], "legacy-audit-checkpoint");
    let x = export(&source, &m).unwrap();
    assert_eq!(x.claims.len(), 4);
    assert!(
        x.claims
            .iter()
            .all(|c| c.value()["kind"] == "foreign_tombstone"
                && c.value()["runnable"] == false
                && c.value()["owner"]["runtime"] == "legacy-python")
    );
    assert_eq!(
        x.bundle["export"]["outstanding"].as_array().unwrap().len(),
        3
    );
    assert_eq!(
        x.bundle["source_manifest"]["mappings"][0]["principal_mapping_evidence_digest"],
        "8".repeat(64)
    );
    assert_eq!(
        x.bundle["source_manifest"]["mappings"][0]["collision_coverage_evidence_digest"],
        "9".repeat(64)
    );
    assert_eq!(x.bundle["audit"]["ownership"], "legacy");
    assert_eq!(
        x.bundle["audit"]["checkpoint_ref"],
        "legacy-audit-checkpoint"
    );
    assert_eq!(x.bundle["evidence"]["ownership"], "legacy-physical-owner");
    assert_eq!(
        x.bundle["evidence"]["checkpoint_ref"],
        "legacy-evidence-checkpoint"
    );
    assert_eq!(
        x.bundle["conversion"]["converter_build_digest"],
        converter_build_digest().unwrap()
    );
    assert!(
        x.bundle["operations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["receipt_store"] == "legacy-physical-owner"
                && o["evidence_store"] == "legacy-physical-owner")
    );
    let terminal_op = x.bundle["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["operation_id"] == "op-terminal")
        .unwrap();
    assert_eq!(terminal_op["terminal_evidence_digest"], "7".repeat(64));
    let terminal = x
        .claims
        .iter()
        .find(|c| c.value()["owner"]["operation_id"] == "op-terminal")
        .unwrap();
    assert!(!terminal.value()["terminal_projection"].is_null());
    assert_ne!(
        terminal.value()["owner"]["store_uuid"],
        b.value()["store_uuid"]
    );
}

#[test]
fn m14_generated_tombstones_use_accepted_m04_retry_fence() {
    let (source, b, m) = setup();
    let x = export(&source, &m).unwrap();
    for c in &x.claims {
        let expected = if c.value()["terminal_projection"].is_null() {
            "route_foreign_owner"
        } else {
            "reference_foreign_terminal"
        };
        assert_eq!(
            decisions::retry_decision(
                &c.value()["retry"],
                &c.value()["request_fingerprint"],
                Some(c.value()),
                true,
                b.value()["store_uuid"].as_str().unwrap(),
                true
            )
            .unwrap(),
            expected
        );
        assert_eq!(
            decisions::retry_decision(
                &c.value()["retry"],
                &json!("0".repeat(64)),
                Some(c.value()),
                true,
                b.value()["store_uuid"].as_str().unwrap(),
                true
            ),
            Err("retry_conflict")
        );
    }
}

#[test]
fn m14_fresh_import_is_fence_only_idempotent_and_verifiable() {
    let (source, b, m) = setup();
    let source_manifest = climax_contracts::canonical::committed(&m).unwrap();
    let x = export(&source, &m).unwrap();
    let bytes = x.canonical_bytes().unwrap();
    let target = root("target");
    let (store, result) = import_fresh(&bytes, &target, b.clone(), "import-a").unwrap();
    assert_eq!(result["admission_enabled"], false);
    let state = store.snapshot().unwrap();
    assert!(!state.fence_complete());
    assert!(state.operations().is_empty());
    assert_eq!(state.claims().len(), 4);
    let verified = verify_import(&bytes, &target, &store).unwrap();
    assert_eq!(verified["verified"], true);
    assert_eq!(
        verified["audit_checkpoint"]["checkpoint_ref"],
        "legacy-audit-checkpoint"
    );
    assert_eq!(
        verified["terminal_evidence_commitments"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        import_fresh(&bytes, &target, b.clone(), "import-a").err(),
        Some("quarantined")
    );

    let mut alternate_manifest = source_manifest.clone();
    alternate_manifest["snapshot_method"] = json!("task_owned_sqlite_file_reconfirmed");
    let alternate = export(&source, &canonical(&alternate_manifest).unwrap()).unwrap();
    let alternate_bytes = alternate.canonical_bytes().unwrap();
    assert_ne!(
        digest("export", &x.bundle["export"]).unwrap(),
        digest("export", &alternate.bundle["export"]).unwrap()
    );
    assert_eq!(
        x.bundle["source_manifest"]["source"]["archive_digest"],
        alternate.bundle["source_manifest"]["source"]["archive_digest"]
    );

    drop(store);
    fs::remove_dir_all(&target).unwrap();
    let clone_target = root("target-clone");
    assert_eq!(
        import_fresh(&alternate_bytes, &clone_target, b, "import-b").err(),
        Some("quarantined")
    );
    assert!(!clone_target.exists());
    assert_eq!(
        file_digest(&source).unwrap(),
        source_manifest["source"]["archive_digest"]
            .as_str()
            .unwrap()
    );
}

#[test]
fn m14_rejects_stale_incomplete_ambiguous_and_target_substitution() {
    let (source, b, mraw) = setup();
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m["source"]["archive_digest"] = json!("0".repeat(64));
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("quarantined")
    );
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m["mappings"].as_array_mut().unwrap().pop();
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("quarantined")
    );
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m["mappings"][0]["claims"][0]["key"] = json!("freed-key");
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("binding_mismatch")
    );
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m["mappings"][1] = m["mappings"][0].clone();
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("retry_conflict")
    );
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m["target"]["broker_ref"] = m["source"]["broker_ref"].clone();
    m["target"]["broker_generation"] = json!("0");
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("stale_identity")
    );
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m["clone_restore_unambiguous"] = json!(false);
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("quarantined")
    );
    let mut m = climax_contracts::canonical::committed(&mraw).unwrap();
    m.as_object_mut()
        .unwrap()
        .insert("unexpected".into(), json!(true));
    assert_eq!(
        export(&source, &canonical(&m).unwrap()).err(),
        Some("schema_invalid")
    );
    let x = export(&source, &mraw).unwrap();
    let bytes = x.canonical_bytes().unwrap();
    let mut wrong = b.clone().value().clone();
    wrong["store_uuid"] = json!("different-target");
    let wrong = Record::from_value(wrong, "component").unwrap();
    assert_eq!(
        import_fresh(&bytes, &root("wrong-target"), wrong, "import-wrong").err(),
        Some("stale_identity")
    );
    let mut tampered = x.bundle.clone();
    tampered["source_manifest"]["mappings"][0]["principal_mapping_evidence_digest"] =
        json!("0".repeat(64));
    assert_eq!(validate_bundle(&tampered).err(), Some("binding_mismatch"));
    let mut tampered = x.bundle.clone();
    tampered["audit"]["checkpoint_ref"] = json!("different-audit-checkpoint");
    assert_eq!(validate_bundle(&tampered).err(), Some("binding_mismatch"));
    let mut tampered = x.bundle.clone();
    tampered["canonical_provenance"]["m14_domains"] = json!("Climax\\0m14-<domain>\\0v1\\0");
    assert_eq!(validate_bundle(&tampered).err(), Some("binding_mismatch"));
    let mut tampered = x.bundle.clone();
    tampered["operations"][3]["terminal_evidence_digest"] = json!("0".repeat(64));
    assert_eq!(validate_bundle(&tampered).err(), Some("quarantined"));
}

#[test]
fn m14_backup_restore_stays_quarantined_and_stale_high_water_fails() {
    let (source, b, m) = setup();
    let x = export(&source, &m).unwrap();
    let bytes = x.canonical_bytes().unwrap();
    let target = root("target-backup");
    let (store, result) = import_fresh(&bytes, &target, b, "import-backup").unwrap();
    let floor = floor_from_value(&result["recovery_floor"]).unwrap();
    let backup_path = root("backup");
    let backup = backup_imported(&store, &target, &backup_path).unwrap();
    backup.meets_floor(&floor.store).unwrap();
    drop(backup);
    let restored_path = root("restored");
    let restored =
        restore_imported_quarantined(&backup_path, &restored_path, "restored-m14").unwrap();
    assert_eq!(
        verify_restored_floor(&restored_path, &restored, &floor).unwrap()["quarantined"],
        true
    );
    let mut stale_store = floor.clone();
    stale_store.store.claims += 1;
    assert_eq!(
        verify_restored_floor(&restored_path, &restored, &stale_store),
        Err("quarantined")
    );
    let mut stale_claims = floor.clone();
    stale_claims.owner_claim_high_water += 1;
    assert_eq!(
        verify_restored_floor(&restored_path, &restored, &stale_claims),
        Err("quarantined")
    );
}
#[test]
fn m14_durable_attestation_is_derived_from_import_tombstone_and_recovery_evidence() {
    let (source, b, manifest) = setup();
    let exported = export(&source, &manifest).unwrap();
    let bundle = exported.canonical_bytes().unwrap();
    let target = root("attested-target");
    let (store, import_result) = import_fresh(&bundle, &target, b, "import-attested").unwrap();
    let verification = verify_import(&bundle, &target, &store).unwrap();
    let floor = floor_from_value(&import_result["recovery_floor"]).unwrap();
    let backup_path = root("attested-backup");
    let backup = backup_imported(&store, &target, &backup_path).unwrap();
    drop(backup);
    let restored_path = root("attested-restored");
    let restored =
        restore_imported_quarantined(&backup_path, &restored_path, "attested-m14").unwrap();
    let restore_verification = verify_restored_floor(&restored_path, &restored, &floor).unwrap();
    let witness = updater_durable_attestation(
        &bundle,
        &import_result,
        &verification,
        &restore_verification,
    )
    .unwrap();
    assert_eq!(witness["schema"], UPDATE_DURABLE_ATTESTATION_SCHEMA);
    validate_updater_durable_attestation(&witness).unwrap();
    // Export only an actual producer result from this import/backup/restore
    // test. Updater tests must never invent their own partial M14 witness.
    if let Some(output) = std::env::var_os("CLIMAX_M14_WITNESS_OUTPUT") {
        let output = PathBuf::from(output);
        let test_root = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
        assert!(output.starts_with(&test_root));
        fs::write(output, canonical(&witness).unwrap()).unwrap();
    }
    for section in [
        "bundle",
        "import_result",
        "verification",
        "restore_verification",
    ] {
        for field in witness[section].as_object().unwrap().keys() {
            let mut missing = witness.clone();
            missing[section].as_object_mut().unwrap().remove(field);
            assert!(
                validate_updater_durable_attestation(&missing).is_err(),
                "accepted missing {section}.{field}"
            );
        }
    }
    for field in [
        "audit_checkpoint",
        "evidence_checkpoint",
        "terminal_evidence_commitments",
        "mapping_proofs_digest",
        "converter_build_digest",
        "owner_routes_digest",
        "target_store_uuid",
    ] {
        let mut substituted = witness.clone();
        substituted["verification"][field] = json!("0".repeat(64));
        assert!(
            validate_updater_durable_attestation(&substituted).is_err(),
            "accepted substituted {field}"
        );
    }

    assert_eq!(witness["bundle"]["claims"].as_array().unwrap().len(), 4);
    assert!(
        witness["bundle"]["claims"]
            .as_array()
            .unwrap()
            .iter()
            .all(|claim| claim["kind"] == "foreign_tombstone" && claim["runnable"] == false)
    );
    let mut substituted = verification.clone();
    substituted["import_claim_digest"] = json!("0".repeat(64));
    assert_eq!(
        updater_durable_attestation(&bundle, &import_result, &substituted, &restore_verification),
        Err("binding_mismatch")
    );
}

#[test]
fn m14_completed_durable_attestation_retains_terminal_evidence() {
    // Independent synthetic source with four completed operations. Existing
    // mixed-state fixtures and accepted migration semantics are unchanged.
    let source = root("completed-source.sqlite3");
    create_legacy_with_completion(&source, true);
    let b = broker();
    let manifest = canonical(&manifest(&source, &b)).unwrap();
    let bundle = export(&source, &manifest)
        .unwrap()
        .canonical_bytes()
        .unwrap();
    let target = root("completed-target");
    let (store, imported) = import_fresh(&bundle, &target, b, "import-completed").unwrap();
    let verified = verify_import(&bundle, &target, &store).unwrap();
    let floor = floor_from_value(&imported["recovery_floor"]).unwrap();
    let backup = root("completed-backup");
    drop(backup_imported(&store, &target, &backup).unwrap());
    let restored_path = root("completed-restored");
    let restored = restore_imported_quarantined(&backup, &restored_path, "completed-m14").unwrap();
    let recovery = verify_restored_floor(&restored_path, &restored, &floor).unwrap();
    let witness = updater_durable_attestation(&bundle, &imported, &verified, &recovery).unwrap();
    validate_updater_durable_attestation(&witness).unwrap();
    let operations = witness["bundle"]["operations"].as_array().unwrap();
    assert_eq!(operations.len(), 4);
    assert!(
        operations
            .iter()
            .all(|op| op["classification"] == "terminal")
    );
    assert_eq!(
        witness["verification"]["terminal_evidence_commitments"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(
        witness["bundle"]["claims"]
            .as_array()
            .unwrap()
            .iter()
            .all(|claim| claim["kind"] == "foreign_tombstone" && claim["runnable"] == false)
    );
    if let Some(output) = std::env::var_os("CLIMAX_M14_WITNESS_OUTPUT") {
        let output = PathBuf::from(output).with_file_name("witness-completed.json");
        let test_root = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
        assert!(output.starts_with(&test_root));
        fs::write(output, canonical(&witness).unwrap()).unwrap();
    }
}

#[test]
fn m14_inventory_labels_unknown_schema_and_corrupt_records() {
    let b = broker();
    let unknown = root("unknown.sqlite3");
    {
        let db = Connection::open(&unknown).unwrap();
        db.execute("CREATE TABLE alien(x TEXT)", []).unwrap();
    }
    let mr = canonical(&manifest(&unknown, &b)).unwrap();
    assert_eq!(
        inventory(&unknown, &mr).unwrap()["operation_state_counts"]["unknown_version"],
        1
    );

    let corrupt = root("corrupt.sqlite3");
    create_legacy(&corrupt);
    {
        let db = Connection::open(&corrupt).unwrap();
        let raw = canonical(
            &json!({"record_type":"t0_reservation_v1","owner":"python_control_plane","extra":true}),
        )
        .unwrap();
        db.execute(
            "UPDATE v2_t0_records SET record_json=?1 WHERE operation_id='op-pre'",
            [raw],
        )
        .unwrap();
    }
    let mr = canonical(&manifest(&corrupt, &b)).unwrap();
    assert_eq!(
        inventory(&corrupt, &mr).unwrap()["operation_state_counts"]["corrupt"],
        1
    );
    assert_eq!(export(&corrupt, &mr).err(), Some("quarantined"));
}

#[test]
fn m14_orphans_are_inventory_only_and_never_exported() {
    let b = broker();
    let source = root("orphan.sqlite3");
    create_legacy(&source);
    {
        let db = Connection::open(&source).unwrap();
        db.execute("PRAGMA foreign_keys=OFF", []).unwrap();
        db.execute("INSERT INTO v2_idempotency_bindings VALUES('principal-z','tenant-z','project-z','key-z','missing-op',?1,?2,'idempotency_required')",
                rusqlite::params!["a".repeat(64),"b".repeat(64)]).unwrap();
    }
    let mut source_manifest = manifest(&source, &b);
    source_manifest["source"]["owner_claim_high_water"] = json!(5);
    let mr = canonical(&source_manifest).unwrap();
    let i = inventory(&source, &mr).unwrap();
    assert_eq!(i["operation_state_counts"]["orphaned"], 1);
    assert_eq!(i["exportable"], false);
    assert_eq!(export(&source, &mr).err(), Some("quarantined"));
}
