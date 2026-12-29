pub const IMPORT_LEDGER_SCHEMA: &str = "climax.m14-import-ledger/1";
pub const IMPORT_LEDGER_BINDING_SCHEMA: &str = "climax.m14-import-ledger-binding/1";
pub const IMPORT_CLAIM_SCHEMA: &str = "climax.m14-import-claim/1";
const MAX_LEDGER_PATH_BYTES: usize = 4096;

fn correction_digest(domain: &str, value: &Value) -> Result<String> {
    require(
        [
            "ledger-identity",
            "import-key",
            "import-claim",
            "mapping-proofs",
        ]
        .contains(&domain),
        "unsupported_version",
    )?;
    let mut h = Sha256::new();
    h.update(format!("Climax\0m14-{domain}\0v1\0").as_bytes());
    h.update(canonical(value)?);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn directory(path: &Path) -> Result<()> {
    require(path.is_absolute(), "quarantined")?;
    let meta = io(fs::symlink_metadata(path))?;
    require(meta.is_dir() && !meta.file_type().is_symlink(), "quarantined")?;
    require(io(fs::canonicalize(path))? == path, "quarantined")
}

fn sync_directory(path: &Path) -> Result<()> {
    let dir = io(std::fs::File::open(path))?;
    io(dir.sync_all())
}

fn ledger_native_identity_digest(path: &Path) -> Result<String> {
    directory(path)?;
    let text_path = path.to_str().ok_or("schema_invalid")?;
    require(
        !text_path.as_bytes().contains(&0) && text_path.len() <= MAX_LEDGER_PATH_BYTES,
        "bounds_exceeded",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = io(fs::symlink_metadata(path))?;
        correction_digest(
            "ledger-identity",
            &json!({
                "path": text_path,
                "device": meta.dev().to_string(),
                "inode": meta.ino().to_string(),
            }),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = text_path;
        Err("unready")
    }
}

fn validate_import_ledger_binding(value: &Value) -> Result<()> {
    exact(
        value,
        &["schema", "ledger_id", "path", "native_identity_digest"],
    )?;
    require(
        value["schema"] == IMPORT_LEDGER_BINDING_SCHEMA,
        "unsupported_version",
    )?;
    is_id(&value["ledger_id"])?;
    is_digest(&value["native_identity_digest"])?;
    let path = text(&value["path"], "schema_invalid")?;
    require(
        !path.as_bytes().contains(&0)
            && path.len() <= MAX_LEDGER_PATH_BYTES
            && Path::new(path).is_absolute(),
        "schema_invalid",
    )
}

fn verify_import_ledger_binding(value: &Value) -> Result<()> {
    validate_import_ledger_binding(value)?;
    let path = Path::new(text(&value["path"], "schema_invalid")?);
    directory(path)?;
    require(
        value["native_identity_digest"] == ledger_native_identity_digest(path)?,
        "stale_identity",
    )?;
    let header_path = path.join("LEDGER.json");
    regular_file(&header_path)?;
    let header = climax_contracts::canonical::committed(&io(fs::read(header_path))?)?;
    exact(&header, &["schema", "ledger_id"])?;
    require(
        header["schema"] == IMPORT_LEDGER_SCHEMA
            && header["ledger_id"] == value["ledger_id"],
        "stale_identity",
    )?;
    directory(&path.join("claims"))?;
    Ok(())
}

pub fn init_import_ledger(path: &Path, ledger_id: &str) -> Result<Value> {
    require(path.is_absolute(), "quarantined")?;
    is_id(&json!(ledger_id))?;
    require(
        !path.try_exists().map_err(|_| "quarantined")?,
        "quarantined",
    )?;
    io(fs::create_dir(path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        io(fs::set_permissions(path, fs::Permissions::from_mode(0o700)))?;
    }
    io(fs::create_dir(path.join("claims")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        io(fs::set_permissions(
            path.join("claims"),
            fs::Permissions::from_mode(0o700),
        ))?;
    }
    let header = json!({"schema":IMPORT_LEDGER_SCHEMA,"ledger_id":ledger_id});
    let mut file = io(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.join("LEDGER.json")),
    )?;
    io(file.write_all(&canonical(&header)?))?;
    io(file.sync_all())?;
    sync_directory(&path.join("claims"))?;
    sync_directory(path)?;
    sync_directory(path.parent().ok_or("quarantined")?)?;
    let binding = json!({
        "schema":IMPORT_LEDGER_BINDING_SCHEMA,
        "ledger_id":ledger_id,
        "path":path.to_str().ok_or("schema_invalid")?,
        "native_identity_digest":ledger_native_identity_digest(path)?,
    });
    validate_import_ledger_binding(&binding)?;
    Ok(binding)
}

fn converter_build_digest() -> Result<String> {
    let path = io(std::env::current_exe())?;
    let meta = io(fs::symlink_metadata(&path))?;
    require(meta.is_file() && !meta.file_type().is_symlink(), "quarantined")?;
    Ok(raw_digest(&io(fs::read(path))?))
}

fn enrich_operation_evidence(conn: &Connection, operations: &Value) -> Result<Value> {
    let mut out = Vec::new();
    for operation in array(operations, "schema_invalid")? {
        let mut enriched = operation.clone();
        let operation_id = text(&operation["operation_id"], "schema_invalid")?;
        let row: Option<Vec<u8>> = db(
            conn.query_row(
                "SELECT record_json FROM v2_t2_records WHERE operation_id=?1",
                [operation_id],
                |r| r.get(0),
            )
            .optional(),
        )?;
        match row {
            Some(raw) => {
                require(
                    operation["t2_digest"] == raw_digest(&raw),
                    "binding_mismatch",
                )?;
                let t2 = json_record(&raw, "t2_settlement_v1", "python_control_plane")?;
                is_digest(&t2["terminal_evidence_digest"])?;
                enriched["terminal_evidence_digest"] = t2["terminal_evidence_digest"].clone();
            }
            None => {
                require(operation["t2_digest"].is_null(), "binding_mismatch")?;
                enriched["terminal_evidence_digest"] = Value::Null;
            }
        }
        out.push(enriched);
    }
    Ok(Value::Array(out))
}

fn validate_bundle_corrections(bundle: &Value, claims: &[Record]) -> Result<()> {
    let manifest = &bundle["source_manifest"];
    validate_manifest(manifest)?;
    require(
        bundle["source_manifest_digest"] == m14_digest("snapshot", manifest)?,
        "binding_mismatch",
    )?;
    let export = Record::from_value(bundle["export"].clone(), "export")?;
    require(
        export.value()["source"] == provenance(manifest)
            && export.value()["snapshot_method"] == manifest["snapshot_method"]
            && export.value()["legacy_admission_disabled"] == manifest["legacy_admission_disabled"]
            && export.value()["legacy_t1_disabled"] == manifest["legacy_t1_disabled"]
            && export.value()["legacy_drain_available"] == manifest["legacy_drain_available"],
        "binding_mismatch",
    )?;
    require(
        bundle["conversion"]["target"] == manifest["target"]
            && bundle["conversion"]["import_ledger"] == manifest["import_ledger"],
        "binding_mismatch",
    )?;
    is_digest(&bundle["conversion"]["converter_build_digest"])?;
    validate_import_ledger_binding(&bundle["conversion"]["import_ledger"])?;
    require(
        bundle["audit"]["high_water"] == manifest["audit_checkpoint"]["high_water"]
            && bundle["audit"]["checkpoint_ref"] == manifest["audit_checkpoint"]["ref"]
            && bundle["audit"]["checkpoint_digest"] == manifest["audit_checkpoint"]["digest"]
            && bundle["evidence"]["high_water"] == manifest["evidence_checkpoint"]["high_water"]
            && bundle["evidence"]["checkpoint_ref"] == manifest["evidence_checkpoint"]["ref"]
            && bundle["evidence"]["checkpoint_digest"] == manifest["evidence_checkpoint"]["digest"],
        "binding_mismatch",
    )?;
    let by_slot: BTreeMap<_, _> = claims
        .iter()
        .map(|claim| {
            (
                text(&claim.value()["slot_digest"], "schema_invalid")
                    .unwrap()
                    .to_owned(),
                claim,
            )
        })
        .collect();
    let mut committed_slots = BTreeSet::new();
    for mapping in array(&manifest["mappings"], "schema_invalid")? {
        for retry in array(&mapping["claims"], "schema_invalid")? {
            let slot = retry_slot(retry)?;
            require(committed_slots.insert(slot.clone()), "retry_conflict")?;
            let claim = by_slot.get(&slot).ok_or("quarantined")?;
            require(
                claim.value().get("retry") == Some(retry)
                    && claim.value()["owner"]["operation_id"] == mapping["legacy"]["operation_id"]
                    && claim.value()["source"] == provenance(manifest)
                    && claim.value()["source_route_generation"] == manifest["source"]["route_generation"],
                "binding_mismatch",
            )?;
        }
    }
    require(committed_slots.len() == claims.len(), "quarantined")
}

fn import_key(bundle: &Value) -> Result<(Value, String)> {
    let source_snapshot_digest = bundle["source_manifest"]["source"]["archive_digest"].clone();
    is_digest(&source_snapshot_digest)?;
    require(
        bundle["source_manifest"]["source"]["blob_digest"] == source_snapshot_digest,
        "binding_mismatch",
    )?;
    let key = json!({
        "source_snapshot_digest":source_snapshot_digest,
        "target":bundle["conversion"]["target"],
    });
    let key_digest = correction_digest("import-key", &key)?;
    Ok((key, key_digest))
}

fn expected_import_claim(bundle: &Value) -> Result<(Value, String, String)> {
    let (key, key_digest) = import_key(bundle)?;
    let export = Record::from_value(bundle["export"].clone(), "export")?;
    require(
        export.value()["source"]["export_digest"] == key["source_snapshot_digest"],
        "binding_mismatch",
    )?;
    let claim = json!({
        "schema":IMPORT_CLAIM_SCHEMA,
        "import_key_digest":key_digest,
        "source_snapshot_digest":key["source_snapshot_digest"],
        "source_export_digest":digest("export", export.value())?,
        "target":key["target"],
        "source_manifest_digest":bundle["source_manifest_digest"],
        "converter_build_digest":bundle["conversion"]["converter_build_digest"],
        "bundle_digest":m14_digest("bundle", bundle)?,
    });
    let claim_digest = correction_digest("import-claim", &claim)?;
    Ok((claim, key_digest, claim_digest))
}

fn validate_import_claim(value: &Value) -> Result<()> {
    exact(
        value,
        &[
            "schema",
            "import_key_digest",
            "source_snapshot_digest",
            "source_export_digest",
            "target",
            "source_manifest_digest",
            "converter_build_digest",
            "bundle_digest",
        ],
    )?;
    require(value["schema"] == IMPORT_CLAIM_SCHEMA, "unsupported_version")?;
    for key in [
        "import_key_digest",
        "source_snapshot_digest",
        "source_export_digest",
        "source_manifest_digest",
        "converter_build_digest",
        "bundle_digest",
    ] {
        is_digest(&value[key])?;
    }
    exact(
        &value["target"],
        &["store_uuid", "store_generation", "broker_ref", "broker_generation"],
    )?;
    is_id(&value["target"]["store_uuid"])?;
    is_generation(&value["target"]["store_generation"])?;
    is_id(&value["target"]["broker_ref"])?;
    is_generation(&value["target"]["broker_generation"])
}

fn claim_path(binding: &Value, key_digest: &str) -> Result<PathBuf> {
    validate_import_ledger_binding(binding)?;
    is_digest(&json!(key_digest))?;
    Ok(Path::new(text(&binding["path"], "schema_invalid")?)
        .join("claims")
        .join(format!("{key_digest}.json")))
}

fn consume_import_claim(bundle: &Value) -> Result<(Value, String, String)> {
    let binding = &bundle["conversion"]["import_ledger"];
    verify_import_ledger_binding(binding)?;
    let (claim, key_digest, claim_digest) = expected_import_claim(bundle)?;
    validate_import_claim(&claim)?;
    let path = claim_path(binding, &key_digest)?;
    let mut file = io(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path),
    )?;
    io(file.write_all(&canonical(&claim)?))?;
    io(file.sync_all())?;
    sync_directory(
        &Path::new(text(&binding["path"], "schema_invalid")?).join("claims"),
    )?;
    sync_directory(Path::new(text(&binding["path"], "schema_invalid")?))?;
    Ok((claim, key_digest, claim_digest))
}

fn verify_import_claim(
    binding: &Value,
    claim: &Value,
    key_digest: &Value,
    claim_digest: &Value,
) -> Result<()> {
    verify_import_ledger_binding(binding)?;
    validate_import_claim(claim)?;
    is_digest(key_digest)?;
    is_digest(claim_digest)?;
    let key = json!({
        "source_snapshot_digest":claim["source_snapshot_digest"],
        "target":claim["target"],
    });
    require(
        claim["import_key_digest"] == correction_digest("import-key", &key)?,
        "binding_mismatch",
    )?;
    require(claim.get("import_key_digest") == Some(key_digest), "binding_mismatch")?;
    let expected_claim_digest = correction_digest("import-claim", claim)?;
    require(
        expected_claim_digest == text(claim_digest, "schema_invalid")?,
        "binding_mismatch",
    )?;
    let path = claim_path(binding, text(key_digest, "schema_invalid")?)?;
    regular_file(&path)?;
    let stored = climax_contracts::canonical::committed(&io(fs::read(path))?)?;
    require(&stored == claim, "quarantined")
}

fn mapping_proofs_digest(bundle: &Value) -> Result<String> {
    correction_digest("mapping-proofs", &bundle["source_manifest"]["mappings"])
}
