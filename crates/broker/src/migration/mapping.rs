fn table_count(conn: &Connection, table: &str) -> Result<u64> {
    require(
        ["v2_state_metadata", "v2_writer_slot", "v2_t0_records", "v2_idempotency_bindings", "v2_t1_records", "v2_t2_records", "v2_sink_domains"].contains(&table),
        "schema_invalid",
    )?;
    let q = format!("SELECT count(*) FROM {table}");
    let n: i64 = db(conn.query_row(&q, [], |r| r.get(0)))?;
    u64::try_from(n).map_err(|_| "quarantined")
}
fn table_summary(conn: &Connection) -> Result<Value> {
    let mut out = Map::new();
    for table in ["v2_state_metadata", "v2_writer_slot", "v2_t0_records", "v2_idempotency_bindings", "v2_t1_records", "v2_t2_records", "v2_sink_domains"] {
        out.insert(table.into(), json!({"count":table_count(conn, table)?}));
    }
    let range = |table: &str, key: &str| -> Result<Value> {
        let q = format!("SELECT min(CAST({key} AS TEXT)),max(CAST({key} AS TEXT)) FROM {table}");
        let (min, max): (Option<String>, Option<String>) = db(conn.query_row(&q, [], |r| Ok((r.get(0)?, r.get(1)?))))?;
        Ok(json!({"min":min,"max":max}))
    };
    out["v2_state_metadata"]["key_range"] = range("v2_state_metadata", "key")?;
    out["v2_writer_slot"]["key_range"] = range("v2_writer_slot", "singleton")?;
    out["v2_t0_records"]["key_range"] = range("v2_t0_records", "operation_id")?;
    out["v2_idempotency_bindings"]["key_range"] = range("v2_idempotency_bindings", "principal_id||'/'||tenant_id||'/'||project_id||'/'||idempotency_key")?;
    out["v2_t1_records"]["key_range"] = range("v2_t1_records", "permit_id")?;
    out["v2_t2_records"]["key_range"] = range("v2_t2_records", "operation_id")?;
    out["v2_sink_domains"]["key_range"] = range("v2_sink_domains", "lock_domain")?;
    Ok(Value::Object(out))
}
fn orphan_count(conn: &Connection) -> Result<u64> {
    let mut total = 0_u64;
    for (table, key) in [
        ("v2_idempotency_bindings", "operation_id"),
        ("v2_t1_records", "operation_id"),
        ("v2_t2_records", "operation_id"),
        ("v2_sink_domains", "operation_id"),
    ] {
        let q = format!("SELECT count(*) FROM {table} x LEFT JOIN v2_t0_records t ON t.operation_id=x.{key} WHERE t.operation_id IS NULL");
        let n: i64 = db(conn.query_row(&q, [], |r| r.get(0)))?;
        total = total.checked_add(u64::try_from(n).map_err(|_| "quarantined")?).ok_or("bounds_exceeded")?;
    }
    Ok(total)
}
fn binding_rows(conn: &Connection) -> Result<Vec<Value>> {
    let mut stmt = db(conn.prepare(
        "SELECT principal_id,tenant_id,project_id,idempotency_key,operation_id,plan_digest,invocation_commitment,replay_policy FROM v2_idempotency_bindings ORDER BY principal_id,tenant_id,project_id,idempotency_key",
    ))?;
    let mapped = db(stmt.query_map([], |r| {
        Ok(json!({
            "principal_id":r.get::<_,String>(0)?,"tenant_id":r.get::<_,String>(1)?,"project_id":r.get::<_,String>(2)?,
            "idempotency_key":r.get::<_,String>(3)?,"operation_id":r.get::<_,String>(4)?,"plan_digest":r.get::<_,String>(5)?,
            "invocation_commitment":r.get::<_,String>(6)?,"replay_policy":r.get::<_,String>(7)?
        }))
    }))?;
    db(mapped.collect::<rusqlite::Result<Vec<_>>>())
}

fn owner(manifest: &Value, operation_id: &str) -> Value {
    let s = &manifest["source"];
    json!({
        "runtime":"legacy-python",
        "broker_ref":s["broker_ref"],
        "broker_generation":s["broker_generation"],
        "store_uuid":s["store_uuid"],
        "store_generation":s["store_generation"],
        "operation_id":operation_id,
    })
}
fn provenance(manifest: &Value) -> Value {
    let s = &manifest["source"];
    json!({
        "repository":s["repository"],"commit":s["commit"],"path":s["path"],"blob_digest":s["blob_digest"],
        "store_uuid":s["store_uuid"],"store_generation":s["store_generation"],"schema_version":s["schema_version"],
        "owner_claim_high_water":s["owner_claim_high_water"],"operation_high_water":s["operation_high_water"],
        "export_digest":s["archive_digest"],
    })
}
fn generated_claims(manifest: &Value, bindings: &[Value], operations: &[LegacyOperation]) -> Result<Vec<Record>> {
    let mut by_key = BTreeMap::new();
    for b in bindings {
        let key = (
            text(&b["principal_id"], "quarantined")?.to_owned(),
            text(&b["tenant_id"], "quarantined")?.to_owned(),
            text(&b["project_id"], "quarantined")?.to_owned(),
            text(&b["idempotency_key"], "quarantined")?.to_owned(),
        );
        require(by_key.insert(key, b).is_none(), "quarantined")?;
    }
    let by_operation: BTreeMap<_, _> = operations.iter().map(|o| (o.id.as_str(), o)).collect();
    let keyed: Vec<_> = operations.iter().filter(|o| o.idempotency_key.is_some()).collect();
    require(keyed.len() == bindings.len(), "quarantined")?;
    for op in keyed {
        let key = (op.principal_id.clone(), op.tenant_id.clone(), op.project_id.clone(), op.idempotency_key.clone().ok_or("quarantined")?);
        let binding = by_key.get(&key).ok_or("quarantined")?;
        require(binding["operation_id"].as_str() == Some(op.id.as_str())
            && binding["plan_digest"].as_str() == Some(op.plan_digest.as_str())
            && binding["invocation_commitment"].as_str() == Some(op.invocation_commitment.as_str())
            && binding["replay_policy"].as_str() == Some(op.replay_policy.as_str()), "binding_mismatch")?;
    }
    let mut covered = BTreeSet::new();
    let mut slots = BTreeSet::new();
    let mut claims = Vec::new();
    for mapping in array(&manifest["mappings"], "schema_invalid")? {
        let old = &mapping["legacy"];
        let key = (
            text(&old["principal_id"], "schema_invalid")?.to_owned(),
            text(&old["tenant_id"], "schema_invalid")?.to_owned(),
            text(&old["project_id"], "schema_invalid")?.to_owned(),
            text(&old["idempotency_key"], "schema_invalid")?.to_owned(),
        );
        require(covered.insert(key.clone()), "retry_conflict")?;
        let binding = by_key.get(&key).ok_or("quarantined")?;
        require(binding["operation_id"] == old["operation_id"], "binding_mismatch")?;
        let op = by_operation.get(text(&old["operation_id"], "schema_invalid")?).ok_or("quarantined")?;
        require(
            binding["plan_digest"] == op.plan_digest
                && binding["invocation_commitment"] == op.invocation_commitment
                && op.idempotency_key.as_deref() == Some(key.3.as_str()),
            "binding_mismatch",
        )?;
        for retry in array(&mapping["claims"], "schema_invalid")? {
            let slot = retry_slot(retry)?;
            require(slots.insert(slot.clone()), "retry_conflict")?;
            let terminal_projection = if op.classification == "terminal" {
                json!({"ref":format!("legacy-terminal:{}",op.id),"digest":op.t2_digest.as_deref().ok_or("quarantined")?})
            } else {
                Value::Null
            };
            let claim = Record::from_value(json!({
                "schema":"climax.retry-claim/1","kind":"foreign_tombstone","retry":retry,
                "slot_digest":slot,"request_fingerprint":op.plan_digest,"original_request_hex":null,
                "comparison":"legacy_digest","legacy_digest_domain":LEGACY_DIGEST_DOMAIN,
                "owner":owner(manifest,&op.id),"source_route_generation":manifest["source"]["route_generation"],
                "source":provenance(manifest),"terminal_projection":terminal_projection,"runnable":false
            }), "retry-claim")?;
            claims.push(claim);
        }
    }
    require(covered.len() == bindings.len(), "quarantined")?;
    Ok(claims)
}
fn operation_records(ops: &[LegacyOperation]) -> Value {
    Value::Array(ops.iter().map(|o| json!({
        "operation_id":o.id,"classification":o.classification,"reservation_sequence":o.reservation_sequence,
        "t0_digest":o.t0_digest,"plan_digest":o.plan_digest,"invocation_commitment":o.invocation_commitment,
        "t1_count":o.t1_count,"consumed_permit_count":o.consumed_count,"max_t1_sequence":o.max_t1_sequence,
        "t2_digest":o.t2_digest,"t2_sequence":o.t2_sequence,
        "receipt_store":"legacy-physical-owner","evidence_store":"legacy-physical-owner"
    })).collect())
}
fn class_counts(ops: &[LegacyOperation], orphaned: u64) -> Value {
    let mut c = BTreeMap::from([
        ("terminal",0_u64),("pre_t1",0),("post_t1",0),("uncertain",0),("corrupt",0),("unknown_version",0),("orphaned",orphaned)
    ]);
    for op in ops {
        *c.get_mut(op.classification).expect("closed classification") += 1;
    }
    json!(c)
}

#[derive(Clone)]
pub struct PreparedMigration {
    pub bundle: Value,
    pub claims: Vec<Record>,
}
impl PreparedMigration {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> { canonical(&self.bundle) }
    pub fn digest(&self) -> Result<String> { m14_digest("bundle", &self.bundle) }
}

