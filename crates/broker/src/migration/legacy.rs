type LegacyOperationRow = (String, Vec<u8>, i64, String, String, String, String, Option<String>);

fn inspect_operations(conn: &Connection) -> Result<Vec<LegacyOperation>> {
    let mut stmt = db(conn.prepare(
        "SELECT operation_id,record_json,reservation_sequence,principal_id,tenant_id,project_id,replay_policy,idempotency_key FROM v2_t0_records ORDER BY operation_id",
    ))?;
    let mapped = db(stmt.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
    }))?;
    let rows: Vec<LegacyOperationRow> = db(mapped.collect::<rusqlite::Result<Vec<_>>>())?;
    let mut out = Vec::with_capacity(rows.len());
    for (id, t0_raw, sequence, principal, tenant, project, replay, key) in rows {
        require(sequence > 0, "quarantined")?;
        let t0 = json_record(&t0_raw, "t0_reservation_v1", "python_control_plane")?;
        require(
            t0["operation_id"] == id
                && t0["reservation_sequence"] == sequence
                && t0["identity"]["principal_id"] == principal
                && t0["identity"]["tenant_id"] == tenant
                && t0["identity"]["project_id"] == project
                && t0["replay_policy"] == replay
                && t0["idempotency_key"] == key.clone().map(Value::String).unwrap_or(Value::Null),
            "quarantined",
        )?;
        for k in ["operation_id","correlation_id","resolved_profile_id"] { is_id(&t0[k]).map_err(|_| "quarantined")?; }
        for k in ["principal_id","tenant_id","project_id","workspace_ref","host_ref","execution_identity","run_as_identity"] { is_id(&t0["identity"][k]).map_err(|_| "quarantined")?; }
        for k in ["principal_generation","membership_generation","workspace_generation","host_generation","execution_identity_generation","run_as_generation"] { is_generation(&t0["identity"][k]).map_err(|_| "quarantined")?; }
        if !t0["identity"]["elevation_grant_ref"].is_null() { is_id(&t0["identity"]["elevation_grant_ref"]).map_err(|_| "quarantined")?; }
        for k in ["plan_digest","invocation_commitment","authority_snapshot_digest","profile_policy_digest"] { is_digest(&t0[k]).map_err(|_| "quarantined")?; }
        require(["safe","idempotency_required","explicit_nonreplayable_or_idempotent","nonreplayable"].contains(&text(&t0["replay_policy"],"quarantined")?), "quarantined")?;
        if t0["replay_policy"] == "idempotency_required" { require(!t0["idempotency_key"].is_null(), "quarantined")?; }
        if !t0["idempotency_key"].is_null() { is_id(&t0["idempotency_key"]).map_err(|_| "quarantined")?; }
        require(["low","medium","high","elevated"].contains(&text(&t0["risk_class"],"quarantined")?), "quarantined")?;
        require(["observe","workspace_mutation","host_mutation","elevated_host_mutation"].contains(&text(&t0["effect_class"],"quarantined")?), "quarantined")?;
        require(uint(&t0["reserved_at_ns"],"quarantined")? > 0, "quarantined")?;
        let mut t1s = db(conn.prepare(
            "SELECT record_json,start_sequence,consumed_at_ns FROM v2_t1_records WHERE operation_id=?1 ORDER BY start_sequence,permit_id",
        ))?;
        let mapped = db(t1s.query_map([&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))))?;
        let t1rows: Vec<(Vec<u8>, i64, Option<i64>)> = db(mapped.collect::<rusqlite::Result<Vec<_>>>())?;
        let mut max_t1 = 0_u64;
        let mut consumed = 0_u64;
        let mut t1_starts = BTreeSet::new();
        let mut consumed_starts = BTreeSet::new();
        for (raw, start, consumed_at) in &t1rows {
            require(*start > 0, "quarantined")?;
            let t1 = json_record(raw, "start_permit_v1", "python_control_plane")?;
            require(
                t1["operation_id"] == id
                    && t1["t0_sequence"] == sequence
                    && t1["start_sequence"] == *start
                    && t1["plan_digest"] == t0["plan_digest"]
                    && t1["invocation_commitment"] == t0["invocation_commitment"]
                    && t1["resolved_profile_id"] == t0["resolved_profile_id"]
                    && t1["profile_policy_digest"] == t0["profile_policy_digest"]
                    && t1["host_ref"] == t0["identity"]["host_ref"]
                    && t1["host_generation"] == t0["identity"]["host_generation"]
                    && t1["single_use"] == true
                    && t1["replay_disposition"] == "reject",
                "quarantined",
            )?;
            for k in ["permit_id","operation_id","resolved_profile_id","host_ref","executor_instance_id","nonce"] { is_id(&t1[k]).map_err(|_| "quarantined")?; }
            is_generation(&t1["host_generation"]).map_err(|_| "quarantined")?;
            for k in ["plan_digest","invocation_commitment","profile_policy_digest","executor_build_digest","readiness_report_digest"] { is_digest(&t1[k]).map_err(|_| "quarantined")?; }
            require(uint(&t1["issued_at_ns"],"quarantined")? > 0 && uint(&t1["expires_at_ns"],"quarantined")? > uint(&t1["issued_at_ns"],"quarantined")?, "quarantined")?;
            let start_u = u64::try_from(*start).map_err(|_| "quarantined")?;
            require(start_u > u64::try_from(sequence).map_err(|_| "quarantined")?, "quarantined")?;
            require(t1_starts.insert(start_u), "quarantined")?;
            if let Some(at) = consumed_at {
                require(*at > 0
                    && uint(&t1["issued_at_ns"],"quarantined")? <= u64::try_from(*at).map_err(|_| "quarantined")?
                    && u64::try_from(*at).map_err(|_| "quarantined")? <= uint(&t1["expires_at_ns"],"quarantined")?, "quarantined")?;
                consumed_starts.insert(start_u);
            }
            max_t1 = max_t1.max(start_u);
            consumed += u64::from(consumed_at.is_some());
        }
        let t2row: Option<(Vec<u8>, i64)> = db(conn.query_row(
            "SELECT record_json,settlement_sequence FROM v2_t2_records WHERE operation_id=?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional())?;
        let (t2_digest, t2_sequence, classification, sink_release) = if let Some((raw, seq)) = t2row {
            require(seq > 0, "quarantined")?;
            let t2 = json_record(&raw, "t2_settlement_v1", "python_control_plane")?;
            require(
                t2["operation_id"] == id
                    && t2["t0_sequence"] == sequence
                    && t2["settlement_sequence"] == seq
                    && t2["plan_digest"] == t0["plan_digest"]
                    && t2["invocation_commitment"] == t0["invocation_commitment"]
                    && t2["resolved_profile_id"] == t0["resolved_profile_id"]
                    && t2["profile_policy_digest"] == t0["profile_policy_digest"],
                "quarantined",
            )?;
            for k in ["operation_id","resolved_profile_id"] { is_id(&t2[k]).map_err(|_| "quarantined")?; }
            for k in ["plan_digest","invocation_commitment","profile_policy_digest","terminal_evidence_digest"] { is_digest(&t2[k]).map_err(|_| "quarantined")?; }
            let seq_u=u64::try_from(seq).map_err(|_| "quarantined")?;
            require(seq_u > u64::try_from(sequence).map_err(|_| "quarantined")?, "quarantined")?;
            if let Some(start)=t2["start_sequence"].as_u64() {
                require(t1_starts.contains(&start) && consumed_starts.contains(&start) && seq_u > start, "quarantined")?;
            } else {
                require(t1rows.is_empty(), "quarantined")?;
            }
            let settlement = text(&t2["settlement"], "quarantined")?;
            require(["success","failure","cancelled_not_started","outcome_unknown"].contains(&settlement), "quarantined")?;
            let start_certainty=text(&t2["start_certainty"], "quarantined")?;
            let exit_certainty=text(&t2["exit_certainty"], "quarantined")?;
            let cleanup_certainty=text(&t2["cleanup_certainty"], "quarantined")?;
            let residue_certainty=text(&t2["residue_certainty"], "quarantined")?;
            let publication_certainty=text(&t2["publication_certainty"], "quarantined")?;
            let output_integrity=text(&t2["output_integrity"], "quarantined")?;
            require(["not_started","started","unknown"].contains(&start_certainty), "quarantined")?;
            require(["proven","unknown"].contains(&exit_certainty), "quarantined")?;
            require(["proven","unknown"].contains(&cleanup_certainty), "quarantined")?;
            require(["none","residue","unknown"].contains(&residue_certainty), "quarantined")?;
            require(["not_applicable","proven","failed","unknown"].contains(&publication_certainty), "quarantined")?;
            require(["proven","unknown"].contains(&output_integrity), "quarantined")?;
            require(uint(&t2["settled_at_ns"], "quarantined")? > 0, "quarantined")?;
            if start_certainty == "not_started" { require(t2["start_sequence"].is_null(), "quarantined")?; }
            if start_certainty == "started" { require(!t2["start_sequence"].is_null(), "quarantined")?; }
            let unknown_present=start_certainty == "unknown" || exit_certainty == "unknown" || cleanup_certainty == "unknown"
                || residue_certainty == "unknown" || publication_certainty == "unknown" || output_integrity == "unknown";
            if t2["uncertainty_reason"].is_null() {
                require(settlement != "outcome_unknown", "quarantined")?;
            } else {
                let reason=text(&t2["uncertainty_reason"], "quarantined")?;
                require(["start","exit","cleanup","residue","publication","output","disconnect","crash"].contains(&reason), "quarantined")?;
                require(settlement == "outcome_unknown", "quarantined")?;
            }
            let known = ["success", "failure", "cancelled_not_started"].contains(&settlement);
            if settlement == "outcome_unknown" { require(unknown_present, "quarantined")?; }
            if settlement == "cancelled_not_started" { require(t2["start_sequence"].is_null() && start_certainty == "not_started" && !unknown_present, "quarantined")?; }
            if ["success","failure"].contains(&settlement) { require(!t2["start_sequence"].is_null() && start_certainty == "started" && !unknown_present, "quarantined")?; }
            let class = if known { "terminal" } else { "uncertain" };
            let release = settlement != "outcome_unknown" && t2["cleanup_certainty"] == "proven" && t2["residue_certainty"] == "none";
            (Some(raw_digest(&raw)), seq_u, class, release)
        } else if !t1rows.is_empty() {
            (None, 0, "post_t1", false)
        } else {
            (None, 0, "pre_t1", false)
        };
        let sink_row: Option<(String,String,String,String,String,String,String)> = db(conn.query_row(
            "SELECT lock_domain,operation_id,sink_id,fence_generation,expected_canonical_generation,expected_tree_digest,status FROM v2_sink_domains WHERE operation_id=?1",
            [&id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))
        ).optional())?;
        if t0["managed_sink"].is_null() {
            require(sink_row.is_none(), "quarantined")?;
        } else {
            let sink=&t0["managed_sink"];
            exact(sink,&["sink_id","lock_domain","fence_generation","expected_canonical_generation","expected_tree_digest"]).map_err(|_| "quarantined")?;
            for k in ["sink_id","lock_domain"] { is_id(&sink[k]).map_err(|_| "quarantined")?; }
            for k in ["fence_generation","expected_canonical_generation"] { is_generation(&sink[k]).map_err(|_| "quarantined")?; }
            is_digest(&sink["expected_tree_digest"]).map_err(|_| "quarantined")?;
            if sink_release {
                require(sink_row.is_none(), "quarantined")?;
            } else {
                let row=sink_row.as_ref().ok_or("quarantined")?;
                require(row.0 == text(&sink["lock_domain"],"quarantined")? && row.1 == id && row.2 == text(&sink["sink_id"],"quarantined")?
                    && row.3 == text(&sink["fence_generation"],"quarantined")? && row.4 == text(&sink["expected_canonical_generation"],"quarantined")?
                    && row.5 == text(&sink["expected_tree_digest"],"quarantined")?, "binding_mismatch")?;
                let expected_status=if t2_digest.is_some(){"quarantined"}else{"occupied"};
                require(row.6 == expected_status, "quarantined")?;
            }
        }
        out.push(LegacyOperation {
            id,
            principal_id: principal,
            tenant_id: tenant,
            project_id: project,
            idempotency_key: key,
            replay_policy: replay,
            reservation_sequence: u64::try_from(sequence).map_err(|_| "quarantined")?,
            t0_digest: raw_digest(&t0_raw),
            plan_digest: text(&t0["plan_digest"], "quarantined")?.into(),
            invocation_commitment: text(&t0["invocation_commitment"], "quarantined")?.into(),
            t1_count: t1rows.len() as u64,
            consumed_count: consumed,
            max_t1_sequence: max_t1,
            t2_digest,
            t2_sequence,
            classification,
        });
    }
    Ok(out)
}

use rusqlite::OptionalExtension;
