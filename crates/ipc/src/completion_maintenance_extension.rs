//! Physically extend the existing, admitted maintenance original. Ledger
//! consumption and the original admission receipt are intentionally separate.
use super::*;
use std::collections::BTreeMap;

pub(super) const PLAN: &str = "climax.completion-maintenance-extension/1";
const ADDITIONS: &[&str] = &["bytes", "database_bytes", "events", "image_bytes"];

fn extra(part: &Value, dimension: &str) -> Result<u64> {
    match part.get("extension") {
        Some(extension) if extension["phase"] == "complete" => integer(&extension["add"][dimension]),
        _ => Ok(0),
    }
}

fn within(before: u64, added: u64) -> Result<u64> {
    let total = before.checked_add(added).ok_or("capacity_overflow")?;
    need(total <= i64::MAX as u64, "capacity_bounds")?;
    Ok(total)
}

pub(super) fn slots(part: &Value, field: &str) -> Result<u64> {
    within(integer(&part["slots"][field])?, if field == "events" { extra(part, "events")? } else { 0 })
}

pub(super) fn database_bytes(part: &Value) -> Result<u64> {
    within(integer(&part["database_growth_bytes"])?, extra(part, "database_bytes")?)
}

pub(super) fn image_bytes(entry: &Value, profile: &Value) -> Result<u64> {
    entry["parts"].as_array().ok_or("capacity_parts")?.iter()
        .try_fold(integer(&profile["image_growth_bytes"])?, |before, part| {
            within(before, extra(part, "image_bytes")?)
        })
}

fn commitment(value: &Value) -> Result<String> {
    Ok(raw_digest(&canonical(value)?))
}

fn digest(value: &Value) -> Result<()> {
    climax_contracts::schema::validate(value, "digest").map_err(err)
}

pub(super) fn total_bytes(part: &Value) -> Result<u64> {
    within(integer(&part["bytes"])?, extra(part, "bytes")?)
}

/// A prepared record grants zero additional credit. Only recovery with its
/// exact approved plan may observe a grown extent before the ledger commit.
pub(super) fn verify_part(
    entry: &Value,
    part: &Value,
    store: &Value,
    approved: Option<&str>,
) -> Result<Option<u64>> {
    let Some(extension) = part.get("extension") else { return Ok(None) };
    keys(extension, &["plan_sha256", "phase", "before_remaining", "add"])?;
    digest(&extension["plan_sha256"])?;
    let add = &extension["add"];
    keys(add, ADDITIONS)?;
    let before = integer(&extension["before_remaining"])?;
    let added = integer(&add["bytes"])?;
    let database = integer(&add["database_bytes"])?;
    let events = integer(&add["events"])?;
    let image = integer(&add["image_bytes"])?;
    let block = integer(&store["mount"]["allocation_unit"])?;
    let target = before.checked_add(added).ok_or("capacity_overflow")?;
    need(entry["original"]["route"] == "maintenance"
        && matches!(part["store"].as_str(), Some("broker" | "supervisor"))
        && block > 0 && added > 0 && added % block == 0 && database % 4096 == 0
        && before <= integer(&part["bytes"])? && target <= i64::MAX as u64
        && within(integer(&part["slots"]["events"])?, events)? <= integer(&store["limits"]["events"])?
        && (image == 0 || part["store"] == "broker" && image <= integer(&store["image_limit_bytes"])?)
        && (database == 0 || part.get("database_growth_bytes").is_some()
            && store["database"]["allocation_model"] != CHECKPOINT_POOL_MODEL
            && store["database"]["allocation_model"] != MIGRATED_CHECKPOINT_POOL_MODEL
            && within(integer(&part["database_growth_bytes"])?, database)?
                <= integer(&store["database"]["max_bytes"])?),
        "capacity_extension_binding")?;

    match extension["phase"].as_str() {
        Some("complete") => {
            need(!["intent", "allocated"].contains(&text(&entry["state"])?)
                && integer(&part["remaining"])? <= target, "capacity_extension_binding")?;
            Ok(None)
        }
        Some("prepared") => {
            need(approved.is_some() && extension["plan_sha256"].as_str() == approved
                && entry["state"] == "admitted" && entry["transfer"].is_null()
                && entry["rearm"].is_null() && integer(&part["remaining"])? == before,
                "capacity_extension_original_required")?;
            Ok(Some(target))
        }
        _ => Err("capacity_extension_phase".into()),
    }
}

struct Addition {
    key: String,
    entry: Journal,
    index: usize,
    target: u64,
    allocated: u64,
}

impl Book {
    /// Validate all existing entries under the common gate. An unrelated live or
    /// unreconciled owner blocks only this funding operation.
    fn extension_quiescent(&self, approval: &str) -> Result<BTreeMap<String, Value>> {
        let mut entries = BTreeMap::new();
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file = file.map_err(err)?;
            let name = file.file_name();
            let name = name.to_str().ok_or("capacity_unknown_ledger")?;
            if name == "writer.lock" { continue; }
            need(!self.uncommitted_preparation(name)?, "capacity_reconciliation_required")?;
            let key = name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let journal = self.entry(key)?;
            let entry = journal.value()?;
            self.verify_entry(key, entry, false, Some(approval))?;
            need(matches!(entry["state"].as_str(), Some("admitted" | "retired"))
                && entry["rearm"].is_null(), "capacity_reconciliation_required")?;
            entries.insert(key.to_owned(), entry.clone());
        }
        Ok(entries)
    }

    fn extension_headroom(&self, usage: &Value, entries: &BTreeMap<String, Value>) -> Result<()> {
        let mut reserved_events = BTreeMap::new();
        let mut reserved_database = BTreeMap::new();
        let mut reserved_images = 0u64;
        for entry in entries.values().filter(|entry| entry["state"] == "admitted") {
            reserved_images = within(reserved_images, self.remaining_image(entry)?)?;
            for part in entry["parts"].as_array().ok_or("capacity_parts")? {
                let store = text(&part["store"])?;
                let events = reserved_events.entry(store).or_insert(0);
                *events = within(*events, slots(part, "events")?
                    .checked_sub(integer(&part["consumed_slots"]["events"])?)
                    .ok_or("capacity_logical_credit_changed")?)?;
                let database = reserved_database.entry(store).or_insert(0);
                *database = within(*database, database::remaining(part)?)?;
            }
        }
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            let name = text(&store["name"])?;
            if let Some(events) = reserved_events.get(name) {
                need(within(integer(&usage[name]["used"]["events"])?, *events)?
                    <= integer(&store["limits"]["events"])?, "capacity_logical_limit")?;
            }
            if let Some(reserved) = reserved_database.get(name) {
                if *reserved != 0 {
                    let observed = database::observe(self, store)?;
                    need(within(integer(&observed["bytes"])?, *reserved)?
                        <= integer(&store["database"]["max_bytes"])?, "capacity_database_headroom")?;
                }
            }
            if let Some(limit) = store.get("image_limit_bytes") {
                need(within(integer(&usage[name]["head_bytes"])?, reserved_images)?
                    <= integer(limit)?, "capacity_image_headroom")?;
            }
        }
        Ok(())
    }

    /// The caller holds the root installer lease; this Book holds the native
    /// capacity gate. No owner open, database write or grant is part of extension.
    pub(super) fn extend_maintenance(
        &self,
        runtime: &RuntimePolicy,
        plan: &ProtectedRootRecord,
        check_installer: impl Fn() -> Result<()>,
    ) -> Result<Value> {
        let value = plan.value();
        let reference = plan.reference();
        let approval = text(&reference["sha256"])?;
        keys(value, &["schema", "transaction_id", "book", "runtime", "usage_sha256", "stores"])?;
        need(value["schema"] == PLAN && value["book"] == self.policy_reference()?
            && value["runtime"] == runtime.reference(), "capacity_extension_selection")?;
        digest(&value["usage_sha256"])?;
        let check = || -> Result<()> {
            check_installer()?;
            plan.check()?;
            runtime.check()?;
            self.check()?;
            need(commitment(&self.native_usage()?.snapshot(self)?)? == value["usage_sha256"],
                "capacity_extension_usage_changed")
        };
        self.verify_runtime_policy(runtime.value())?;
        check()?;
        let mut projected = self.extension_quiescent(approval)?;

        let rows = value["stores"].as_object().ok_or("capacity_extension_stores")?;
        need(!rows.is_empty() && rows.len() <= 2
            && rows.keys().all(|name| matches!(name.as_str(), "broker" | "supervisor")),
            "capacity_extension_stores")?;
        let mut additions = BTreeMap::new();
        let mut unallocated = BTreeMap::new();
        for (name, request) in rows {
            keys(request, &["original", "entry_sha256", "before_remaining", "add"])?;
            keys(&request["add"], ADDITIONS)?;
            digest(&request["entry_sha256"])?;
            let selected = runtime.value()["stores"].get(name).ok_or("capacity_extension_store")?;
            let binding = &selected["maintenance"]["original"];
            need(request["original"] == *binding, "capacity_extension_original_changed")?;
            let key = original(binding)?;
            let entry = self.entry(&key)?;
            let retained = entry.value()?;
            self.verify_entry(&key, retained, false, Some(approval))?;
            need(retained["original"] == *binding && retained["state"] == "admitted"
                && retained["profile"] == selected["maintenance"]["profile"]
                && retained["transfer"].is_null() && retained["rearm"].is_null(),
                "capacity_extension_original_changed")?;
            let parts = retained["parts"].as_array().ok_or("capacity_parts")?;
            need(parts.len() == 1 && parts[0]["store"] == *name, "capacity_extension_store")?;
            let part = &parts[0];
            let index = 0;
            let mut expected = json!({"plan_sha256":approval,"phase":"prepared",
                "before_remaining":request["before_remaining"],"add":request["add"]});
            let before = integer(&request["before_remaining"])?;
            let added = integer(&request["add"]["bytes"])?;
            let block = integer(&self.store(&part["store"])?["mount"]["allocation_unit"])?;
            let target = before.checked_add(added).ok_or("capacity_overflow")?;
            need(block > 0 && added > 0 && added % block == 0 && target <= i64::MAX as u64
                && target >= integer(&selected["write_bytes"])?, "capacity_extension_bound")?;
            let extent = self.part_extent(&key, part)?;
            let (length, allocated) = extent.bytes()?;
            match part.get("extension") {
                None => need(commitment(retained)? == request["entry_sha256"]
                    && integer(&part["remaining"])? == before && length == before,
                    "capacity_extension_original_changed")?,
                Some(existing) => {
                    expected["phase"] = existing["phase"].clone();
                    need(*existing == expected, "capacity_extension_original_required")?;
                    if existing["phase"] == "complete" {
                        // A repeat may observe the exact completed allocation,
                        // but never replenishes a new write that consumed it.
                        need(length == target, "capacity_extension_completed")?;
                    }
                }
            }
            need(allocated >= length && [before, target].contains(&length), "capacity_extension_extent")?;
            let projected_entry = projected.get_mut(&key).ok_or("capacity_extension_original_changed")?;
            let mut projected_part = part.clone();
            expected["phase"] = json!("complete");
            projected_part["extension"] = expected;
            projected_part["remaining"] = json!(target);
            self::verify_part(retained, &projected_part, self.store(&part["store"])?, None)?;
            projected_entry["parts"][index] = projected_part;
            unallocated.insert(name.clone(), target - length);
            additions.insert(name, Addition { key, entry, index, target, allocated });
        }
        // The extents for both stores may share a device. Count only new bytes,
        // together, in the same margin check used by ordinary admission.
        self.extension_headroom(&self.native_usage()?.snapshot(self)?, &projected)?;
        self.space_check(None, &unallocated)?;
        // Fence the whole approved set before touching any extent. Ordinary
        // admission refuses prepared records; recovery reuses this same plan.
        for (name, addition) in &mut additions {
            check()?;
            let mut retained = addition.entry.value()?.clone();
            let part = &mut retained["parts"][addition.index];
            if part.get("extension").is_none() {
                part["extension"] = json!({"plan_sha256":approval,"phase":"prepared",
                    "before_remaining":rows[name.as_str()]["before_remaining"],"add":rows[name.as_str()]["add"]});
                addition.entry.publish(retained)?;
            }
        }
        let mut receipt = serde_json::Map::new();
        for (name, mut addition) in additions {
            check()?;
            let mut retained = addition.entry.value()?.clone();
            let part = &retained["parts"][addition.index];
            if part["extension"]["phase"] == "prepared" {
                check()?;
                self.verify_entry(&addition.key, &retained, false, Some(approval))?;
                let extent = self.part_extent(&addition.key, part)?;
                extent.reserve(addition.target)?;
                extent.verify(addition.target)?;
                addition.allocated = extent.bytes()?.1;
                self.protected_margin()?;
                check()?;
                let part = &mut retained["parts"][addition.index];
                part["remaining"] = json!(addition.target);
                part["extension"]["phase"] = json!("complete");
                addition.entry.publish(retained.clone())?;
            }
            self.verify(&addition.key, &retained)?;
            receipt.insert(name.clone(), json!({"original":rows[name]["original"],
                "added":rows[name]["add"],"remaining_bytes":addition.target,
                "allocated_bytes":addition.allocated,
                "admission_sha256":commitment(&self.admission_receipt(&rows[name]["original"])?)?}));
        }
        check()?;
        Ok(json!({"schema":"climax.completion-maintenance-extension-result/1",
            "plan":reference,"stores":receipt}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_original_plan_can_reconcile_a_prepared_extension() {
        let approval = "a".repeat(64);
        let entry = json!({"original":{"route":"maintenance"},"state":"admitted",
            "rearm":null,"transfer":null});
        let store = json!({"mount":{"allocation_unit":4096},"limits":{"events":24},
            "database":{"max_bytes":65536},"image_limit_bytes":16384});
        let mut part = json!({"store":"broker","bytes":8192,"remaining":4096,"consumed":4096,
            "slots":{"events":4,"attempts":0,"exchanges":8},"database_growth_bytes":8192});
        assert_eq!(total_bytes(&part).unwrap(), 8192);
        assert_eq!(verify_part(&entry, &part, &store, None).unwrap(), None);
        part["extension"] = json!({"plan_sha256":approval,"phase":"prepared",
            "before_remaining":4096,"add":{"bytes":16384,"events":4,
                "database_bytes":8192,"image_bytes":4096}});
        assert_eq!(total_bytes(&part).unwrap(), 8192);
        assert!(verify_part(&entry, &part, &store, None).is_err());
        assert!(verify_part(&entry, &part, &store, Some(&"b".repeat(64))).is_err());
        assert_eq!(verify_part(&entry, &part, &store, Some(&approval)).unwrap(), Some(20480));
        assert_eq!(part["consumed"], 4096);

        part["extension"]["phase"] = json!("complete");
        part["remaining"] = json!(20480);
        assert_eq!(verify_part(&entry, &part, &store, None).unwrap(), None);
        assert_eq!(total_bytes(&part).unwrap(), 24576);
        assert_eq!(slots(&part, "events").unwrap(), 8);
        assert_eq!(slots(&part, "exchanges").unwrap(), 8);
        assert_eq!(database_bytes(&part).unwrap(), 16384);
        assert_eq!(image_bytes(&json!({"parts":[part]}), &json!({"image_growth_bytes":8192})).unwrap(), 12288);
        assert_eq!(part["bytes"], 8192);
        assert_eq!(part["consumed"], 4096);

        let mut unaligned = part.clone();
        unaligned["extension"]["add"]["bytes"] = json!(16385);
        assert!(verify_part(&entry, &unaligned, &store, None).is_err());
        for (field, value) in [("phase", json!("other")), ("before_remaining", json!(8193))] {
            let mut invalid = part.clone();
            invalid["extension"][field] = value;
            assert!(verify_part(&entry, &invalid, &store, None).is_err());
        }
        let mut ordinary = entry;
        ordinary["original"]["route"] = json!("ordinary");
        assert!(verify_part(&ordinary, &part, &store, None).is_err());
    }
}
