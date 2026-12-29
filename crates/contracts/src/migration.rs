//! Deterministic, non-effecting collision oracle for an externally established
//! complete broker retry snapshot. S3 must implement its union lookup/reservation
//! atomically in the existing broker transaction. None of these inputs is authentication.
use crate::{
    Result,
    canonical::{canonical, digest, parse, unhex},
    native, schema,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
fn need(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn native_retry(r: &Value) -> Result<bool> {
    match r["schema"].as_str() {
        Some("climax.retry-identity/1") => {
            schema::validate(r, "retry_identity")?;
            Ok(false)
        }
        Some("climax.retry-identity/2") => {
            native::validate(r, "retry_identity")?;
            Ok(true)
        }
        _ => Err("retry_unverifiable"),
    }
}
/// Stable slot: no request contract, retry schema, runtime, policy, mode or session.
/// The native-subject's encoding version is deliberately excluded too.
pub fn slot(r: &Value) -> Result<String> {
    let is_native = native_retry(r)?;
    let principal = if is_native {
        json!({"authority_id":r["principal"]["authority_id"],"principal_id":r["principal"]["principal_id"]})
    } else {
        r["principal"].clone()
    };
    let value =
        json!({"principal":principal,"scope":r["scope"],"namespace":r["namespace"],"key":r["key"]});
    if is_native {
        native::digest_v2("retry-slot", &value)
    } else {
        digest("retry-slot", &value)
    }
}
pub fn reservation_slots(retry: &Value, links: &[Value]) -> Result<Vec<String>> {
    let is_native = native_retry(retry)?;
    let mut seen_old = BTreeSet::new();
    let mut seen_new = BTreeSet::new();
    let mut slots = BTreeSet::from([slot(retry)?]);
    for link in links {
        native::validate(link, "legacy-principal-link").map_err(|_| "retry_unverifiable")?;
        need(
            seen_old.insert(canonical(&link["legacy"])?)
                && seen_new.insert(canonical(&link["native"])?),
            "retry_unverifiable",
        )?;
        if retry["principal"] == link[if is_native { "native" } else { "legacy" }] {
            let mut alias = retry.clone();
            alias["schema"] = json!(if is_native {
                "climax.retry-identity/1"
            } else {
                "climax.retry-identity/2"
            });
            alias["principal"] = link[if is_native { "legacy" } else { "native" }].clone();
            slots.insert(slot(&alias)?);
        }
    }
    Ok(slots.into_iter().collect())
}
/// The result is either original ownership (never permission to disclose/start),
/// or the full set S3 must reserve in ONE transaction before treating it as vacant.
#[allow(clippy::too_many_arguments)]
pub fn oracle(
    retry: &Value,
    original: &[u8],
    links: &[Value],
    claims: &[Value],
    fence: Option<&Value>,
    available_decoders: &[&str],
    target_store: &str,
) -> Result<Value> {
    let slots = reservation_slots(retry, links)?;
    let fence = fence.ok_or("retry_unverifiable")?;
    native::validate(fence, "retry-fence").map_err(|_| "retry_unverifiable")?;
    need(
        fence["links_digest"] == native::digest_v2("retry-links", &json!(links))?
            && fence["claims_digest"] == native::digest_v2("retry-claims", &json!(claims))?,
        "retry_unverifiable",
    )?;
    // Slot lookup and version conflict precede any new request/plan decode.
    let mut found = None;
    for claim in claims {
        match claim["schema"].as_str() {
            Some("climax.retry-claim/1") => schema::validate(claim, "retry-claim"),
            Some("climax.retry-claim/2") => native::validate(claim, "retry-claim"),
            _ => Err("retry_unverifiable"),
        }
        .map_err(|_| "retry_unverifiable")?;
        let key = slot(&claim["retry"]).map_err(|_| "retry_unverifiable")?;
        need(claim["slot_digest"] == key, "retry_unverifiable")?;
        if slots.contains(&key) {
            need(found.is_none(), "retry_unverifiable")?;
            found = Some(claim);
        }
    }
    if let Some(claim) = found {
        need(
            claim["retry"]["request_contract"] == retry["request_contract"],
            "retry_conflict",
        )?;
        let version = retry["request_contract"]
            .as_str()
            .ok_or("retry_unverifiable")?;
        need(available_decoders.contains(&version), "retry_unverifiable")?;
        // Legacy digest-only comparisons require their own qualified decoder/fence;
        // this oracle never guesses an equivalence from a converted representation.
        need(claim["comparison"] == "exact_bytes", "retry_unverifiable")?;
        let recorded = unhex(
            claim["original_request_hex"]
                .as_str()
                .ok_or("retry_unverifiable")?,
        )
        .map_err(|_| "retry_unverifiable")?;
        let old = native::decode_versioned(&recorded, "public-request", true)
            .map_err(|_| "retry_unverifiable")?;
        let value = match &old {
            native::VersionedRecord::Historical(r) => r.value(),
            native::VersionedRecord::Native(r) => r.value(),
        };
        need(value["retry"] == claim["retry"], "retry_unverifiable")?;
        let fingerprint = if version == "climax.public-request/1" {
            digest("request", value)?
        } else {
            native::digest_v2("request", value)?
        };
        need(
            claim["request_fingerprint"] == fingerprint,
            "retry_unverifiable",
        )?;
        let incoming = parse(original).map_err(|_| "retry_unverifiable")?;
        need(canonical(&incoming)? == recorded, "retry_conflict")?;
        need(incoming["retry"] == *retry, "retry_conflict")?;
        let foreign = claim["kind"] == "foreign_tombstone";
        if foreign {
            need(
                !claim["source"].is_null()
                    && claim["owner"]["store_uuid"] != target_store
                    && claim["source"]["store_uuid"] == claim["owner"]["store_uuid"]
                    && claim["source"]["store_generation"] == claim["owner"]["store_generation"],
                "retry_unverifiable",
            )?;
        } else {
            need(
                claim["source"].is_null()
                    && claim["owner"]["store_uuid"] == target_store
                    && claim["owner"]["runtime"] == "climax-target",
                "retry_unverifiable",
            )?;
        }
        return Ok(
            json!({"result":"existing","owner":claim["owner"],"disposition":if foreign {"route_foreign_owner"} else {"reference_original_owner"},"runnable":false}),
        );
    }
    if slots.len() > 1 {
        need(
            available_decoders.contains(&"climax.public-request/1")
                && available_decoders.contains(&"climax.public-request/2"),
            "retry_unverifiable",
        )?;
    }
    let version = retry["request_contract"]
        .as_str()
        .ok_or("retry_unverifiable")?;
    need(available_decoders.contains(&version), "retry_unverifiable")?;
    let decoded = native::decode_versioned(original, "public-request", false)
        .map_err(|_| "retry_unverifiable")?;
    let value = match &decoded {
        native::VersionedRecord::Historical(r) => r.value(),
        native::VersionedRecord::Native(r) => r.value(),
    };
    need(
        value["retry"] == *retry && value["schema"] == retry["request_contract"],
        "binding_mismatch",
    )?;
    Ok(json!({"result":"vacant","required_reservations":slots,"runnable":false}))
}
