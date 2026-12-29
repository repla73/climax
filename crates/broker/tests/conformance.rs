mod support;
use climax_broker::decisions as d;
use climax_contracts::{
    Result,
    canonical::{canonical, committed, digest, parse},
    schema::validate,
};
use serde_json::{Value, json};
fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn n(v: &Value) -> i64 {
    v.as_i64().unwrap()
}
fn b(v: &Value) -> bool {
    v.as_bool().unwrap_or(false)
}
fn opt(v: &Value) -> Option<&Value> {
    if v.is_null() { None } else { Some(v) }
}
fn run(op: &str, mut a: Value) -> Result<String> {
    let result = match op {
        "canonical" | "committed" | "canonical-boundary" => {
            let bytes = support::raw(&a);
            let value = if op == "committed" {
                committed(&bytes)?
            } else {
                parse(&bytes)?
            };
            return Ok(if op == "canonical-boundary" {
                "valid".into()
            } else {
                support::hex(&canonical(&value)?)
            });
        }
        "digest" => return digest(s(&a["domain"]), &a["value"]),
        "schema" => {
            validate(&a["value"], s(&a["definition"]))?;
            "valid"
        }
        "contract-boundary" => {
            a["value"]["invocation"]["commands"][0]["argv"] = json!(["x", ""]);
            let pad = a["padding"].as_str().unwrap_or("x").to_owned();
            let unit = canonical(&json!(pad))?.len() - 2;
            let len = n(&a["canonical_bytes"]) as usize - canonical(&a["value"])?.len();
            a["value"]["invocation"]["commands"][0]["argv"][1] =
                json!(pad.repeat(len / unit) + &"x".repeat(len % unit));
            assert_eq!(
                canonical(&a["value"])?.len(),
                n(&a["canonical_bytes"]) as usize
            );
            validate(&a["value"], s(&a["definition"]))?;
            let key = s(&a["carrier_field"]).to_owned();
            a["carrier"][key] = json!(support::hex(&canonical(&a["value"])?));
            validate(&a["carrier"], s(&a["carrier_definition"]))?;
            "valid"
        }
        "plan" => d::check_plan(
            &a["plan"],
            &a["current"],
            n(&a["now_ms"]),
            b(&a["auth_verified"]),
            b(&a["approval_verified"]),
        )?,
        "retry" | "retry-route" => d::retry_decision(
            &a["identity"],
            &a["fingerprint"],
            opt(&a["claim"]),
            b(&a["fence_complete"]),
            s(&a["target_store_uuid"]),
            b(&a["legacy_match_verified"]),
        )?,
        "start" => d::start_decision(
            &a["t0"],
            &a["permit"],
            &a["plan"],
            opt(&a["consumption"]),
            n(&a["now_ms"]),
            b(&a["ready"]),
            &a["current"],
            b(&a["auth_verified"]),
            b(&a["approval_verified"]),
            b(&a["settled"]),
            b(&a["foreign"]),
        )?,
        "settlement" => d::settlement(
            &a["facts"],
            &a["required"],
            a["prestart_disposition"].as_str(),
        )?,
        "settle" => d::settle_decision(
            &a["t0"],
            opt(&a["permit"]),
            opt(&a["consumption"]),
            opt(&a["receipt"]),
            &a["t2"],
            &a["plan"],
            opt(&a["prestart_evidence"]),
        )?,
        "attempt" => d::retry_attempt(
            &a["facts"],
            s(&a["classification"]),
            b(&a["absence_verified"]),
            b(&a["retry_authorized"]),
            &a["original_owner"],
            &a["requested_owner"],
        )?,
        "delegation" => d::delegation_decision(
            &a["delegation"],
            &a["plan"],
            n(&a["now_ms"]),
            b(&a["verified"]),
            s(&a["active_issuer"]),
            s(&a["active_epoch"]),
        )?,
        "request" => d::request_decision(
            &a["envelope"],
            &a["verified_principal"],
            b(&a["auth_verified"]),
        )?,
        _ => panic!("unselected operation"),
    };
    Ok(result.into())
}
#[test]
fn frozen_m01_broker_decisions_and_all_shapes() {
    let c = support::corpus();
    let mut counts = std::collections::BTreeMap::new();
    for case in c["cases"].as_array().unwrap() {
        let op = s(&case["operation"]);
        if ["control", "helper", "coordinator", "forward", "migration"].contains(&op) {
            continue;
        }
        let a = support::arguments(case, &c["fixtures"]);
        let actual = match run(op, a) {
            Ok(v) => json!({"result":v}),
            Err(e) => json!({"error":e}),
        };
        assert_eq!(actual, case["expect"], "{}", case["id"]);
        *counts.entry(op.to_string()).or_insert(0) += 1;
    }
    assert_eq!(counts.values().sum::<usize>(), 287);
    println!("PASS: 287 frozen M01 Rust cases: {counts:?}");
    assert_eq!(support::fixture("plan")["schema"], "climax.plan/1");
}

#[test]
fn all_frozen_m01_fixtures_decode_through_the_exported_strict_boundary() {
    let schema: Value = serde_json::from_slice(climax_contracts::SCHEMA_BYTES).unwrap();
    let c = support::corpus();
    let defs = schema["$defs"].as_object().unwrap();
    let fixtures = c["fixtures"].as_object().unwrap();
    assert_eq!(fixtures.len(), 68);
    for (name, v) in fixtures {
        let definition = if let Some(version) = v.get("schema") {
            defs.iter()
                .find(|(_, d)| d.pointer("/properties/schema/const") == Some(version))
                .unwrap()
                .0
        } else {
            name
        };
        let bytes = canonical(v).unwrap();
        let record = climax_contracts::schema::Record::decode(&bytes, definition, true).unwrap();
        assert_eq!(record.original_bytes(), bytes);
        assert_eq!(record.value(), v);
    }
}
