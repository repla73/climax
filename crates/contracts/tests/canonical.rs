mod support;
use serde_json::{Value, json};
use support::{canonical, committed, digest, parse};
fn expand(v: &Value, fixtures: &Value) -> Value {
    match v {
        Value::Object(m) if m.len() == 1 && m.contains_key("$fixture") => {
            fixtures[m["$fixture"].as_str().unwrap()].clone()
        }
        Value::Object(m) => m
            .iter()
            .map(|(k, v)| (k.clone(), expand(v, fixtures)))
            .collect(),
        Value::Array(a) => a.iter().map(|v| expand(v, fixtures)).collect(),
        _ => v.clone(),
    }
}
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn raw(a: &Value) -> Vec<u8> {
    if let Some(s) = a["raw_hex"].as_str() {
        return unhex(s);
    }
    let n = a["generate"]["count"].as_u64().unwrap() as usize;
    match a["generate"]["kind"].as_str().unwrap() {
        "depth" => format!("{}0{}", "[".repeat(n), "]".repeat(n)).into_bytes(),
        "array" => serde_json::to_vec(&vec![0; n]).unwrap(),
        "string" => format!("\"{}\"", "a".repeat(n)).into_bytes(),
        "bytes" => vec![b' '; n],
        "object" => serde_json::to_vec(
            &(0..n)
                .map(|i| (format!("k{i}"), json!(i)))
                .collect::<serde_json::Map<_, _>>(),
        )
        .unwrap(),
        "nodes" => serde_json::to_vec(&vec![vec![0; 1023]; n.div_ceil(1024)]).unwrap(),
        _ => panic!("unknown generator"),
    }
}
#[test]
fn frozen_m01_strict_byte_and_digest_corpus() {
    let c: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let mut count = 0;
    for case in c["cases"].as_array().unwrap() {
        let op = case["operation"].as_str().unwrap();
        if !["canonical", "committed", "canonical-boundary", "digest"].contains(&op) {
            continue;
        }
        let a = expand(&case["args"], &c["fixtures"]);
        assert!(
            case.get("changes").is_none(),
            "adapter must support any new patches explicitly"
        );
        let result = if op == "digest" {
            digest(a["domain"].as_str().unwrap(), &a["value"])
        } else {
            let bytes = raw(&a);
            (if op == "committed" {
                committed(&bytes)
            } else {
                parse(&bytes)
            })
            .and_then(|v| {
                if op == "canonical-boundary" {
                    Ok("valid".into())
                } else {
                    canonical(&v).map(|b| hex(&b))
                }
            })
        };
        let actual = match result {
            Ok(v) => json!({"result":v}),
            Err(e) => json!({"error":e}),
        };
        assert_eq!(actual, case["expect"], "{}", case["id"]);
        count += 1;
    }
    assert_eq!(count, 48, "frozen adapter coverage changed");
    println!("PASS: Rust independently checked {count} M01 byte/digest cases.");
}
#[test]
fn original_schema_and_historical_domains() {
    let schema: Value = serde_json::from_slice(climax_contracts::SCHEMA_BYTES).unwrap();
    assert_eq!(schema["$id"], climax_contracts::SCHEMA_ID);
    assert_eq!(
        schema["$defs"]["retry-claim"]["properties"]["runnable"]["const"],
        false
    );
    assert_eq!(
        schema["$defs"]["retry-claim"]["properties"]["kind"]["enum"],
        json!(["local_owner", "foreign_tombstone"])
    );
    let h: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/historical/vectors.json"
    ))
    .unwrap();
    use sha2::{Digest, Sha256};
    for row in h["canonical_vectors"].as_array().unwrap() {
        let bytes = canonical(&row["object"]).unwrap();
        assert_eq!(hex(&bytes), row["canonical_hex"]);
        for (domain, value, expected) in [
            (
                b"ARCH-GPT\0ResolvedExecutionPlanV2\0canonical-json-v1\0".as_slice(),
                &row["object"],
                &row["plan_digest"],
            ),
            (
                b"ARCH-GPT\0ActualInvocationV2\0canonical-json-v1\0".as_slice(),
                &row["object"]["invocation"],
                &row["invocation_digest"],
            ),
        ] {
            let mut hash = Sha256::new();
            hash.update(domain);
            hash.update(canonical(value).unwrap());
            assert_eq!(hex(&hash.finalize()), *expected);
        }
        assert_ne!(digest("plan", &row["object"]).unwrap(), row["plan_digest"]);
        assert_eq!(committed(&bytes).unwrap(), row["object"]);
    }
    println!("PASS: Rust loaded frozen schema, retry data, and 5 historical byte/digest vectors.");
}

#[test]
fn bounded_arbitrary_bytes_never_panic_and_successes_round_trip() {
    let mut seed = 0x4d30335f62797465u64;
    for index in 0..4096 {
        let len = index % 257;
        let mut raw = Vec::new();
        for _ in 0..len {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            raw.push((seed >> 32) as u8);
        }
        if let Ok(v) = parse(&raw) {
            let bytes = canonical(&v).unwrap();
            assert_eq!(committed(&bytes).unwrap(), v);
        }
    }
    for n in 0..256 {
        let value =
            serde_json::json!({"1":n,"10":[true,null,"e\u{301}"],"2":"\u{2028}\u{10000}\n"});
        let raw = canonical(&value).unwrap();
        assert_eq!(committed(&raw).unwrap(), value);
        let mut trailing = raw;
        trailing.push(b'0');
        assert_eq!(parse(&trailing), Err("json_invalid"));
    }
}
