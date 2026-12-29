#![allow(dead_code)] // Shared fixture utilities used by different integration tests.
use serde_json::{Value, json};
pub fn expand(v: &Value, fixtures: &Value) -> Value {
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
pub fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn raw(a: &Value) -> Vec<u8> {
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

pub fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap()
}
pub fn fixture(name: &str) -> Value {
    static CORPUS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CORPUS.get_or_init(corpus)["fixtures"][name].clone()
}
pub fn arguments(case: &Value, fixtures: &Value) -> Value {
    let mut a = expand(&case["args"], fixtures);
    if let Some(changes) = case["changes"].as_array() {
        for patch in changes {
            let path = patch["path"].as_str().unwrap();
            if patch["remove"] == true {
                let (parent, key) = path.rsplit_once('/').unwrap();
                let key = key.replace("~1", "/").replace("~0", "~");
                let parent = a.pointer_mut(parent).unwrap();
                if let Some(m) = parent.as_object_mut() {
                    m.remove(&key);
                } else {
                    parent.as_array_mut().unwrap().remove(key.parse().unwrap());
                }
            } else {
                let (parent, key) = path.rsplit_once('/').unwrap();
                let key = key.replace("~1", "/").replace("~0", "~");
                let parent = a.pointer_mut(parent).unwrap();
                if parent.is_object() {
                    parent[&key] = patch["value"].clone();
                } else {
                    parent[key.parse::<usize>().unwrap()] = patch["value"].clone();
                }
            }
        }
    }
    a
}
