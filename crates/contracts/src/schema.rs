//! Validator for the exact embedded M01 closed vocabulary, not arbitrary JSON Schema.
//! Both required Climax assertions run recursively after structural validation.
use crate::canonical::{Result, canonical, committed, parse};
use serde_json::Value;
use std::sync::OnceLock;

pub(crate) fn bundle() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| serde_json::from_slice(crate::SCHEMA_BYTES).expect("embedded M01 schema"))
}
fn pattern(p: &str, s: &str) -> bool {
    let hex = |n| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    match p {
        r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\s\S])" => {
            !s.is_empty()
                && s.len() <= 128
                && s.as_bytes()[0].is_ascii_alphanumeric()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:/+-".contains(&b))
        }
        r"^[^\u0000]*(?![\s\S])" => !s.contains('\0'),
        r"^(0|[1-9][0-9]{0,19})(?![\s\S])" => {
            s == "0"
                || (!s.is_empty()
                    && s.len() <= 20
                    && matches!(s.as_bytes()[0], b'1'..=b'9')
                    && s.bytes().all(|b| b.is_ascii_digit()))
        }
        r"^[0-9a-f]{64}(?![\s\S])" => hex(64),
        r"^[0-9a-f]{32}(?![\s\S])" => hex(32),
        r"^[0-9a-f]{40}(?![\s\S])" => hex(40),
        r"^([0-9a-f]{2})*(?![\s\S])" => s.len().is_multiple_of(2) && hex(s.len()),
        r"^[A-Za-z_][A-Za-z0-9_]*(?![\s\S])" => {
            !s.is_empty()
                && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
        _ => false, // Unknown vocabulary never silently weakens the contract.
    }
}
pub(crate) fn valid(v: &Value, s: &Value, assertions: bool, definitions: &Value) -> Result<bool> {
    if let Some(r) = s["$ref"].as_str() {
        let (source, name) = if let Some(name) = r.strip_prefix("urn:climax:contracts:1#/$defs/") {
            (bundle(), name)
        } else {
            (
                definitions,
                r.strip_prefix("#/$defs/").ok_or("schema_invalid")?,
            )
        };
        return valid(
            v,
            source["$defs"].get(name).ok_or("schema_invalid")?,
            assertions,
            source,
        );
    }
    if let Some(c) = s.get("const")
        && c != v
    {
        return Ok(false);
    }
    if let Some(a) = s["enum"].as_array()
        && !a.contains(v)
    {
        return Ok(false);
    }
    if let Some(a) = s["oneOf"].as_array() {
        let mut count = 0;
        for sub in a {
            if valid(v, sub, assertions, definitions)? {
                count += 1;
            }
        }
        if count != 1 {
            return Ok(false);
        }
    }
    let kind = s["type"].as_str();
    if let Some(kind) = kind {
        let matches = match kind {
            "object" => v.is_object(),
            "array" => v.is_array(),
            "string" => v.is_string(),
            "integer" => v.as_i64().is_some(),
            "boolean" => v.is_boolean(),
            "null" => v.is_null(),
            _ => false,
        };
        if !matches {
            return Ok(false);
        }
    }
    if kind.is_none()
        && v.is_object()
        && let Some(props) = s["properties"].as_object()
    {
        for (k, sub) in props {
            if let Some(child) = v.get(k)
                && !valid(child, sub, assertions, definitions)?
            {
                return Ok(false);
            }
        }
    }
    if assertions {
        if let Some(max) = s["x-climax-canonical-max-bytes"].as_u64()
            && canonical(v)?.len() as u64 > max
        {
            return Err("bounds_exceeded");
        }
        if let Some(max) = s["x-climax-argv-max-items"].as_u64() {
            let count = if v["kind"] == "exec" {
                v["argv"].as_array().ok_or("schema_invalid")?.len()
            } else {
                v["argv_prefix"].as_array().ok_or("schema_invalid")?.len()
                    + 1
                    + v["argv_suffix"].as_array().ok_or("schema_invalid")?.len()
            };
            if count as u64 > max {
                return Err("bounds_exceeded");
            }
        }
    }
    match kind {
        Some("object") => {
            let m = v.as_object().ok_or("schema_invalid")?;
            let required = s["required"].as_array().ok_or("schema_invalid")?;
            if required.iter().any(|key| !m.contains_key(key.as_str().unwrap_or(""))) {
                return Ok(false);
            }
            let properties=s["properties"].as_object().ok_or("schema_invalid")?;
            for (key,child) in m {
                let Some(property)=properties.get(key) else {return Ok(false);};
                if !valid(child,property,assertions,definitions)? {return Ok(false);}
            }
        }
        Some("array") => {
            let a = v.as_array().ok_or("schema_invalid")?;
            if a.len() < s["minItems"].as_u64().unwrap_or(0) as usize
                || a.len() > s["maxItems"].as_u64().ok_or("schema_invalid")? as usize
            {
                return Ok(false);
            }
            if s["uniqueItems"] == true {
                let mut seen = std::collections::BTreeSet::new();
                for child in a {
                    if !seen.insert(canonical(child)?) {
                        return Ok(false);
                    }
                }
            }
            for child in a {
                if !valid(child, &s["items"], assertions, definitions)? {
                    return Ok(false);
                }
            }
        }
        Some("string") => {
            let text = v.as_str().ok_or("schema_invalid")?;
            let count = text.chars().count() as u64;
            if count < s["minLength"].as_u64().unwrap_or(0)
                || count > s["maxLength"].as_u64().unwrap_or(262_144)
            {
                return Ok(false);
            }
            if let Some(p) = s["pattern"].as_str()
                && !pattern(p, text)
            {
                return Ok(false);
            }
        }
        Some("integer") => {
            let n = v.as_i64().ok_or("schema_invalid")?;
            if n < s["minimum"].as_i64().unwrap_or(-9_007_199_254_740_991)
                || n > s["maximum"].as_i64().unwrap_or(9_007_199_254_740_991)
            {
                return Ok(false);
            }
        }
        _ => {}
    }
    Ok(true)
}
/// Check every field and bound of a named, embedded M01 definition.
pub fn validate(v: &Value, definition: &str) -> Result<()> {
    validate_bundle(v, definition, bundle())
}
pub(crate) fn validate_bundle(v: &Value, definition: &str, definitions: &Value) -> Result<()> {
    canonical(v)?;
    let s = definitions["$defs"]
        .get(definition)
        .ok_or("unsupported_version")?;
    if let Some(expected) = s.pointer("/properties/schema/const")
        && let Some(actual) = v.get("schema")
        && actual != expected
    {
        return Err("unsupported_version");
    }
    if !valid(v, s, false, definitions)? || !valid(v, s, true, definitions)? {
        return Err("schema_invalid");
    }
    Ok(())
}
/// Immutable original bytes plus a validated shape. This is not an authority token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    definition: String,
    value: Value,
    bytes: Vec<u8>,
}
impl Record {
    /// Explicit opt-in storage of a validated native record. Original bytes and
    /// discriminator are preserved; `decode` remains strictly historical.
    pub fn from_native(record: crate::native::Record) -> Self {
        Self {
            definition: record.definition().into(),
            value: record.value().clone(),
            bytes: record.original_bytes().to_vec(),
        }
    }
    pub fn decode(raw: &[u8], definition: &str, is_committed: bool) -> Result<Self> {
        let value = if is_committed {
            committed(raw)?
        } else {
            parse(raw)?
        };
        validate(&value, definition)?;
        Ok(Self {
            definition: definition.into(),
            value,
            bytes: raw.to_vec(),
        })
    }
    pub fn from_value(value: Value, definition: &str) -> Result<Self> {
        let bytes = canonical(&value)?;
        Self::decode(&bytes, definition, true)
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn original_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn definition(&self) -> &str {
        &self.definition
    }
}
