//! Explicit dual-version dispatch for qualified runtime consumers only.
//! Historical `schema::Record::decode` and schema/hash APIs remain unchanged.
use crate::{Result, canonical, native, schema};
use serde_json::Value;
pub fn is_native(value: &Value) -> bool {
    value["principal"]["schema"] == "climax.native-subject/1"
        || value["actor"]["subject"]["schema"] == "climax.native-subject/1"
        || value.get("schema").is_some_and(|s| {
            native::bundle()["$defs"]
                .as_object()
                .unwrap()
                .values()
                .any(|d| {
                    native::has_version(d, s)
                        && !schema::bundle()["$defs"]
                            .as_object()
                            .unwrap()
                            .values()
                            .any(|v| v.pointer("/properties/schema/const") == Some(s))
                })
        })
}
pub fn validate(value: &Value, def: &str) -> Result<()> {
    if is_native(value) {
        native::validate(value, def)
    } else {
        schema::validate(value, def)
    }
}
pub fn decode(raw: &[u8], def: &str, committed: bool) -> Result<schema::Record> {
    let value = if committed {
        canonical::committed(raw)?
    } else {
        canonical::parse(raw)?
    };
    if is_native(&value) {
        Ok(schema::Record::from_native(native::Record::decode(
            raw, def, committed,
        )?))
    } else {
        schema::Record::decode(raw, def, committed)
    }
}
pub fn record(value: Value, def: &str) -> Result<schema::Record> {
    if is_native(&value) {
        Ok(schema::Record::from_native(native::Record::from_value(
            value, def,
        )?))
    } else {
        schema::Record::from_value(value, def)
    }
}
pub fn digest(domain: &str, value: &Value) -> Result<String> {
    if is_native(value) && !["invocation", "output"].contains(&domain) {
        native::digest_v2(domain, value)
    } else {
        canonical::digest(domain, value)
    }
}
