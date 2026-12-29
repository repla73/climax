//! Strict M01 lexical admission and canonical commitments. No authentication or effects.
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
pub type Result<T> = std::result::Result<T, &'static str>;
const MAX_BYTES: usize = 1_048_576;
/// Canonical field ceiling, also used by logical journal admission sizing.
pub const MAX_STRING: usize = 262_144;
const MAX_INTEGER: i64 = 9_007_199_254_740_991;
fn require(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn walk(v: &Value, depth: usize, nodes: &mut usize, limit: i64) -> Result<()> {
    *nodes += 1;
    require(depth <= 32 && *nodes <= 16_384, "bounds_exceeded")?;
    match v {
        Value::String(s) => require(s.len() <= MAX_STRING, "bounds_exceeded")?,
        Value::Array(a) => {
            require(a.len() <= 1024, "bounds_exceeded")?;
            for v in a {
                walk(v, depth + 1, nodes, limit)?;
            }
        }
        Value::Object(m) => {
            require(m.len() <= 128, "bounds_exceeded")?;
            for (k, v) in m {
                require(k.is_ascii(), "canonical_mismatch")?;
                walk(&Value::String(k.clone()), depth + 1, nodes, limit)?;
                walk(v, depth + 1, nodes, limit)?;
            }
        }
        Value::Number(n) => require(
            n.as_i64()
                .is_some_and(|i| (-limit..=limit).contains(&i)),
            "number_forbidden",
        )?,
        _ => {}
    }
    Ok(())
}
pub fn canonical(v: &Value) -> Result<Vec<u8>> {
    walk(v, 0, &mut 0, MAX_INTEGER)?;
    // serde_json's default BTreeMap orders ASCII keys lexically. No preserve_order feature.
    let raw = serde_json::to_vec(v).map_err(|_| "schema_invalid")?;
    require(raw.len() <= MAX_BYTES, "bounds_exceeded")?;
    Ok(raw)
}
struct Parser<'a> {
    s: &'a str,
    pos: usize,
    limit: i64,
}
impl Parser<'_> {
    fn byte(&self) -> Option<u8> {
        self.s.as_bytes().get(self.pos).copied()
    }
    fn ws(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }
    fn take(&mut self, b: u8) -> Result<()> {
        require(self.byte() == Some(b), "json_invalid")?;
        self.pos += 1;
        Ok(())
    }
    fn hex4(&mut self) -> Result<u32> {
        let mut n = 0;
        for _ in 0..4 {
            let b = self.byte().ok_or("json_invalid")?;
            let d = (b as char).to_digit(16).ok_or("json_invalid")?;
            n = n * 16 + d;
            self.pos += 1;
        }
        Ok(n)
    }
    fn string(&mut self) -> Result<String> {
        self.take(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.byte().ok_or("json_invalid")?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                0..=31 => return Err("json_invalid"),
                b'\\' => {
                    self.pos += 1;
                    let esc = self.byte().ok_or("json_invalid")?;
                    self.pos += 1;
                    let c = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\x08',
                        b'f' => '\x0c',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&cp) {
                                require(self.s[self.pos..].starts_with("\\u"), "unicode_invalid")?;
                                self.pos += 2;
                                let low = self.hex4()?;
                                require((0xdc00..=0xdfff).contains(&low), "unicode_invalid")?;
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                            }
                            char::from_u32(cp).ok_or("unicode_invalid")?
                        }
                        _ => return Err("json_invalid"),
                    };
                    out.push(c);
                }
                _ => {
                    let c = self.s[self.pos..].chars().next().ok_or("json_invalid")?;
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
            require(out.len() <= MAX_STRING, "bounds_exceeded")?;
        }
    }
    fn number(&mut self) -> Result<Value> {
        let start = self.pos;
        if self.byte() == Some(b'-') {
            self.pos += 1;
        }
        match self.byte() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.byte(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("json_invalid"),
        }
        require(
            !matches!(self.byte(), Some(b'.' | b'e' | b'E')),
            "number_forbidden",
        )?;
        let token = &self.s[start..self.pos];
        require(token != "-0", "number_forbidden")?;
        let number = token.parse::<i64>().map_err(|_| "number_forbidden")?;
        require(
            (-self.limit..=self.limit).contains(&number),
            "number_forbidden",
        )?;
        Ok(Value::from(number))
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        require(depth <= 32, "bounds_exceeded")?;
        self.ws();
        match self.byte() {
            Some(b'"') => self.string().map(Value::String),
            Some(b'{') => {
                self.pos += 1;
                self.ws();
                let mut m = Map::new();
                if self.byte() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::Object(m));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    self.take(b':')?;
                    let value = self.value(depth + 1)?;
                    require(!m.contains_key(&key), "duplicate_key")?;
                    m.insert(key, value);
                    require(m.len() <= 128, "bounds_exceeded")?;
                    self.ws();
                    if self.byte() == Some(b'}') {
                        self.pos += 1;
                        break;
                    }
                    self.take(b',')?;
                }
                Ok(Value::Object(m))
            }
            Some(b'[') => {
                self.pos += 1;
                self.ws();
                let mut a = Vec::new();
                if self.byte() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::Array(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    require(a.len() <= 1024, "bounds_exceeded")?;
                    self.ws();
                    if self.byte() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                    self.take(b',')?;
                }
                Ok(Value::Array(a))
            }
            _ => {
                for (token, v) in [
                    ("true", Value::Bool(true)),
                    ("false", Value::Bool(false)),
                    ("null", Value::Null),
                ] {
                    if self.s[self.pos..].starts_with(token) {
                        self.pos += token.len();
                        return Ok(v);
                    }
                }
                require(
                    !["NaN", "Infinity", "-Infinity"]
                        .iter()
                        .any(|s| self.s[self.pos..].starts_with(s)),
                    "number_forbidden",
                )?;
                self.number()
            }
        }
    }
}
pub fn parse(raw: &[u8]) -> Result<Value> {
    parse_bounded(raw, MAX_INTEGER)
}
/// External LocalAPI replies only. Never use this for CLImax messages or
/// evidence. Tailscale's numeric IDs can exceed the canonical integer range.
pub fn parse_localapi(raw: &[u8]) -> Result<Value> {
    parse_bounded(raw, i64::MAX)
}
fn parse_bounded(raw: &[u8], limit: i64) -> Result<Value> {
    require(raw.len() <= MAX_BYTES, "bounds_exceeded")?;
    let s = std::str::from_utf8(raw).map_err(|_| "unicode_invalid")?;
    let mut p = Parser { s, pos: 0, limit };
    let v = p.value(0)?;
    p.ws();
    require(p.pos == s.len(), "json_invalid")?;
    walk(&v, 0, &mut 0, limit)?;
    Ok(v)
}
pub fn committed(raw: &[u8]) -> Result<Value> {
    let v = parse(raw)?;
    require(canonical(&v)? == raw, "canonical_mismatch")?;
    Ok(v)
}
pub fn digest(domain: &str, v: &Value) -> Result<String> {
    require(
        crate::TARGET_DOMAINS.contains(&domain),
        "unsupported_version",
    )?;
    let mut hash = Sha256::new();
    hash.update(format!("Climax\0{domain}\0v1\0").as_bytes());
    hash.update(canonical(v)?);
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Lowercase, even-length M01 byte carrier. Never silently discard a trailing nibble.
pub fn unhex(s: &str) -> Result<Vec<u8>> {
    require(
        s.len() <= 262_144 && s.len().is_multiple_of(2),
        "schema_invalid",
    )?;
    require(
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "schema_invalid",
    )?;
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            u8::from_str_radix(std::str::from_utf8(c).map_err(|_| "schema_invalid")?, 16)
                .map_err(|_| "schema_invalid")
        })
        .collect()
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn raw_digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
