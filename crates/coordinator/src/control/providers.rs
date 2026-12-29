//! Authority-owned, offline verification of pinned provider evidence. Context
//! rules are content-addressed by the selected S1 ProviderProfile: evidence may
//! carry their bytes, but cannot choose different rules or trust roots.
use super::*;
use aws_lc_rs::signature::{ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use climax_contracts::canonical::{parse, unhex};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderContext {
    pub schema: String,
    pub adapter: String,
    pub client_claim: Option<String>,
    pub required_claims: BTreeMap<String, Value>,
    /// A signed scope only narrows native actions; it never grants them.
    pub action_scopes: BTreeMap<String, String>,
}
impl ProviderContext {
    pub fn digest(&self) -> Result<String> {
        Ok(hash(&canonical(
            &serde_json::to_value(self).map_err(|_| "schema_invalid")?,
        )?))
    }
    fn validate(&self) -> Result<()> {
        require(
            self.schema == "climax.provider-context/1" && self.required_claims.len() <= 16,
            "authentication",
        )?;
        require(
            self.required_claims.iter().all(|(k, v)| {
                ![
                    "email", "name", "roles", "groups", "sub", "iss", "aud", "exp", "iat", "nbf",
                ]
                .contains(&k.as_str())
                    && !k.is_empty()
                    && k.len() <= 64
                    && (v.is_string() || v.is_boolean())
            }),
            "authentication",
        )?;
        require(
            self.action_scopes.iter().all(|(a, s)| {
                (ACTIONS.contains(&a.as_str()) || FILE_ACTIONS.contains(&a.as_str()))
                    && !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b":._-".contains(&c))
            }),
            "authentication",
        )?;
        match self.adapter.as_str() {
            "descope-resource/1" => require(
                matches!(self.client_claim.as_deref(), Some("azp" | "client_id"))
                    && self
                        .required_claims
                        .get("dct")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    && !self.action_scopes.is_empty(),
                "authentication",
            ),
            "cloudflare-access-human/1" | "cloudflare-access-service/1" => require(
                self.client_claim.is_none() && self.action_scopes.is_empty(),
                "authentication",
            ),
            // A reserved explicit shape, not an advertised arbitrary OIDC provider.
            _ => Err("unsupported_verifier"),
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEvidence {
    pub token: String,
    pub rules: ProviderContext,
}
/// Selected release adapters. No network discovery, token-selected key URL,
/// role/email mapping, provider management SDK, or retained bearer credentials.
pub struct ReleasedProviders;
impl ProviderVerifier for ReleasedProviders {
    fn validate_profile(&self, p: &Value) -> Result<()> {
        native(p, "provider-profile")?;
        let kind = string(&p["token_type"])?;
        require(
            match kind {
                "descope-resource/1" => p["mechanism"] == "oidc",
                "cloudflare-access-human/1" | "cloudflare-access-service/1" => {
                    p["mechanism"] == "access"
                }
                _ => false,
            },
            "unsupported_verifier",
        )?;
        require(
            string(&p["issuer"])?.starts_with("https://")
                && [
                    "audiences",
                    "resources",
                    "clients",
                    "frontend_ids",
                    "public_keys",
                ]
                .iter()
                .all(|k| p[k].as_array().is_some_and(|a| !a.is_empty())),
            "authentication",
        )?;
        let mut ids = BTreeSet::new();
        for k in p["public_keys"].as_array().ok_or("authentication")? {
            require(
                k["algorithm"] == "RS256"
                    && k["encoding"] == "spki-der"
                    && ids.insert(string(&k["id"])?),
                "authentication",
            )?;
            ParsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &unhex(string(&k["key_hex"])?)?)
                .map_err(|_| "authentication")?;
        }
        Ok(())
    }
    fn verify(
        &self,
        p: &Value,
        evidence: &[u8],
        context: &LoginContext,
        time: Time,
    ) -> Result<VerifiedLogin> {
        self.validate_profile(p)?;
        let e: ProviderEvidence =
            serde_json::from_value(parse(evidence)?).map_err(|_| "authentication")?;
        e.rules.validate()?;
        require(
            e.rules.adapter == p["token_type"]
                && e.rules.digest()? == p["required_context_digest"]
                && context.context_digest == p["required_context_digest"],
            "authentication",
        )?;
        require(e.token.len() <= 16377, "authentication")?;
        let parts: Vec<_> = e.token.split('.').collect();
        require(parts.len() == 3, "authentication")?;
        let header = parse(&base64url(parts[0])?)?;
        let claims = parse(&base64url(parts[1])?)?;
        require(
            header.is_object()
                && claims.is_object()
                && header["alg"] == "RS256"
                && ["jku", "jwk", "x5u", "crit", "b64"]
                    .iter()
                    .all(|k| header.get(k).is_none()),
            "authentication",
        )?;
        require(
            header
                .get("typ")
                .is_none_or(|v| v == "JWT" || v == "at+jwt"),
            "authentication",
        )?;
        let key = p["public_keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["id"] == header["kid"] && header["kid"].is_string())
            .ok_or("authentication")?;
        let key = ParsedPublicKey::new(
            &RSA_PKCS1_2048_8192_SHA256,
            &unhex(string(&key["key_hex"])?)?,
        )
        .map_err(|_| "authentication")?;
        key.verify_sig(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &base64url(parts[2])?,
        )
        .map_err(|_| "authentication")?;
        require(claims["iss"] == p["issuer"], "authentication")?;
        let audiences = match &claims["aud"] {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a
                .iter()
                .map(|v| v.as_str().ok_or("authentication"))
                .collect::<Result<Vec<_>>>()?,
            _ => return Err("authentication"),
        };
        // Exact one configured logical resource; unrelated audiences cannot be
        // smuggled through a contains() check into this release profile.
        require(
            audiences == vec![context.audience.as_str()]
                && contains(&p["audiences"], &context.audience)
                && contains(&p["resources"], &context.resource)
                && contains(&p["clients"], &context.client)
                && contains(&p["frontend_ids"], &context.frontend),
            "authentication",
        )?;
        require(
            e.rules
                .required_claims
                .iter()
                .all(|(k, v)| claims.get(k) == Some(v)),
            "authentication",
        )?;
        let millis = |k: &str| -> Result<u64> {
            claims[k]
                .as_u64()
                .and_then(|n| n.checked_mul(1000))
                .filter(|n| *n <= 9_007_199_254_740_991)
                .ok_or("authentication")
        };
        let issued = millis("iat")?;
        let expires = millis("exp")?;
        time.interval(issued, expires)?;
        if claims.get("nbf").is_some() {
            time.interval(millis("nbf")?, expires)?;
        }
        require(
            expires
                .checked_sub(issued)
                .is_some_and(|life| life > 0 && life <= p["max_lifetime_ms"].as_u64().unwrap_or(0))
                && expires <= number(&p["verification_expires_ms"])?,
            "authentication",
        )?;
        let mut ceiling: BTreeSet<String> = p["credential_ceiling"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| string(a).map(str::to_owned))
            .collect::<Result<_>>()?;
        let subject = match e.rules.adapter.as_str() {
            "descope-resource/1" => {
                require(
                    context.resource == context.audience
                        && claims
                            .get("resource")
                            .is_none_or(|v| v == &context.resource)
                        && claims
                            .get("azp")
                            .is_none_or(|azp| claims.get("client_id").is_none_or(|c| c == azp))
                        && claims[e.rules.client_claim.as_ref().unwrap()] == context.client,
                    "authentication",
                )?;
                let scopes = string(&claims["scope"])?.split(' ').collect::<Vec<_>>();
                require(
                    scopes.len() <= 32
                        && scopes.iter().all(|s| {
                            !s.is_empty()
                                && s.len() <= 128
                                && s.bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || b":._-".contains(&c))
                        })
                        && scopes.iter().collect::<BTreeSet<_>>().len() == scopes.len(),
                    "authentication",
                )?;
                ceiling.retain(|a| {
                    e.rules
                        .action_scopes
                        .get(a)
                        .is_some_and(|s| scopes.contains(&s.as_str()))
                });
                string(&claims["sub"])?.to_owned()
            }
            "cloudflare-access-human/1" => {
                require(
                    claims["type"] == "app"
                        && claims.get("common_name").is_none()
                        && context.client == context.audience
                        && context.resource == context.audience,
                    "authentication",
                )?;
                let sub = string(&claims["sub"])?;
                require(
                    sub.len() == 36
                        && sub.bytes().enumerate().all(|(i, b)| {
                            if [8, 13, 18, 23].contains(&i) {
                                b == b'-'
                            } else {
                                b.is_ascii_hexdigit()
                            }
                        }),
                    "authentication",
                )?;
                sub.to_owned()
            }
            "cloudflare-access-service/1" => {
                require(
                    claims["type"] == "app"
                        && claims["sub"] == ""
                        && context.client == context.audience
                        && context.resource == context.audience,
                    "authentication",
                )?;
                let name = string(&claims["common_name"])?;
                require(!name.is_empty(), "authentication")?;
                format!("service:{name}")
            }
            _ => return Err("unsupported_verifier"),
        };
        scalar(&subject, "id")?;
        Ok(VerifiedLogin {
            issuer: string(&p["issuer"])?.into(),
            subject,
            token_type: e.rules.adapter,
            context: context.clone(),
            issued_ms: issued,
            expires_ms: expires,
            ceiling,
        })
    }
}
// Strict unpadded base64url, with canonical trailing bits. No forgiving decoder.
fn base64url(s: &str) -> Result<Vec<u8>> {
    require(
        !s.is_empty() && s.len() <= 22000 && s.len() % 4 != 1,
        "authentication",
    )?;
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let n = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err("authentication"),
        };
        acc = (acc << 6) | u32::from(n);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    require(acc == 0, "authentication")?;
    Ok(out)
}
