use super::*;
use crate::control::{providers::*, service::*};
use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rsa::KeySize,
    signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair},
};
use std::sync::OnceLock;

#[test]
fn complete_frame_keeps_correlation_zeroing_and_fresh_clock_admission() {
    let mut f = Fixture::new();
    let before = f.c.floor();
    let mut bytes = canonical(&json!({"schema":"climax.control-service/1","correlation_id":"frame-one",
        "session":null,"body":{"command":"inspect","view":"installation","principal":null,"after":null}})).unwrap();
    let mut sampled = false;
    let response = dispatch_frame_with_clock(&mut f.c, &peer(), Lane::Local, &mut bytes, || {
        sampled = true;
        Err("protected_socket")
    }).unwrap();
    assert!(sampled);
    assert!(bytes.iter().all(|byte| *byte == 0));
    assert_eq!(climax_contracts::canonical::parse(&response).unwrap(), json!({"correlation_id":"frame-one","error":"protected_socket"}));
    assert_eq!(f.c.floor(), before, "failed fresh admission cannot dispatch a native mutation");
}
fn rsa() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
}
fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            s.push(A[((acc >> bits) & 63) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        s.push(A[(acc << (6 - bits)) as usize] as char)
    }
    s
}
fn jwt(header: Value, claims: Value) -> String {
    let message = format!(
        "{}.{}",
        b64(&canonical(&header).unwrap()),
        b64(&canonical(&claims).unwrap())
    );
    let mut signature = vec![0; rsa().public_modulus_len()];
    rsa()
        .sign(
            &RSA_PKCS1_SHA256,
            &aws_lc_rs::rand::SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .unwrap();
    format!("{message}.{}", b64(&signature))
}
fn rules() -> ProviderContext {
    ProviderContext {
        schema: "climax.provider-context/1".into(),
        adapter: "descope-resource/1".into(),
        client_claim: Some("azp".into()),
        required_claims: BTreeMap::from([("dct".into(), json!("tenant-a"))]),
        action_scopes: ACTIONS
            .iter()
            .map(|a| (a.to_string(), format!("climax:{a}")))
            .collect(),
    }
}
fn ctxt(r: &ProviderContext) -> LoginContext {
    LoginContext {
        audience: "https://resource.invalid".into(),
        resource: "https://resource.invalid".into(),
        client: "client-a".into(),
        frontend: "direct-a".into(),
        context_digest: r.digest().unwrap(),
    }
}
fn claims(subject: &str) -> Value {
    json!({"iss":"https://provider.invalid","sub":subject,"aud":"https://resource.invalid","azp":"client-a","dct":"tenant-a","iat":9,"nbf":9,"exp":500,"scope":ACTIONS.iter().map(|a|format!("climax:{a}")).collect::<Vec<_>>().join(" "),"email":"same@example.invalid","roles":["admin"]})
}
fn profile_real(id: &str, r: &ProviderContext) -> Value {
    let key: PublicKeyX509Der<'static> = rsa().public_key().as_der().unwrap();
    json!({"schema":"climax.provider-profile/1","id":id,"generation":"1","mechanism":if r.adapter.starts_with("cloudflare"){"access"}else{"oidc"},"token_type":r.adapter,"issuer":"https://provider.invalid","audiences":["https://resource.invalid"],"resources":["https://resource.invalid"],"clients":["client-a"],"required_context_digest":r.digest().unwrap(),"public_keys":[{"id":"key-1","algorithm":"RS256","encoding":"spki-der","key_hex":climax_contracts::canonical::hex(key.as_ref())}],"credential_ceiling":ACTIONS,"max_lifetime_ms":600000,"verification_expires_ms":900000,"frontend_ids":["direct-a"],"provenance":"policy_mutation"})
}
fn evidence_real(c: Value, r: &ProviderContext) -> Value {
    json!({"token":jwt(json!({"alg":"RS256","kid":"key-1","typ":"JWT"}),c),"rules":r})
}
pub(super) fn call(f: &mut Fixture, app: bool, session: Value, body: Value) -> Value {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            serve_one(
                &mut f.c,
                &mut server,
                if app {
                    Lane::Application {
                        uid: rustix::process::getuid().as_raw(),
                        application: "direct-a",
                    }
                } else {
                    Lane::Local
                },
                clock(),
            )
        });
        use std::io::{Read, Write};
        let b =
            canonical(&json!({"schema":"climax.control-service/1","session":session,"body":body}))
                .unwrap();
        client.write_all(&(b.len() as u32).to_be_bytes()).unwrap();
        client.write_all(&b).unwrap();
        let mut len = [0; 4];
        client.read_exact(&mut len).unwrap();
        let mut out = vec![0; u32::from_be_bytes(len) as usize];
        client.read_exact(&mut out).unwrap();
        worker.join().unwrap().unwrap();
        climax_contracts::canonical::parse(&out).unwrap()
    })
}
fn change(f: &mut Fixture, mutation: Value) -> Value {
    f.n += 1;
    let revision = f.revision();
    let id = format!("s4-{}", f.n);
    call(
        f,
        false,
        Value::Null,
        json!({"command":"manage","request_id":id,"expected_revision":revision,"mutation":mutation}),
    )
}
pub(super) fn install(f: &mut Fixture) -> ProviderContext {
    f.c.verifier = Box::new(ReleasedProviders);
    let r = rules();
    assert!(
        change(
            f,
            json!({"operation":"add_provider","profile":profile_real("descope",&r)})
        )
        .get("ok")
        .is_some()
    );
    assert!(
        change(
            f,
            json!({"operation":"application_generation","application":"direct-a","generation":1})
        )
        .get("ok")
        .is_some()
    );
    r
}
pub(super) fn link(f: &mut Fixture, r: &ProviderContext, principal: &str, sub: &str) -> Value {
    change(
        f,
        json!({"operation":"link_login","principal":principal,"profile":"descope","evidence":evidence_real(claims(sub),r),"context":ctxt(r),"replace":null,"owner_recovery_reason":"Explicit local owner association after account proof"}),
    )
}
pub(super) fn login(f: &mut Fixture, r: &ProviderContext, sub: &str, session: &str) -> Value {
    let revision = f.revision();
    let response = call(
        f,
        true,
        Value::Null,
        json!({"command":"exchange","profile":"descope","evidence":evidence_real(claims(sub),r),"context":ctxt(r),"request":{"request_id":format!("login-{session}"),"expected_revision":revision,"application":"direct-a","application_session":session,"session_generation":1,"frontend_expires_ms":400000}}),
    );
    assert!(response.get("ok").is_some(), "{response}");
    json!({"handle":response["ok"]["handle"],"application":"direct-a","application_session":session,"generation":1})
}
#[test]
fn released_provider_signature_context_and_credential_ceiling() {
    let r = rules();
    let p = profile_real("descope", &r);
    let c = ctxt(&r);
    let verify = |claims: Value| {
        ReleasedProviders.verify(
            &p,
            &canonical(&evidence_real(claims, &r)).unwrap(),
            &c,
            clock(),
        )
    };
    assert_eq!(
        verify(claims("alice")).unwrap().ceiling.len(),
        ACTIONS.len()
    );
    for (key, value) in [
        ("iss", json!("https://wrong.invalid")),
        ("aud", json!("wrong")),
        ("aud", json!(["https://resource.invalid", "other"])),
        ("resource", json!("wrong")),
        ("azp", json!("other")),
        ("client_id", json!("conflict")),
        ("dct", json!("other")),
        ("iat", json!(11)),
        ("exp", json!(10)),
        ("nbf", json!(11)),
        ("exp", json!(1000)),
        ("sub", json!("")),
        ("scope", json!("x x")),
    ] {
        let mut v = claims("alice");
        v[key] = value;
        assert!(verify(v).is_err(), "{key}");
    }
    let mut v = claims("alice");
    v["scope"] = json!("climax:identity.self");
    let limited = verify(v).unwrap();
    assert_eq!(limited.ceiling, BTreeSet::from(["identity.self".into()]));
    let mut e = evidence_real(claims("alice"), &r);
    e["rules"]["required_claims"]["dct"] = json!("other");
    assert!(
        ReleasedProviders
            .verify(&p, &canonical(&e).unwrap(), &c, clock())
            .is_err()
    );
    for h in [
        json!({"alg":"none","kid":"key-1"}),
        json!({"alg":"RS256","kid":"other"}),
        json!({"alg":"RS256","kid":"key-1","jku":"https://evil.invalid"}),
    ] {
        let e = json!({"token":jwt(h,claims("alice")),"rules":r});
        assert!(
            ReleasedProviders
                .verify(&p, &canonical(&e).unwrap(), &c, clock())
                .is_err()
        );
    }
    let mut e = evidence_real(claims("alice"), &r);
    let mut token = e["token"].as_str().unwrap().as_bytes().to_vec();
    let last = token.len() - 8;
    token[last] = if token[last] == b'A' { b'B' } else { b'A' };
    e["token"] = json!(String::from_utf8(token).unwrap());
    assert!(
        ReleasedProviders
            .verify(&p, &canonical(&e).unwrap(), &c, clock())
            .is_err()
    );
    let mut generic = p.clone();
    generic["token_type"] = json!("generic-oidc/1");
    assert_eq!(
        ReleasedProviders.validate_profile(&generic),
        Err("unsupported_verifier")
    );
}
#[test]
fn released_access_human_and_service_are_separate_pinned_lanes() {
    let mut r = rules();
    r.adapter = "cloudflare-access-human/1".into();
    r.client_claim = None;
    r.action_scopes.clear();
    r.required_claims.clear();
    let mut p = profile_real("access", &r);
    p["clients"] = json!(["https://resource.invalid"]);
    let mut context = ctxt(&r);
    context.client = context.audience.clone();
    let mut c = claims("7335d417-61da-459d-899c-0a01c76a2f94");
    c["type"] = json!("app");
    c["aud"] = json!(["https://resource.invalid"]);
    let check = |c: Value| {
        ReleasedProviders.verify(
            &p,
            &canonical(&evidence_real(c, &r)).unwrap(),
            &context,
            clock(),
        )
    };
    assert!(check(c.clone()).is_ok());
    let mut wrong = c.clone();
    wrong["type"] = json!("org");
    assert!(check(wrong).is_err());
    let mut service = c.clone();
    service["sub"] = json!("");
    service["common_name"] = json!("client.access");
    assert!(check(service.clone()).is_err());
    r.adapter = "cloudflare-access-service/1".into();
    p["token_type"] = json!(r.adapter);
    p["required_context_digest"] = json!(r.digest().unwrap());
    context.context_digest = r.digest().unwrap();
    let verified = ReleasedProviders
        .verify(
            &p,
            &canonical(&evidence_real(service, &r)).unwrap(),
            &context,
            clock(),
        )
        .unwrap();
    assert_eq!(verified.subject, "service:client.access");
    assert!(
        ReleasedProviders
            .verify(
                &p,
                &canonical(&evidence_real(c, &r)).unwrap(),
                &context,
                clock()
            )
            .is_err()
    );
}
#[test]
fn released_service_no_execution_sessions_links_revoke_and_restart() {
    let mut f = Fixture::new();
    let r = install(&mut f);
    let created = change(
        &mut f,
        json!({"operation":"create_principal","kind":"human","display_name":"Read only"}),
    );
    let user = created["ok"]["object_ids"][0].as_str().unwrap().to_owned();
    assert!(link(&mut f, &r, &user, "alice").get("ok").is_some());
    let created = change(
        &mut f,
        json!({"operation":"create_principal","kind":"human","display_name":"Different person, same email"}),
    );
    let other = created["ok"]["object_ids"][0].as_str().unwrap().to_owned();
    assert!(link(&mut f, &r, &other, "bob").get("ok").is_some());
    assert_eq!(
        link(&mut f, &r, &other, "alice")["error"],
        "account_conflict"
    );
    let session = login(&mut f, &r, "alice", "presentation-1");
    assert_eq!(session["handle"].as_str().unwrap().len(), 64);
    let inspect = json!({"command":"inspect","view":"self","principal":null});
    let self_view = call(&mut f, true, session.clone(), inspect.clone());
    assert_eq!(self_view["ok"]["execution"]["assigned"], false);
    assert_eq!(self_view["ok"]["actions"], json!([]));
    assert!(
        !self_view
            .to_string()
            .contains(session["handle"].as_str().unwrap())
    );
    assert_eq!(
        call(
            &mut f,
            true,
            session.clone(),
            json!({"command":"inspect","view":"principals","principal":null})
        )["error"],
        "permission_denied"
    );
    let mut forged = session.clone();
    forged["application_session"] = json!("other");
    assert_eq!(
        call(&mut f, true, forged, inspect.clone())["error"],
        "authentication"
    );
    assert_eq!(
        call(&mut f, true, Value::Null, inspect.clone())["error"],
        "authentication"
    );
    let revision = f.revision();
    assert_eq!(
        call(
            &mut f,
            true,
            session.clone(),
            json!({"command":"begin_setup","request_id":"remote-setup","expected_revision":revision})
        )["error"],
        "permission_denied"
    );
    let revision = f.revision();
    let request = json!({"command":"manage","request_id":"stable-user","expected_revision":revision,"mutation":{"operation":"create_principal","kind":"human","display_name":"Once"}});
    let first = call(&mut f, false, Value::Null, request.clone());
    assert!(first.get("ok").is_some());
    assert_eq!(call(&mut f, false, Value::Null, request.clone()), first);
    f = f.reopen();
    f.c.verifier = Box::new(ReleasedProviders);
    assert_eq!(call(&mut f, false, Value::Null, request), first);
    assert!(
        call(&mut f, true, session.clone(), inspect.clone())
            .get("ok")
            .is_some()
    );
    assert_eq!(
        call(&mut f, true, Value::Null, inspect.clone())["error"],
        "authentication"
    );
    assert!(
        change(
            &mut f,
            json!({"operation":"principal_lifecycle","principal":user,"status":"suspended"})
        )
        .get("ok")
        .is_some()
    );
    assert!(
        call(&mut f, true, session, inspect.clone())
            .get("error")
            .is_some()
    );
    assert!(
        change(
            &mut f,
            json!({"operation":"principal_lifecycle","principal":user,"status":"active"})
        )
        .get("ok")
        .is_some()
    );
    let session = login(&mut f, &r, "alice", "presentation-2");
    let revision = f.revision();
    assert!(
        call(
            &mut f,
            true,
            session.clone(),
            json!({"command":"logout","request_id":"logout","expected_revision":revision})
        )
        .get("ok")
        .is_some()
    );
    assert_eq!(
        call(&mut f, true, session, inspect.clone())["error"],
        "authentication"
    );
    let session = login(&mut f, &r, "bob", "presentation-3");
    assert!(
        change(
            &mut f,
            json!({"operation":"retire_provider","profile":"descope"})
        )
        .get("ok")
        .is_some()
    );
    assert_eq!(
        call(&mut f, true, session, inspect)["error"],
        "authentication"
    );
    let bytes = std::fs::read(f.root.join("db/coordinator.sqlite3")).unwrap();
    assert!(!bytes.windows(10).any(|w| w == b"eyJhbGciOi"));
}

#[test]
fn released_self_link_proves_both_accounts_confirms_once_and_reconciles_after_restart() {
    let mut f = Fixture::new();
    let r = install(&mut f);
    let owner = f.owner.clone();
    assert!(link(&mut f, &r, &owner, "old-account").get("ok").is_some());
    let session = login(&mut f, &r, "old-account", "owner-session");
    let prepared = call(
        &mut f,
        true,
        session.clone(),
        json!({"command":"prepare_link","profile":"descope","evidence":evidence_real(claims("new-account"),&r),"context":ctxt(&r)}),
    );
    assert!(prepared.get("ok").is_some());
    let revision = f.revision();
    let confirmation = json!({"command":"confirm_own_link","request_id":"link-confirm","expected_revision":revision,"transaction":prepared["ok"]["transaction"],"replace":null});
    let linked = call(&mut f, true, session.clone(), confirmation.clone());
    assert!(linked.get("ok").is_some(), "{linked}");
    assert_eq!(
        call(&mut f, true, session.clone(), confirmation.clone()),
        linked
    );
    let mut reuse = confirmation.clone();
    reuse["request_id"] = json!("second-use");
    reuse["expected_revision"] = json!(f.revision());
    assert_eq!(
        call(&mut f, true, session.clone(), reuse)["error"],
        "authentication"
    );
    f = f.reopen();
    f.c.verifier = Box::new(ReleasedProviders);
    assert_eq!(call(&mut f, true, session, confirmation), linked);
    let linked_session = login(&mut f, &r, "new-account", "new-session");
    assert!(
        call(
            &mut f,
            true,
            linked_session,
            json!({"command":"inspect","view":"self","principal":null})
        )
        .get("ok")
        .is_some()
    );
}

#[test]
fn released_management_pages_retained_records_without_disclosing_link_accounts() {
    let mut f = Fixture::new();
    let r = install(&mut f);
    let user = f.user("Linked");
    link(&mut f, &r, &user, "private-account");
    for n in 0..35 {
        f.user(&format!("Person {n}"));
    }
    let mut cursor = Value::Null;
    let mut ids = BTreeSet::new();
    loop {
        let result = call(
            &mut f,
            false,
            Value::Null,
            json!({"command":"inspect","view":"principals","principal":null,"after":cursor}),
        );
        let page = &result["ok"];
        assert!(page["items"].as_array().unwrap().len() <= 16);
        for item in page["items"].as_array().unwrap() {
            assert!(ids.insert(item["id"].as_str().unwrap().to_owned()));
        }
        cursor = page["next"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!(ids.len(), 37);
    let links = call(
        &mut f,
        false,
        Value::Null,
        json!({"command":"inspect","view":"links","principal":null}),
    );
    assert!(!links.to_string().contains("private-account"));
    assert!(!links.to_string().contains("key_hex"));
}

#[test]
fn local_protocol_clock_does_not_relax_external_credential_time() {
    let mut f = Fixture::new();
    let rules = install(&mut f);
    let t = Time { now_ms: 100_000, uncertainty_ms: 60_000 };
    let mut claims = claims("clock-user");
    // Valid at actual local time, but inside the configured UTC uncertainty.
    claims["iat"] = json!(90); claims["nbf"] = json!(90);
    let request = serde_json::from_value(json!({"schema":"climax.control-service/1","session":null,
        "body":{"command":"manage","request_id":"clock-link","expected_revision":f.revision(),
        "mutation":{"operation":"link_login","principal":f.owner,"profile":"descope",
        "evidence":evidence_real(claims,&rules),"context":ctxt(&rules),"replace":null,
        "owner_recovery_reason":"clock regression"}}})).unwrap();
    assert_eq!(f.c.dispatch(&peer(), Lane::Local, request, t), Err("expired"));
    let status = || serde_json::from_value(json!({"schema":"climax.control-service/1","session":null,"body":{"command":"status"}})).unwrap();
    assert!(f.c.dispatch(&peer(),Lane::Local,status(),t).is_ok());
    assert_eq!(f.c.dispatch(&peer(),Lane::Local,status(),Time { now_ms:99_999,..t }),Err("untrusted_time"));
    assert_eq!(f.c.dispatch(&peer(),Lane::Local,status(),Time { uncertainty_ms:60_001,..t }),Err("untrusted_time"));
}
