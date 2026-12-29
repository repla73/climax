use climax_contracts::canonical::{canonical, raw_digest};
use climax_macos::{
    ADMIN, APPLE_CONTAINER, HOST_USER, HOST_USER_INTEL, Installation, SERVICE_USER, helper_profile,
    policy, qualification, report, reserved,
};
use serde_json::{Value, json};

fn digest(label: &[u8]) -> String {
    raw_digest(label)
}

fn component(name: &str) -> Value {
    json!({
        "ref":name,
        "generation":"1",
        "build_digest":digest(format!("{name}-build").as_bytes()),
        "protocol":"climax.local/1",
        "store_uuid":format!("{name}-store"),
        "store_generation":"1"
    })
}

fn installation() -> Value {
    let policy = policy(HOST_USER).unwrap();
    let components = json!({
        "broker":component("broker"),
        "supervisor":component("supervisor"),
        "helper":null,
        "pi":null,
        "ingress":null,
        "legacy":null
    });
    json!({
        "schema":"climax.macos-installation/1",
        "policy":policy,
        "run_as":{"ref":"uid-501","generation":"1"},
        "components":components,
        "service":{
            "protocol":"climax.m11-xpc/1",
            "mode":"anonymous_xpc_task_fixture",
            "generation":"1",
            "binary_path":"/tmp/climax-m11/service",
            "binary_identity":{
                "device":1,
                "inode":2,
                "mode":33261,
                "sha256":digest(b"service")
            },
            "requirement_sha256":digest(b"requirement"),
            "cdhash":"00".repeat(20),
            "expected_uid":501,
            "expected_gid":20,
            "keychain":{
                "kind":"task_owned_private_keychain",
                "path":"/tmp/climax-m11/task.keychain-db",
                "device":1,
                "inode":3,
                "path_digest":digest(b"/tmp/climax-m11/task.keychain-db"),
                "item_label_digest":digest(b"label"),
                "generation":"1"
            }
        },
        "measured":{
            "target":{
                "os":"macos","version":"26.0","build":"test","arch":"arm64",
                "sdk":"26.0","swift":"test","clang":"test","rust":"test","codesign":"test"
            },
            "identity":{"uid":501,"gid":20,"groups":[20]}
        }
    })
}

#[test]
fn profile_ids_are_platform_distinct_and_fail_closed() {
    assert!(reserved(HOST_USER));
    assert!(reserved(HOST_USER_INTEL));
    assert!(reserved(SERVICE_USER));
    assert!(reserved(ADMIN));
    assert!(reserved(APPLE_CONTAINER));
    assert!(!reserved("climax-linux-host-user-v1"));
    assert!(policy("climax-linux-host-user-v1").is_err());
    assert!(helper_profile(HOST_USER).is_err());
    assert!(helper_profile(APPLE_CONTAINER).is_err());
    let native = policy(HOST_USER).unwrap();
    let container = policy(APPLE_CONTAINER).unwrap();
    assert_eq!(native["platform"], "native_macos");
    assert_eq!(native["isolation"]["apple_container_linux_vm"], false);
    assert_eq!(container["platform"], "apple_container_linux_vm");
    assert_eq!(container["isolation"]["native_macos"], false);
    assert_eq!(container["enabled"], false);
}

#[test]
fn unqualified_target_never_enables_native_execution() {
    let qualification = qualification().unwrap();
    assert_eq!(qualification["status"], "unqualified");
    let installation = Installation::decode(&installation()).unwrap();
    assert!(installation.preflight().is_err());
    let report = report().unwrap();
    assert_eq!(report["qualification"]["status"], "unqualified");
    assert!(
        report["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|profile| profile["supported_on_current_target"] == false)
    );
}

#[test]
fn installation_is_closed_and_committed_by_profile_digest() {
    let value = installation();
    let installation = Installation::decode(&value).unwrap();
    assert_eq!(
        installation.profile().unwrap()["policy_digest"],
        raw_digest(&canonical(&value).unwrap())
    );
    let mut policy_substitution = value.clone();
    policy_substitution["policy"]["backend"] = json!("climax-macos-other-backend-v1");
    assert!(Installation::decode(&policy_substitution).is_err());

    // Retained historical installations must remain structurally decodable even
    // when a once-valid installed fact changes. Every such fact is nevertheless
    // inside the canonical profile commitment, so a candidate cannot substitute
    // it without changing the plan/profile digest and failing binding/preflight.
    for (pointer, replacement) in [
        ("/run_as/ref", json!("uid-502")),
        (
            "/components/broker/build_digest",
            json!(digest(b"other-broker")),
        ),
        ("/components/supervisor/store_generation", json!("2")),
        (
            "/service/binary_identity/sha256",
            json!(digest(b"other-service")),
        ),
        (
            "/service/requirement_sha256",
            json!(digest(b"other-requirement")),
        ),
        ("/service/cdhash", json!("11".repeat(20))),
        (
            "/service/keychain/path_digest",
            json!(digest(b"other-keychain")),
        ),
        ("/measured/target/build", json!("substituted")),
        ("/measured/identity/uid", json!(502)),
    ] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        let changed = Installation::decode(&changed).unwrap();
        assert_ne!(
            changed.profile().unwrap()["policy_digest"],
            installation.profile().unwrap()["policy_digest"],
            "uncommitted {pointer}"
        );
    }
    let mut extra = value.clone();
    extra["extra"] = json!(true);
    assert!(Installation::decode(&extra).is_err());
}
