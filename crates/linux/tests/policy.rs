use climax_linux::{ADMIN, HOST_USER, Installation, OCI, WORKSPACE, helper_profile, policy};
use serde_json::json;
fn installed() -> Installation {
    Installation::capture(
        HOST_USER,
        json!({"ref":format!("uid-{}",rustix::process::geteuid().as_raw()),"generation":"1"}),
    )
    .unwrap()
}
#[test]
fn exact_policy_backend_tuple_and_identity_cannot_be_substituted() {
    let i = installed();
    i.preflight().unwrap();
    assert_eq!(Installation::decode(i.value()).unwrap(), i);
    for path in [
        vec!["policy", "backend"],
        vec!["policy", "generation"],
        vec!["policy", "mechanisms", "network"],
    ] {
        let mut v = i.value().clone();
        let mut at = &mut v;
        for k in path {
            at = &mut at[k];
        }
        *at = json!("substituted");
        assert!(Installation::decode(&v).is_err());
    }
    for path in [
        vec!["measured", "target", "kernel"],
        vec!["measured", "target", "arch"],
        vec!["measured", "target", "libc_sha256"],
        vec!["measured", "identity", "Groups"],
        vec!["measured", "identity", "Uid"],
        vec!["measured", "identity", "Gid"],
        vec!["measured", "identity", "CapEff"],
        vec!["measured", "identity", "Seccomp"],
        vec!["measured", "namespaces", "mnt"],
        vec!["run_as", "ref"],
    ] {
        let mut v = i.value().clone();
        let mut at = &mut v;
        for k in path {
            at = &mut at[k];
        }
        *at = json!("substituted");
        if let Ok(changed) = Installation::decode(&v) {
            assert!(changed.preflight().is_err());
            assert_ne!(changed.profile().unwrap(), i.profile().unwrap());
        }
    }
    let mut v = i.value().clone();
    v["extra"] = json!(true);
    assert!(Installation::decode(&v).is_err());
    assert!(policy("host-user").is_err());
    assert!(policy("climax-linux-host-user-v2").is_err());
}
#[test]
fn disabled_profiles_and_affected_crun_cannot_be_enabled_by_caller() {
    for name in [WORKSPACE, ADMIN, OCI] {
        let p = policy(name).unwrap();
        assert_eq!(p["enabled"], false);
        assert!(p["reason"].is_string());
        let mut v = installed().value().clone();
        v["policy"] = p;
        let i = Installation::decode(&v).unwrap();
        assert!(i.preflight().is_err());
        v["policy"]["enabled"] = json!(true);
        assert!(Installation::decode(&v).is_err());
        assert!(helper_profile(name).is_err());
    }
    let p = policy(OCI).unwrap();
    assert_eq!(p["q10"]["affected_release"], "1.29.1");
    assert_eq!(p["q10"]["shippable"], false);
    assert!(p["q10"]["artifact"].is_null());
    assert!(helper_profile(HOST_USER).is_err());
    assert!(helper_profile("legacy-m09-fixture").is_ok());
}

#[test]
fn historical_tuple_is_retained_but_never_inferred_from_current_labels() {
    let historical: serde_json::Value =
        serde_json::from_str(include_str!("../qualified-target.json")).unwrap();
    let i = installed();
    let tuples = climax_linux::qualified_targets();
    assert!(tuples.contains(&historical));
    assert!(tuples.contains(&i.value()["measured"]["target"]));
    for field in ["kernel", "distro_sha256", "libc_sha256", "libc", "arch"] {
        let mut v = i.value().clone();
        v["policy"]["target"][field] = json!("unqualified");
        v["measured"]["target"][field] = json!("unqualified");
        assert!(Installation::decode(&v).is_err());
    }
    let mut retained = i.value().clone();
    retained["policy"]["target"] = historical.clone();
    retained["measured"]["target"] = historical.clone();
    let retained = Installation::decode(&retained).unwrap();
    if i.value()["measured"]["target"] != historical {
        assert_eq!(
            retained.preflight().unwrap_err().to_string(),
            "linux_unqualified_target"
        );
    }
}
