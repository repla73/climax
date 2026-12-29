use super::*;

fn plan(input: &Inputs) -> Record {
    rec_hex(input.request.value(), "plan_hex", "plan").unwrap()
}

#[test]
fn prestart_fence_is_authenticated_durable_and_never_a_helper_consumption() {
    let input = Inputs::new(false);
    let root = Root::new();
    let mut owner = Owner::create(&root.store(), &input.installation, KEY).unwrap();
    let initial = owner.floor();
    assert!(owner.status_prestart(&plan(&input), &input.t0, &[]).unwrap().is_none());
    assert_eq!(owner.floor(), initial);
    let reason = raw_digest(b"preparation failed before T1");
    let evidence = owner.fence_prestart(&plan(&input), &input.t0, &[], &reason, 1000).unwrap();
    assert_eq!(evidence["schema"], "climax.admin-prestart-evidence/1");
    assert_eq!(evidence["terminal"], false);
    assert!(evidence.get("consumption").is_none());
    assert!(evidence.get("receipt").is_none());
    assert!(owner.state.attempts.is_empty());
    assert_eq!(owner.state.prestarts.len(), 1);
    let fence = &evidence["fence"];
    assert_eq!(fence["no_consumption"], true);
    assert_eq!(fence["dispatch_fenced"], true);
    assert_eq!(fence["cleanup"], "proven");
    assert_eq!(fence["residue"], "none");
    assert_eq!(fence["request"]["reason_digest"], reason);
    let bytes = unhex(string(&evidence["fence_hex"]).unwrap()).unwrap();
    assert_eq!(bytes, canonical(fence).unwrap());
    let tag = unhex(string(&evidence["fence_tag_hex"]).unwrap()).unwrap();
    assert!(authentic(&tag, &mac(&KEY, b"climax.admin.helper-prestart/1\0", &bytes)));
    let mut changed = bytes.clone(); changed.push(b' ');
    assert!(!authentic(&tag, &mac(&KEY, b"climax.admin.helper-prestart/1\0", &changed)));
    let floor = owner.floor();
    drop(owner);
    let mut reopened = Owner::open(&root.store(), &input.installation, KEY, &floor).unwrap();
    // Lost fence acknowledgement, later cancellation or a changed diagnostic
    // cannot rewrite the original absence fact or its journal sequence.
    assert_eq!(reopened.fence_prestart(&plan(&input), &input.t0, &[],
        &raw_digest(b"cancel after lost reply"), 2000).unwrap(), evidence);
    assert_eq!(reopened.status_prestart(&plan(&input), &input.t0, &[]).unwrap(), Some(evidence));
    assert_eq!(reopened.floor(), floor);
}

#[test]
fn prestart_fence_blocks_late_or_new_attempt_dispatch_after_reopen() {
    let input = Inputs::new(true);
    let root = Root::new();
    let mut owner = Owner::create(&root.store(), &input.installation, KEY).unwrap();
    assert!(owner.check_preparation(&plan(&input), &input.t0).is_ok());
    owner.fence_prestart(&plan(&input), &input.t0, &[], &raw_digest(b"cancel"), 1000).unwrap();
    assert!(owner.check_preparation(&plan(&input), &input.t0).is_err());
    for kind in ["consume", "fence"] {
        assert!(owner.append(input.event(kind)).is_err());
    }
    let mut request = input.request.value().clone();
    let mut permit = rec_hex(&request, "permit_hex", "t1").unwrap().value().clone();
    permit["attempt_id"] = json!("after-prestart-fence");
    request["attempt_id"] = permit["attempt_id"].clone();
    request["permit_hex"] = json!(hex(&canonical(&permit).unwrap()));
    let request = Record::from_value(request, "helper-authorization").unwrap();
    let floor = owner.floor();
    drop(owner);
    let mut reopened = Owner::open(&root.store(), &input.installation, KEY, &floor).unwrap();
    assert!(reopened.check_preparation(&plan(&input), &input.t0).is_err());
    let mut event = input.event("consume");
    event["authorization_hex"] = json!(hex(request.original_bytes()));
    assert!(reopened.append(event).is_err());
    assert!(reopened.state.attempts.is_empty());
    assert_eq!(reopened.floor(), floor);
}

#[test]
fn prestart_fence_cannot_relabel_any_existing_physical_attempt_as_absent() {
    for kind in ["consume", "fence"] {
        let input = Inputs::new(true);
        let root = Root::new();
        let mut owner = Owner::create(&root.store(), &input.installation, KEY).unwrap();
        owner.append(input.event(kind)).unwrap();
        let floor = owner.floor();
        assert!(owner.fence_prestart(&plan(&input), &input.t0, &[],
            &raw_digest(b"not absence evidence"), 1000).is_err());
        assert_eq!(owner.floor(), floor);
        assert!(owner.state.prestarts.is_empty());
        // Missing prestart proof is not a no-consumption claim for this row.
        assert!(owner.status_prestart(&plan(&input), &input.t0, &[]).unwrap().is_none());
        assert_eq!(owner.floor(), floor);
    }
    let input = Inputs::new(true);
    let root = Root::new();
    let mut owner = Owner::create(&root.store(), &input.installation, KEY).unwrap();
    owner.append(input.event("consume")).unwrap();
    let token = input.token(&owner);
    owner.started(&token).unwrap();
    owner.command_exit(&token, 0, Exit::Nonzero, Some(23)).unwrap();
    owner.complete(&token, completed()).unwrap();
    assert!(owner.fence_prestart(&plan(&input), &input.t0, &[],
        &raw_digest(b"completed is not prestart"), 1000).is_err());
}

#[test]
fn prestart_fence_rejects_foreign_owner_t0_and_changed_plan_without_mutation() {
    let input = Inputs::new(true);
    let root = Root::new();
    let mut owner = Owner::create(&root.store(), &input.installation, KEY).unwrap();
    let before = owner.floor();
    let mut wrong = input.t0.value().clone();
    wrong["request_fingerprint"] = json!("a".repeat(64));
    let wrong = Record::from_value(wrong, "t0").unwrap();
    assert_eq!(
        owner
            .fence_prestart(&plan(&input), &wrong, &[], &raw_digest(b"bad t0"), 1000)
            .unwrap_err()
            .to_string(),
        "admin_binding"
    );
    let mut wrong = plan(&input).value().clone();
    wrong["components"]["helper"]["store_generation"] = json!("999999");
    let wrong = Record::from_value(wrong, "plan").unwrap();
    // Keep T0 bound to this schema-valid plan so rejection reaches the installed
    // helper's stable-owner pin, rather than the earlier plan/T0 digest guard.
    let mut matching_t0 = input.t0.value().clone();
    matching_t0["plan_digest"] = json!(n::digest_v2("plan", wrong.value()).unwrap());
    let matching_t0 = Record::from_value(matching_t0, "t0").unwrap();
    assert_eq!(
        owner
            .fence_prestart(
                &wrong,
                &matching_t0,
                &[],
                &raw_digest(b"foreign store"),
                1000
            )
            .unwrap_err()
            .to_string(),
        "admin_component_pin"
    );
    assert!(owner.fence_prestart(&plan(&input), &input.t0, &[], "not-a-digest", 1000).is_err());
    assert_eq!(owner.floor(), before);
}

#[test]
fn public_prestart_proof_commits_large_records_without_echo_or_frame_growth() {
    // At least as large as either accepted sealed request. The proof size must
    // not scale with plan/T0 length, even when the journal retains both in full.
    let large=vec![b'x';1_048_576];let small=b"different";
    let reason=json!(raw_digest(b"prepare failure"));
    let proof=prestart::request_commitment(&large,&large,&reason);
    let short=prestart::request_commitment(small,small,&reason);
    let encoded=canonical(&proof).unwrap();
    assert!(encoded.len()<512);assert_eq!(encoded.len(),canonical(&short).unwrap().len());
    assert_eq!(proof["plan_bytes_digest"],raw_digest(&large));
    assert_eq!(proof["t0_bytes_digest"],raw_digest(&large));
    assert_ne!(proof["plan_bytes_digest"],short["plan_bytes_digest"]);
    assert!(proof.get("plan_hex").is_none());assert!(proof.get("t0_hex").is_none());
}
