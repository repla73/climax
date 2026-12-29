//! Pure inventory regressions. The fixture commitments come from the existing
//! Python execution-store material oracle. No store, process or admission opens.
use super::*;
fn fixtures() -> Vec<Value> {
    serde_json::from_str(include_str!("production_material_role_fixture.json")).unwrap()
}
#[test]
fn inventory_roles_preserve_same_bytes_distinct_roles_and_both_binding_versions() {
    for e in fixtures() {
        let before = e.clone();
        let result = inventory_materials(&e).unwrap();
        assert_eq!(result, json!([
            {"path":"/fixture-material/generations/fixture-generation/executable","sha256":"a".repeat(64),"role":"executable"},
            {"path":"/fixture-material/generations/fixture-generation/interpreter","sha256":"a".repeat(64),"role":"interpreter"}]));
        assert_eq!(e, before);
        assert!(!result.to_string().contains("physical"));
    }
}
#[test]
fn inventory_roles_reject_missing_ambiguous_and_wrong_source_matches() {
    for e in fixtures() {
        let mut missing=e.clone();missing["execution_store"]["generation"]["objects"].as_object_mut().unwrap().remove("executable");
        assert!(inventory_materials(&missing).is_err());
        let mut duplicate=e.clone();duplicate["executables"].as_array_mut().unwrap().push(e["executables"][0].clone());
        assert_eq!(inventory_materials(&duplicate).unwrap_err(),"inventory_material_ambiguous");
        for field in ["path","sha256"] {
            let mut wrong=e.clone();wrong["executables"][0][field]=json!(if field=="path" {"relative/executable".to_owned()} else {"b".repeat(64)});
            assert!(inventory_materials(&wrong).is_err());
        }
        // Identical source bytes do not fix the role; the exact commitment does.
        let mut cross_role=e.clone();cross_role["executables"][0]["material"]=e["executables"][1]["material"].clone();
        assert_eq!(inventory_materials(&cross_role).unwrap()[0]["role"], "interpreter");
    }
}
#[test]
fn inventory_roles_reject_unsupported_role_version_and_mutated_commitment() {
    for e in fixtures() {
        for role in [Value::Null,json!("EXECUTABLE"),json!("interpreter\n"),json!("script")] {
            let mut wrong=e.clone();wrong["execution_store"]["generation"]["objects"]["executable"]["role"]=role;
            assert!(inventory_materials(&wrong).is_err());
        }
        for reference in ["climax.execution-binding/9/0","climax.execution-binding/1/+0","climax.execution-binding/2/00"] {
            let mut wrong=e.clone();wrong["executables"][0]["material"]["ref"]=json!(reference);
            assert!(inventory_materials(&wrong).is_err());
        }
        for pointer in ["/execution_store/head_sha256","/execution_store/policy/filesystem_uuid","/execution_store/generation/candidate_sha256","/execution_store/physical/objects/executable","/executables/0/material/digest"] {
            let mut wrong=e.clone();*wrong.pointer_mut(pointer).unwrap()=json!("e".repeat(64));
            assert!(inventory_materials(&wrong).is_err(),"{pointer}");
        }
        let mut wrong=e.clone();wrong["execution_store"]["policy"]["schema"]=json!("climax.execution-store/99");
        assert!(inventory_materials(&wrong).is_err());
    }
}

#[test]
fn inventory_roles_preserve_legacy_enrolled_alias_without_inventing_a_role() {
    for mut e in fixtures() {
        e["executables"][0]["path"] = json!("/fixture-workspace/caller-selected-alias");
        let result = inventory_materials(&e).unwrap();
        assert_eq!(result[0]["path"], e["executables"][0]["path"]);
        assert_eq!(result[0]["role"], "executable");
        e["executables"][0]["material"]["digest"] = json!("0".repeat(64));
        assert!(inventory_materials(&e).is_err());
    }
}

#[test]
fn unselected_execution_keeps_empty_inventory_readable_without_material_authority() {
    let enrollment=json!({"executables":[],"execution_store":null});
    assert_eq!(inventory_materials(&enrollment).unwrap(),json!([]));
    assert!(inventory_materials(&json!({"execution_store":null})).is_err());
    let mut nonempty=fixtures().remove(0);nonempty["execution_store"]=Value::Null;
    assert!(inventory_materials(&nonempty).is_err());
}
