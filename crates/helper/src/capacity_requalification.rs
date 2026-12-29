//! Explicit root-custody requalification of an unchanged reservation contract.
//! A release update never edits the original policy or owner journal. The
//! stopped installer must supply reviewed source/measurement evidence covering
//! the complete immutable Book (all profiles and remaining obligations).
//! This is not a migration identity transition or a way to increase limits.
use super::*;

fn runtime_digest(runtime:&Value)->Result<String> {
    let mut projection=runtime.clone();
    projection.as_object_mut().ok_or("capacity_runtime_policy")?.remove("requalification");
    Ok(raw_digest(&canonical(&projection)?))
}
pub(super) fn verify(runtime:&Value,original:&Value,record:Option<&Value>)->Result<()> {
    if let Some(r)=record {
        keys(r,&["schema","book","original_qualification","runtime_sha256","coverage","qualification"])?;
        need(r["schema"]=="climax.completion-requalification/1"
            && r["coverage"]=="unchanged-reservation-contract/1"
            && r["book"]==runtime["book"] && r["original_qualification"]==*original
            && r["runtime_sha256"]==runtime_digest(runtime)?,
            "capacity_requalification_changed")?;
        let q=&r["qualification"];
        keys(q,&["source_sha256","release_sha256","measurement_sha256"])?;
        for field in ["source_sha256","release_sha256","measurement_sha256"] {digest(&q[field])?;}
        need(q["release_sha256"]==runtime["release"]["sha256"],"capacity_requalification_release")?;
    } else {
        need(runtime.get("requalification").is_none()
            && original["release_sha256"]==runtime["release"]["sha256"],
            "capacity_runtime_requalification_required")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capacity_upgrade_requires_exact_immutable_contract_and_current_runtime_attestation() {
        let original=json!({"source_sha256":"a".repeat(64),"release_sha256":"b".repeat(64),"measurement_sha256":"c".repeat(64)});
        let mut runtime=json!({"book":{"path":"/etc/climax/original-book.json","sha256":"d".repeat(64)},
            "release":{"sha256":"e".repeat(64)},"stores":{"broker":{"write_bytes":4096}}});
        assert!(verify(&runtime,&original,None).is_err());
        let record=json!({"schema":"climax.completion-requalification/1","book":runtime["book"],
            "original_qualification":original,"runtime_sha256":runtime_digest(&runtime).unwrap(),
            "coverage":"unchanged-reservation-contract/1",
            "qualification":{"source_sha256":"f".repeat(64),"release_sha256":runtime["release"]["sha256"],
                "measurement_sha256":"1".repeat(64)}});
        verify(&runtime,&original,Some(&record)).unwrap();
        runtime["requalification"]=json!({"path":"/etc/climax/upgrade.json","sha256":raw_digest(&canonical(&record).unwrap())});
        verify(&runtime,&original,Some(&record)).unwrap();
        for field in ["book","original_qualification","runtime_sha256","coverage","qualification"] {
            let mut changed=record.clone();changed[field]=Value::Null;
            assert!(verify(&runtime,&original,Some(&changed)).is_err(),"{field}");
        }
        for (field,value) in [("stores",json!({"broker":{"write_bytes":8192}})),
            ("release",json!({"sha256":"2".repeat(64)})),("book",json!({"path":"/etc/climax/replacement.json","sha256":"d".repeat(64)}))] {
            let mut changed=runtime.clone();changed[field]=value;
            assert!(verify(&changed,&original,Some(&record)).is_err(),"{field}");
        }
        let mut changed=record.clone();changed["qualification"]["release_sha256"]=original["release_sha256"].clone();
        assert!(verify(&runtime,&original,Some(&changed)).is_err());
        let mut initial=runtime.clone();initial["release"]["sha256"]=original["release_sha256"].clone();
        assert!(verify(&initial,&original,None).is_err(),"missing referenced proof is never optional");
        initial.as_object_mut().unwrap().remove("requalification");
        verify(&initial,&original,None).unwrap();
        assert_eq!(original["release_sha256"],"b".repeat(64));
    }
}
