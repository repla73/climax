//! Compatibility re-export of the shared exact material resolver.
//! Existing supervisor profile checks and physical ownership remain unchanged.
pub use climax_helper::execution_store::*;

#[cfg(test)]
mod reader_capability_tests {
    use serde_json::json;
    #[test]
    fn stable_material_reader_capability_cannot_downgrade_unknown_observations() {
        for schema in ["climax.execution-observation/2","climax.execution-observation/99",""] {
            let required=crate::model::event_capabilities(&json!({"kind":"native","identity":{"execution":{"schema":schema}}})).unwrap();
            assert!(required.iter().any(|s|s=="supervisor.material-identity/2"));
        }
        let old=crate::model::event_capabilities(&json!({"kind":"native","identity":{"execution":{"schema":"climax.execution-observation/1"}}})).unwrap();
        assert!(!old.iter().any(|s|s=="supervisor.material-identity/2"));
    }
}

#[cfg(all(test, feature = "m17-verity-qualification-fixture"))]
mod old_format_qualification {
    use climax_contracts::canonical::{canonical, hex};
    use serde_json::{Value, json};
    use std::path::Path;
    fn s(value: &Value) -> crate::Result<&str> {
        value.as_str().ok_or_else(|| "verity_schema".into())
    }
    use crate::{
        model::{SyntheticContext, key},
        storage::ReceiptStore,
        supervisor::Supervisor,
    };
    #[test]
    fn old_format_spent_history_replays_without_store_or_numeric_pid_cleanup() {
        let path = std::env::var_os("CLIMAX_VERITY_OLD_HISTORY")
            .expect("explicit disposable old-format fixture required");
        let input: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let context = SyntheticContext::decode(&canonical(&input["context"]).unwrap()).unwrap();
        assert!(context.value().get("execution_store").is_none());
        assert_eq!(input["plan"]["material_inputs"], json!([]));
        let root = Path::new(context.root()).join("receipts");
        let mut store = ReceiptStore::create(&root, context.clone()).unwrap();
        let t0_hex = hex(&canonical(&input["t0"]).unwrap());
        for action in ["prepare", "start"] {
            store.append(json!({"kind":"control","request":String::from_utf8(canonical(&input[action]).unwrap()).unwrap(),
                "t0_hex":t0_hex,"now_ms":input["now_ms"],"rejected":false})).unwrap();
        }
        // A recorded numeric PID may now identify an unrelated process. Recovery
        // never signals journal PIDs; only live owned pidfds are signal authority.
        let mut sentinel = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let k = key(
            &input["plan"]["owner"],
            s(&input["start"]["attempt_id"]).unwrap(),
        )
        .unwrap();
        store.append(json!({"kind":"native","key":k,"command_index":0,"identity":{
            "pid":sentinel.id(),"start_ticks":1,"boot_id":"old-format-test-boot","supervisor_pid":1}})).unwrap();
        let floor = store.floor();
        let consumption = store.state().attempt(&k).unwrap().consumption.clone();
        drop(store);
        let store = ReceiptStore::open(&root, context.clone(), &floor).unwrap();
        let mut supervisor = Supervisor::new(store, None).unwrap();
        assert!(supervisor.store().floor().sequence > floor.sequence);
        assert_eq!(
            supervisor.store().state().attempt(&k).unwrap().state,
            "unknown"
        );
        assert!(sentinel.try_wait().unwrap().is_none());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let replay = supervisor
                .handle(
                    context.peer(),
                    &t0_hex,
                    &canonical(&input["start"]).unwrap(),
                    &[],
                )
                .unwrap();
            assert!(replay["consumption"]["possible_start"].as_bool().unwrap());
        });
        assert_eq!(
            supervisor.store().state().attempt(&k).unwrap().consumption,
            consumption
        );
        assert!(sentinel.try_wait().unwrap().is_none());
        sentinel.kill().unwrap();
        sentinel.wait().unwrap();
    }
}
