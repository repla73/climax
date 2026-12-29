//! The unchanged v1 contract observes this read process, never enrollment/stores.
use climax_contracts::canonical::canonical;
use climax_ipc::{Result, need, read_regular};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn read(view: &str) -> Result<Value> {
    let bytes = read_regular(Path::new("/proc/sys/kernel/hostname"), 129)?;
    let hostname = std::str::from_utf8(&bytes)
        .map_err(|_| "native_source_unavailable")?
        .trim();
    project(
        view,
        hostname,
        std::process::id(),
        rustix::process::getuid().as_raw(),
    )
}

fn project(view: &str, hostname: &str, pid: u32, uid: u32) -> Result<Value> {
    need(
        !hostname.is_empty()
            && hostname.len() <= 128
            && hostname.as_bytes()[0].is_ascii_alphanumeric()
            && hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b))
            && pid > 0,
        "native_source_unavailable",
    )?;
    let result = match view {
        "health" => json!({"live":true,"ready":true,"readiness_scope":"native_control_reads",
            "degraded":false,"execution_readiness":"not_observed"}),
        "inventory" => json!({"coverage":"local_process_only",
            "processes":[{"component":"native_read","pid":pid,"uid":uid}],
            "runtime_profile_id":null,"fleet":"not_observed"}),
        "state" => {
            json!({"native_read":{"status":"serving","component":"native_read","pid":pid,"uid":uid},
            "operations":"not_observed","receipts":"not_observed","coordinator":"not_observed"})
        }
        _ => return Err("schema_invalid".into()),
    };
    let value = json!({"schema":"climax.control-read/1","authority":"read_projection_only","view":view,
        "partial":true,"identity":{"hostname":hostname,"project_id":null,"repository":null,
        "basis":"local_host_only","canonical_identity":"not_observed","host_ref":null,"host_generation":null},
        "components":[{"id":"native_read","required":true,"status":"ready","basis":"current_process"}],
        "result":result});
    need(canonical(&value)?.len() <= 16_384, "projection_limit")?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn real_process_views_for_schema_consumer() {
        for view in ["health", "inventory", "state"] {
            let value = read(view).unwrap();
            assert!(value["identity"]["host_ref"].is_null());
            assert!(value["identity"]["project_id"].is_null());
            if view == "inventory" {
                assert_eq!(value["result"]["processes"][0]["pid"], std::process::id());
            }
            println!(
                "CONTROL_READ={}",
                String::from_utf8(canonical(&value).unwrap()).unwrap()
            );
        }
    }
    #[test]
    fn observations_are_bounded_and_cannot_select_another_view() {
        for host in ["", "-bad", "two\nlines", &"a".repeat(129), "höst"] {
            assert!(project("health", host, 1, 0).is_err());
        }
        assert!(project("health", "host", 0, 0).is_err());
        assert!(project("execute", "host", 1, 0).is_err());
        for view in ["health", "inventory", "state"] {
            assert!(project(view, &"a".repeat(128), u32::MAX, u32::MAX).is_ok());
        }
    }
}
