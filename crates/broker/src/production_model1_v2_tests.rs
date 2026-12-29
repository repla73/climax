//! Author regressions; installed performance is qualified independently.
use super::*;

#[test]
fn protocol_selection_is_explicit_and_never_generic_fallback() {
    assert!(!selected(&json!({})).unwrap());
    assert!(selected(&json!({"idle_protocol": PROTOCOL})).unwrap());
    assert!(selected(&json!({"continuity_protocol":climax_host_channel::continuity::PROTOCOL})).unwrap());
    assert_eq!(selected(&json!({"continuity_protocol":"climax.online-idle/2"})).unwrap_err(), "unsupported_continuity_protocol");
    for value in [Value::Null, json!(true), json!(2), json!("climax.online-idle/1"), json!("climax.online-idle/3")] {
        assert_eq!(selected(&json!({"idle_protocol":value})).unwrap_err(), "unsupported_idle_protocol");
    }
}
#[test]
fn live_clock_survives_transport_closure_and_a_lower_disk_projection() {
    let clock = LiveClock::new();
    clock.enable(100);
    clock.observe(140).unwrap();
    let mut connection = Background::default();
    connection.close();
    // A reopened selection is not a new process and cannot reset this floor.
    clock.enable(110);
    assert_eq!(clock.floor(), 140);
    assert_eq!(clock.observe(120).unwrap_err(), "untrusted_time");
    clock.observe(140).unwrap();
    clock.observe(150).unwrap();
    assert_eq!(clock.floor(), 150);
}
#[test]
fn approved_idle_only_restart_uses_meaningful_durable_floor() {
    let old = LiveClock::new();old.enable(100);old.observe(140).unwrap();
    let restarted = LiveClock::new();restarted.enable(100);
    restarted.observe(120).unwrap();
    // Security-expiry crossing durability belongs to the canonical Authority
    // and full exposure exchanges; those tests use its real retained store.
    let crossed = LiveClock::new();crossed.enable(140);
    assert_eq!(crossed.observe(120).unwrap_err(), "untrusted_time");
}
#[test]
fn physical_reply_uses_prior_floor_not_a_later_response_timestamp() {
    let clock = LiveClock::new();clock.enable(100);clock.observe(140).unwrap();
    let caller_time = 140;
    let response = clock.physical_view(json!({"last_now_ms":100,"selected":{"update":{"mode":"online"}}}), 145).unwrap();
    assert_eq!(response["last_now_ms"], 140);
    assert!(caller_time >= response["last_now_ms"].as_u64().unwrap());
    assert_eq!(clock.floor(), 140, "a reader must not manufacture a later observed floor");
    assert_eq!(clock.physical_view(json!({"last_now_ms":100}), 139).unwrap_err(), "untrusted_time");
    assert_eq!(clock.physical_view(json!({"last_now_ms":146}), 145).unwrap_err(), "untrusted_time");
}
#[test]
fn unselected_v1_physical_view_and_offline_projection_remain_untouched() {
    let clock = LiveClock::new();
    let retained=json!({"last_now_ms":100,"offline":{"lease":{"existing":"opaque"}},"selected":{"update":{"mode":"bounded_offline"}}});
    assert_eq!(clock.physical_view(retained.clone(), 99).unwrap(), retained);
    assert_eq!(clock.floor(), 0);
    clock.observe(100).unwrap();clock.observe(90).unwrap();
}
#[tokio::test]
async fn continuous_read_connections_cannot_starve_the_second_pending_cancel() {
    let root=std::env::var_os("CLIMAX_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let path=root.join(format!("idle-v2-fairness-{}.sock",std::process::id()));
    let listener=tokio::net::UnixListener::bind(&path).unwrap();
    let client_path=path.clone();
    let clients=tokio::spawn(async move {
        let mut connected=Vec::new();
        for _ in 0..8 { connected.push(tokio::net::UnixStream::connect(&client_path).await.unwrap()); }
        connected
    });
    let mut cursor=0;
    let mut attempted=Vec::new();
    for _ in 0..2 {
        let mut pending=vec!["unreachable-first", "live-second"];
        crate::local::revocation_slice(&mut pending,&mut cursor,1);
        let owner=pending[0];
        let mut queued=None;
        let attempt=async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if owner=="unreachable-first" { Err("disconnected") } else { Ok("delivered") }
        };
        // Exercise the same scheduler used by production with real continuously
        // ready Unix accepts. Delivery is injected here; physical cancellation
        // and cleanup are separately qualified against installed owners.
        let result=tokio::time::timeout(std::time::Duration::from_secs(1),
            cancellation_slice(attempt,&mut queued,listener.accept())).await.unwrap();
        assert!(queued.take().unwrap().is_ok());
        attempted.push((owner,result.unwrap()));
    }
    assert_eq!(attempted,[("unreachable-first",Err("disconnected")),("live-second",Ok("delivered"))]);
    drop(clients.await.unwrap());drop(listener);fs::remove_file(path).unwrap();
}
#[tokio::test]
async fn queued_cancel_has_a_single_idle_budget_behind_stalled_revocation_and_retirement() {
    use tokio::time::{timeout, sleep};
    // Outstanding cancellation and many expired owners used to wait the
    // full three seconds and then up to 250 ms per physical reply.
    for already_accepted in [false,true] {
        let (mut send, client)=tokio::net::UnixStream::pair().unwrap();
        use tokio::io::AsyncWriteExt;
        send.write_all(b"original-control").await.unwrap();
        let mut queued=already_accepted.then_some(client);
        let (mut other, fresh)=tokio::net::UnixStream::pair().unwrap();
        other.write_all(b"original-control").await.unwrap();
        let mut attempts=0;
        timeout(Duration::from_millis(900),async {
            let result=cancellation_slice(std::future::pending::<()>(),&mut queued,async {fresh}).await;
            assert!(result.is_none());
            let result=maintenance_slice(async {
                for _ in 0..13 {
                    attempts+=1;
                    sleep(Duration::from_millis(125)).await;
                }
            }).await;
            assert!(result.is_none());
            let mut raw=[0;16];
            let mut accepted=queued.take().unwrap();
            use tokio::io::AsyncReadExt;
            accepted.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw,b"original-control");
        }).await.unwrap();
        assert!((1..=3).contains(&attempts));
    }
}

#[tokio::test]
async fn continuously_ready_diagnostics_cannot_starve_progress_or_expiry() {
    let progress=async {
        for _ in 0..32 {tokio::task::yield_now().await;}
        "completed"
    };
    tokio::pin!(progress);
    let expiry=tokio::time::sleep(std::time::Duration::from_millis(1));
    tokio::pin!(expiry);
    let mut completed=false;let mut expired=false;let mut diagnostics=0;
    tokio::time::timeout(std::time::Duration::from_secs(1),async {
        while !completed || !expired {
            tokio::select! { biased;
                _=&mut expiry,if !expired=>{expired=true;},
                event=progress_before_diagnostic(&mut progress,std::future::ready(())),if !completed=>{
                    match event {
                        Progress::Completed(result)=>{assert_eq!(result,"completed");completed=true;},
                        Progress::Diagnostic(())=>{diagnostics+=1;tokio::task::yield_now().await;},
                    }
                },
            }
        }
    }).await.unwrap();
    assert!(completed && expired && diagnostics>0);
}
#[tokio::test]
async fn idle_diagnostic_burst_yields_to_due_work_even_with_an_always_ready_pipe() {
    let mut budget=DiagnosticBudget::new();let mut diagnostics=0;let mut work=0;
    for _ in 0..3 {
        let due=tokio::time::sleep(std::time::Duration::from_millis(1));
        tokio::pin!(due);
        loop {
            tokio::select! { biased;
                _=std::future::ready(()),if budget.available()=>{budget.consume();diagnostics+=1;},
                _=&mut due=>{work+=1;budget.renew();break;},
            }
        }
    }
    assert_eq!((diagnostics,work),(6,3));
}
