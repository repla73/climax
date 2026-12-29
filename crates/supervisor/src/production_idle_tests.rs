//! Executable Tokio priority regression plus a source tie to the production
//! branch order. This is scheduling evidence, not installed latency evidence.
use std::time::Duration;

async fn ready_active_trace(maintenance_first: bool) -> (usize, usize) {
    let mut maintenance = tokio::time::interval(Duration::from_millis(100));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut maintenance_runs = 0;
    let mut active_runs = 0;
    // Active work is continuously ready and takes longer than its 5 ms period.
    // A finite iteration count bounds even the deliberately starved control.
    for _ in 0..40 {
        if maintenance_first {
            tokio::select! { biased;
                _ = maintenance.tick() => { maintenance_runs += 1; },
                _ = std::future::ready(()) => {
                    active_runs += 1;
                    tokio::time::sleep(Duration::from_millis(6)).await;
                },
            }
        } else {
            tokio::select! { biased;
                _ = std::future::ready(()) => {
                    active_runs += 1;
                    tokio::time::sleep(Duration::from_millis(6)).await;
                },
                _ = maintenance.tick() => { maintenance_runs += 1; },
            }
        }
        if maintenance_runs == 3 { break; }
    }
    (maintenance_runs, active_runs)
}

#[test]
fn due_maintenance_progresses_despite_continuously_ready_slow_active_work() {
    let production = include_str!("production.rs");
    let run = production.split("async fn run(online: bool)").nth(1).unwrap();
    assert!(run.find("_=maintenance.tick()=>").unwrap() < run.find("_=ticks.tick(),if s.active()=>").unwrap(),
        "the production biased select must prioritize due custody maintenance");
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let starved = ready_active_trace(false).await;
        assert_eq!(starved, (0, 40), "negative control must reproduce the old priority starvation");
        let fair = ready_active_trace(true).await;
        assert_eq!(fair.0, 3, "due custody maintenance must keep progressing while active work remains ready");
        assert!(fair.1 > 0, "active output/cleanup work must also progress");
    });
}
