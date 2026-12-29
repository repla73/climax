//! Non-default test-only observation. Never changes protocol results or authorization.
use std::{io::Read,os::fd::AsRawFd,process::Child,time::{Duration,Instant}};
const MAX:usize=4096;
const PREFIX:&str="climax workload launcher refused: ";
// Literal guards from capacity transport/pins, Book startup/recovery and retained usage.
// Unknown errors still fail closed; this list is never expanded at runtime.
const ALLOWED:&[&str]=&[
    "capacity_allocation_owner_changed",
    "capacity_extent_bounds",
    "capacity_extent_shrink_requires_transfer",
    "capacity_extent_transfer",
    "capacity_file_custody",
    "capacity_fixture_custody",
    "capacity_fixture_mode",
    "capacity_fixture_path",
    "capacity_inode_changed",
    "capacity_ledger_allocation",
    "capacity_ledger_bounds",
    "capacity_ledger_changed",
    "capacity_ledger_reconciliation_required",
    "capacity_ledger_sequence",
    "capacity_physical_allocation",
    "capacity_real_installer_required",

    "capacity_checkpoint_pool_format",
    "capacity_checkpoint_pool_qualification",
    "capacity_checkpoint_pool_required",
    "capacity_database_bound",
    "capacity_database_checkpoint_required",
    "capacity_database_credit_changed",
    "capacity_database_header",
    "capacity_database_identity",
    "capacity_database_model",
    "capacity_database_path",
    "capacity_database_store",
    "capacity_database_transfer_changed",
    "capacity_database_unqualified",
    "capacity_database_write_exceeded",
    "capacity_inode_settlement",
    "capacity_inode_settlement_bound",
    "capacity_inode_settlement_inventory",
    "capacity_legacy_database_qualification",
    "capacity_original_profile_changed",
    "capacity_write_inodes_exceeded",

    "capacity_action",
    "capacity_admin_root_required",
    "capacity_admission_busy",
    "capacity_allocation_incomplete",
    "capacity_allocation_owner",
    "capacity_allocation_state",
    "capacity_allocation_unit",
    "capacity_archive_sealing_transition",
    "capacity_arguments",
    "capacity_auxiliary_file_custody",
    "capacity_auxiliary_files",
    "capacity_auxiliary_mount",
    "capacity_auxiliary_owner",
    "capacity_auxiliary_parent_changed",
    "capacity_auxiliary_path",
    "capacity_bounds",
    "capacity_bounds_changed",
    "capacity_broker_admission_required",
    "capacity_broker_settlement_required",
    "capacity_charge",
    "capacity_commit_binding",
    "capacity_completion_exhausted",
    "capacity_completion_image_exhausted",
    "capacity_completion_inodes_exhausted",
    "capacity_completion_slots_exhausted",
    "capacity_credit_changed",
    "capacity_custody",
    "capacity_data_identity_changed",
    "capacity_data_transition",
    "capacity_database_bound_changed",
    "capacity_database_changed",
    "capacity_database_headroom",
    "capacity_database_limit",
    "capacity_descriptor",
    "capacity_directory_changed",
    "capacity_directory_custody",
    "capacity_directory_only_store",
    "capacity_extent_changed",
    "capacity_extent_missing",
    "capacity_extent_reconciliation_required",
    "capacity_files",
    "capacity_filesystem_uuid_length",
    "capacity_filesystem_uuid_unavailable",
    "capacity_floor_allocation_missing",
    "capacity_frame",
    "capacity_gate_changed",
    "capacity_gate_path",
    "capacity_generation",
    "capacity_grant_completion_minimum",
    "capacity_helper_exit",
    "capacity_image_credit_changed",
    "capacity_image_headroom",
    "capacity_image_qualification",
    "capacity_inode_consumption_required",
    "capacity_inode_credit_changed",
    "capacity_inode_generation",
    "capacity_inode_limit",
    "capacity_inode_missing",
    "capacity_inode_model",
    "capacity_inode_pool_metadata_bound",
    "capacity_inode_settlement_floor",
    "capacity_inode_settlement_required",
    "capacity_inode_settlement_unqualified",
    "capacity_inodes",
    "capacity_legacy_database_required",
    "capacity_limits_changed",
    "capacity_logical_credit_changed",
    "capacity_logical_limit",
    "capacity_maintenance_original",
    "capacity_migration_native_proof",
    "capacity_migration_original_usage_required",
    "capacity_migration_path_publication",
    "capacity_migration_usage_already_advanced",
    "capacity_migration_usage_changed",
    "capacity_migration_usage_mapping",
    "capacity_migration_usage_regressed",
    "capacity_migration_usage_required",
    "capacity_monitor_protection",
    "capacity_mount_changed",
    "capacity_mount_recovery_required",
    "capacity_multiple_native_transfers",
    "capacity_native_binding_changed",
    "capacity_native_directory_custody",
    "capacity_native_file_custody",
    "capacity_native_floor_changed",
    "capacity_native_floor_custody",
    "capacity_native_inventory_changed",
    "capacity_native_mediation_required",
    "capacity_native_nonroot_required",
    "capacity_native_owner",
    "capacity_native_reconciliation",
    "capacity_native_store_binding",
    "capacity_native_transition_required",
    "capacity_native_usage",
    "capacity_native_usage_changed",
    "capacity_native_usage_regressed",
    "capacity_native_usage_required",
    "capacity_no_pending_transfer",
    "capacity_not_admitted",
    "capacity_original_changed",
    "capacity_original_conflict",
    "capacity_original_migration_required",
    "capacity_original_owner",
    "capacity_original_preparation_recovery_required",
    "capacity_original_provisioning_required",
    "capacity_original_recovery_required",
    "capacity_original_transfer_required",
    "capacity_original_usage_initialization",
    "capacity_original_write_floor_required",
    "capacity_original_write_required",
    "capacity_overflow",
    "capacity_owner_limit",
    "capacity_part",
    "capacity_parts",
    "capacity_path",
    "capacity_platform_not_qualified",
    "capacity_policy",
    "capacity_prepare_uncertain",
    "capacity_private_socket",
    "capacity_profile",
    "capacity_profile_conflict",
    "capacity_profiles",
    "capacity_protected_bytes_unavailable",
    "capacity_protected_inodes_unavailable",
    "capacity_protected_margin",
    "capacity_publication_gap",
    "capacity_reconciliation_required",
    "capacity_recovery_binding",
    "capacity_recovery_original_only",
    "capacity_refused",
    "capacity_request",
    "capacity_response_binding",
    "capacity_retirement_binding",
    "capacity_retirement_incomplete",
    "capacity_retirement_recovery_required",
    "capacity_retirement_required",
    "capacity_retirement_state",
    "capacity_root_mediator_required",
    "capacity_root_qualification_required",
    "capacity_root_usage_initialization_required",
    "capacity_root_usage_required",
    "capacity_route",
    "capacity_runtime_assets",
    "capacity_runtime_book_changed",
    "capacity_runtime_code_changed",
    "capacity_runtime_dependencies",
    "capacity_runtime_dependency_changed",
    "capacity_runtime_file_bounds",
    "capacity_runtime_helper",
    "capacity_runtime_image",
    "capacity_runtime_inode_changed",
    "capacity_runtime_parent",
    "capacity_runtime_path",
    "capacity_runtime_peer",
    "capacity_runtime_peer_changed",
    "capacity_runtime_policy_changed",
    "capacity_runtime_policy_custody",
    "capacity_runtime_reader_required",
    "capacity_runtime_receipt",
    "capacity_runtime_selection",
    "capacity_runtime_store",
    "capacity_setuid_installation_required",
    "capacity_startup_binding",
    "capacity_state",
    "capacity_storage_transition",
    "capacity_store",
    "capacity_store_overlap",
    "capacity_stores",
    "capacity_transfer_changed",
    "capacity_unadmitted_transition",
    "capacity_unknown_extent",
    "capacity_unknown_inode",
    "capacity_unknown_ledger",
    "capacity_usage_already_bound",
    "capacity_usage_custody",
    "capacity_usage_floors",
    "capacity_usage_path",
    "capacity_usage_policy_changed",
    "capacity_usage_reconciliation_required",
    "capacity_usage_rollback",
    "capacity_usage_uninitialized",
    "capacity_write_exceeded_bound",
    "capacity_write_recovery_required",
    "legacy_admission_closed",
    "legacy_format_changed",
    "legacy_format_identity",
    "legacy_format_required",
    "legacy_generation",
    "legacy_image_required",
    "legacy_initial_floor",
    "legacy_initial_state",
    "legacy_inspection_custody",
    "legacy_measured_bounds",
    "legacy_measured_window_exceeded",
    "legacy_measurement_required",
    "legacy_mode",
    "legacy_operator_action_required",
    "legacy_qualification",
    "legacy_qualification_changed",
    "legacy_qualification_required",
    "legacy_reason",
    "legacy_recovery_only",
    "legacy_requalification_required",
    "legacy_unqualified",
];
fn classify(bytes:&[u8],eof:bool)->&'static str {
    if !eof || bytes.len()>MAX {return "unclassified";}
    ALLOWED.iter().copied().find(|code| {
        bytes.len()==PREFIX.len()+code.len()+1 && bytes.starts_with(PREFIX.as_bytes())
            && &bytes[PREFIX.len()..bytes.len()-1]==code.as_bytes() && bytes.last()==Some(&b'\n')
    }).unwrap_or("unclassified")
}
pub(super) fn grace(child:&mut Child) {
    let deadline=Instant::now()+Duration::from_millis(25);
    while child.try_wait().ok().flatten().is_none() && Instant::now()<deadline {
        std::thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())));
    }
}
#[derive(Debug)]
pub(super) struct Capture {pub code:&'static str,pub category:&'static str,pub errno:i32}
#[allow(unsafe_code)]
pub(super) fn capture_detail<R:Read+AsRawFd>(pipe:&mut R)->Capture {
    let fd=pipe.as_raw_fd();
    let flags=unsafe {libc::fcntl(fd,libc::F_GETFL)};
    if flags<0 || unsafe {libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0 {
        return Capture{code:"unclassified",category:"fd_error",errno:std::io::Error::last_os_error().raw_os_error().unwrap_or(0)};
    }
    let mut bytes=[0u8;MAX+1];let mut n=0;let mut eof=false;let mut errno=0;let mut read_error=false;
    for _ in 0..64 {
        match pipe.read(&mut bytes[n..]) {
            Ok(0)=>{eof=true;break},Ok(k)=>{n+=k;if n==bytes.len(){break}},
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
            Err(e)=>{errno=e.raw_os_error().unwrap_or(0);read_error=e.kind()!=std::io::ErrorKind::WouldBlock;break},
        }
    }
    let code=classify(&bytes[..n],eof);
    let category=if n>MAX {"overflow"}else if read_error {"read_error"}else if !eof {"not_eof"}else if n==0 {"empty"}
        else if std::str::from_utf8(&bytes[..n]).is_err() {"invalid_utf8"}
        else if bytes[..n].iter().filter(|b|**b==b'\n').count()>1 {"multiline"}
        else if bytes[n-1]!=b'\n' {"incomplete_line"}
        else if code!="unclassified" {"known"}else {"unrecognized"};
    Capture{code,category,errno}
}
#[cfg(test)]
fn capture<R:Read+AsRawFd>(pipe:&mut R)->&'static str {capture_detail(pipe).code}
pub(super) fn finish(child:&mut Child)->(Capture,bool,i32,i32) {
    use std::os::unix::process::ExitStatusExt;
    grace(child);
    let killed=child.try_wait().ok().flatten().is_none();
    if killed {let _=child.kill();}
    let status=super::bounded_exit(child,Duration::from_millis(50)).ok();
    let capture=child.stderr.as_mut().map(capture_detail).unwrap_or(Capture{code:"unclassified",category:"missing_pipe",errno:0});
    (capture,killed,status.and_then(|s|s.code()).unwrap_or(-1),status.and_then(|s|s.signal()).unwrap_or(0))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write,os::unix::net::UnixStream,process::{Command,Stdio}};
    #[test] fn exact_allowlist_only() {
        for code in ["legacy_operator_action_required","legacy_recovery_only","legacy_admission_closed"] {
            assert_eq!(classify(format!("{PREFIX}{code}\n").as_bytes(),true),code);
        }
        for code in ALLOWED {assert_eq!(classify(format!("{PREFIX}{code}\n").as_bytes(),true),*code);}
        for bad in [b"secret/path".as_slice(),b"climax workload launcher refused: /tmp/private\n",b"climax workload launcher refused: unknown\n",b"\xff",b"climax workload launcher refused: capacity_action\nextra\n",b"climax workload launcher refused: capacity_action"] {
            assert_eq!(classify(bad,true),"unclassified");
        }
        assert_eq!(classify(format!("{PREFIX}capacity_action\n").as_bytes(),false),"unclassified");
        assert_eq!(classify(&vec![b'x';MAX+1],true),"unclassified");
    }
    #[test] fn bounded_capture_rejects_overflow_and_open_pipe() {
        for (raw,category) in [(b"\xff".as_slice(),"invalid_utf8"),(b"one\ntwo\n".as_slice(),"multiline"),(b"unknown\n".as_slice(),"unrecognized"),(b"partial".as_slice(),"incomplete_line")] {
            let (mut reader,mut writer)=UnixStream::pair().unwrap();writer.write_all(raw).unwrap();drop(writer);
            assert_eq!(capture_detail(&mut reader).category,category);
        }
        let (mut reader,mut writer)=UnixStream::pair().unwrap();
        writer.write_all(&vec![b'x';MAX+1]).unwrap();drop(writer);
        assert_eq!(capture(&mut reader),"unclassified");
        let (mut reader,_writer)=UnixStream::pair().unwrap();let start=Instant::now();
        assert_eq!(capture(&mut reader),"unclassified");assert!(start.elapsed()<Duration::from_secs(1));
    }
    #[test] fn client_drop_closes_transport_and_reaps_child() {
        let (stream,mut peer)=UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let child=Command::new("/bin/sleep").arg("30").stderr(Stdio::piped()).spawn().unwrap();
        let pid=child.id();
        let client=super::super::Client{stream,child:Some(child),request:serde_json::json!({"action":"startup"}),
            ready:serde_json::Value::Null,phase:"response"};
        let start=Instant::now();drop(client);
        assert!(start.elapsed()<Duration::from_secs(1));assert_eq!(peer.read(&mut [0u8;1]).unwrap(),0);
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }
    #[test] fn exact_capture_and_bounded_child_teardown() {
        let (mut reader,mut writer)=UnixStream::pair().unwrap();
        writer.write_all(format!("{PREFIX}capacity_action\n").as_bytes()).unwrap();drop(writer);
        assert_eq!(capture(&mut reader),"capacity_action");
        let mut child=Command::new("/bin/sleep").arg("30").stderr(Stdio::piped()).spawn().unwrap();
        let start=Instant::now();grace(&mut child);child.kill().unwrap();child.wait().unwrap();
        assert_eq!(capture(child.stderr.as_mut().unwrap()),"unclassified");
        assert!(start.elapsed()<Duration::from_secs(1));assert!(child.try_wait().unwrap().is_some());
    }

    #[test] fn actual_ack_distinguishes_complete_exit_and_bad_frames() {
        use super::super::{Client,response,send};
        for (kind,exit) in [("complete",0),("complete",7),("bad",0),("eof",0)] {
            let (stream,mut peer)=UnixStream::pair().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let child=Command::new("/bin/sh").args(["-c",&format!("exit {exit}")]).stderr(Stdio::piped()).spawn().unwrap();
            let request=serde_json::json!({"action":"recover"});
            if kind!="eof" {let reply=response(&request,if kind=="bad" {"ready"}else{"complete"},serde_json::Value::Null).unwrap();send(&mut peer,&reply).unwrap();}
            drop(peer);
            let mut client=Client{stream,child:Some(child),request,ready:serde_json::Value::Null,phase:"ready"};
            let result=client.ack();
            assert_eq!(result.is_ok(),kind=="complete" && exit==0);
            assert_eq!(client.phase,match (kind,exit) {("complete",0)=>"complete",("complete",_)=>"child_exit",("bad",_)=>"frame_received",_=>"completion_ack"});
        }
    }
    #[test] fn delayed_emitter_and_open_pipe_remain_bounded() {
        let mut child=Command::new("/usr/bin/python3").args(["-I","-B","-c","import time,sys;time.sleep(1);sys.stderr.write('late')"]).stderr(Stdio::piped()).spawn().unwrap();
        let start=Instant::now();let (capture,killed,_,_)=finish(&mut child);
        assert!(killed);assert_eq!(capture.code,"unclassified");assert!(start.elapsed()<Duration::from_secs(1));
        let (mut reader,_writer)=UnixStream::pair().unwrap();
        assert_eq!(capture_detail(&mut reader).category,"not_eof");
    }
}
