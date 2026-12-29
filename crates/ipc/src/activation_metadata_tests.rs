//! Disposable real-file tests of metadata boundaries, not installed admission
//! or measured host performance. Native execution is required to qualify them.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn fixture() -> fixture::ActivationFixture {
    fixture::ActivationFixture::new("authority",json!({"owner":"test"}),json!({"sequence":0,"digest":"0".repeat(64)}),
        &["control-authority/2","configuration/2"],&["control-authority/2","configuration/2"],&["authority-recovery/1"])
}
fn open(f:&fixture::ActivationFixture) -> WriterAdmission {
    WriterAdmission::open(&f.path,"authority",&json!({"owner":"test"})).unwrap()
}
fn clear() -> MetadataWork {
    CHECKED_PATHS.with(|paths|paths.borrow_mut().clear());
    METADATA_WORK.with(|work|std::mem::take(&mut *work.borrow_mut()))
}
fn current_file(gate:&WriterAdmission,name:&str) -> usize {
    let root=Path::new(gate.value["release_store"].as_str().unwrap()).join(gate.value["current"].as_str().unwrap());
    gate.pins.iter().position(|pin|pin.path==root.join(name)).unwrap()
}
fn old_inventory_check(gate:&WriterAdmission) -> Result<()> {
    gate.check_running_image()?;
    for pin in &gate.ancestors { WriterAdmission::check_ancestor(pin)?; }
    for pin in &gate.pins { unchanged(pin)?; }
    Ok(())
}
fn reindex(gate:&mut WriterAdmission) {
    gate.inventory=ReleaseInventory::new(&gate.pins,&gate.ancestors,
        Path::new(gate.value["release_store"].as_str().unwrap()),gate.value["retained"].as_array().unwrap()).unwrap();
}

#[test]
fn metadata_stamps_match_std_fields_and_relative_terminal_symlinks_are_not_followed() {
    let f=fixture();let gate=open(&f);let batch=MetadataBatch::open(&gate,0..gate.pins.len(),true).unwrap();
    for (index,pin) in gate.pins.iter().enumerate() {
        if let Some(relative)=&gate.inventory.pins[index] {
            let actual=rustix::fs::statat(batch.roots[relative.root].as_ref().unwrap(),relative.path.as_c_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
            assert_eq!(relative_stamp(&actual),stamp(&fs::symlink_metadata(&pin.path).unwrap()));
            batch.check(index).unwrap();
        }
    }
    batch.finish().unwrap();
    let index=current_file(&gate,"fixture.txt");let path=&gate.pins[index].path;
    let saved=path.with_extension("saved");fs::rename(path,&saved).unwrap();
    std::os::unix::fs::symlink(&saved,path).unwrap();
    let batch=MetadataBatch::open(&gate,index..index+1,false).unwrap();
    assert_eq!(batch.check(index).unwrap_err(),"activation_changed");
}

#[test]
fn immutable_pin_dedup_preserves_selection_order_and_every_watch_name() {
    let f=fixture();let gate=open(&f);
    assert_eq!(gate.selection_pins,3);
    assert_eq!(gate.pins[..3].iter().map(|p|p.path.clone()).collect::<Vec<_>>(),vec![
        f.path.clone(),f.root.join("lifecycle/floor.json"),f.root.join("installation.json")]);
    let unique=gate.pins.iter().map(|pin|pin.path.clone()).collect::<BTreeSet<_>>();
    assert_eq!(unique.len(),gate.pins.len());
    let watched=gate.watch_paths().into_iter().collect::<BTreeSet<_>>();
    assert!(unique.is_subset(&watched));assert!(watched.contains(&gate.lock.path));
    for id in gate.value["retained"].as_array().unwrap() {
        let root=f.root.join("releases").join(id.as_str().unwrap());
        for name in ["manifest.json","compatibility.json","runtime-closure.json","fixture.txt"] {
            assert!(watched.contains(&root.join(name)),"missing {name}");
        }
    }
}

#[test]
fn every_full_admission_compares_all_files_with_bounded_short_lived_roots() {
    let f=fixture();let gate=open(&f);clear();gate.check().unwrap();let work=clear();
    let relative=gate.inventory.pins.iter().filter(|pin|pin.is_some()).count() as u64;
    assert_eq!(work.relative_pins,relative);
    assert!(work.absolute_pins>=gate.pins.len() as u64-relative);
    assert_eq!(work.ancestor_checks,2*gate.ancestors.len() as u64);
    assert_eq!(work.root_opens,gate.value["retained"].as_array().unwrap().len() as u64);
    assert_eq!(work.root_fstats,2*work.root_opens);
    assert!(work.root_opens<=256);
    // There is no cached positive: every subsequent admission repeats all
    // fresh file stamps and reopens the roots under new named-ancestry checks.
    gate.check().unwrap();let again=clear();
    assert_eq!(again.relative_pins,relative);assert_eq!(again.root_opens,work.root_opens);
}

#[test]
fn each_relative_file_stamp_still_rejects_mutation_without_waiting_for_a_sweep() {
    for case in 0..6 {
        let f=fixture();let gate=open(&f);let index=current_file(&gate,"fixture.txt");
        let path=&gate.pins[index].path;let raw=fs::read(path).unwrap();
        let before=fs::symlink_metadata(path).unwrap();
        let batch=MetadataBatch::open(&gate,index..index+1,false).unwrap();
        match case {
            0=>{fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
                fs::write(path,b"different size").unwrap();},
            1=>{let replacement=path.with_extension("replacement");fs::write(&replacement,&raw).unwrap();
                fs::set_permissions(&replacement,fs::Permissions::from_mode(before.mode()&0o777)).unwrap();
                fs::rename(replacement,path).unwrap();},
            2=>fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap(),
            3=>fs::hard_link(path,path.with_extension("link")).unwrap(),
            4=>{fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
                fs::write(path,&raw).unwrap();
                File::options().write(true).open(path).unwrap().set_times(
                    fs::FileTimes::new().set_modified(before.modified().unwrap())).unwrap();
                fs::set_permissions(path,fs::Permissions::from_mode(before.mode()&0o777)).unwrap();},
            _=>fs::remove_file(path).unwrap(),
        }
        assert!(batch.check(index).is_err(),"case {case}");
        assert!(gate.require_dispatch("configuration/2").is_err(),"case {case}");
    }
}

#[test]
fn opened_old_root_and_intermediate_directory_cannot_hide_replaced_names() {
    for level in 0..3 {
        let f=fixture();let gate=open(&f);let index=current_file(&gate,"bin/climax-authority");
        let release=gate.pins[index].path.parent().unwrap().parent().unwrap().to_path_buf();
        let changed=match level {0=>release,1=>gate.pins[index].path.parent().unwrap().to_path_buf(),_=>f.root.join("releases")};
        let moved=changed.with_extension("saved");
        let batch=MetadataBatch::open(&gate,index..index+1,false).unwrap();
        fs::rename(&changed,&moved).unwrap();std::os::unix::fs::symlink(&moved,&changed).unwrap();
        // The original file inode is still reachable through the held root or
        // intermediate symlink. A file-only dirfd check would wrongly pass.
        batch.check(index).unwrap();
        assert_eq!(batch.finish().unwrap_err(),"activation_custody_changed","level {level}");
        assert!(MetadataBatch::open(&gate,index..index+1,false).is_err());
        assert!(gate.check().is_err());
    }
}

#[test]
fn directory_mode_changes_are_rejected_at_the_final_batch_boundary() {
    let f=fixture();let gate=open(&f);let index=current_file(&gate,"fixture.txt");
    let directory=gate.pins[index].path.parent().unwrap();
    let batch=MetadataBatch::open(&gate,index..index+1,false).unwrap();batch.check(index).unwrap();
    fs::set_permissions(directory,fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(batch.finish().unwrap_err(),"activation_custody_changed");
}

#[test]
fn root_fd_scope_uses_only_touched_releases_and_is_close_on_exec() {
    let f=fixture();let gate=open(&f);let index=current_file(&gate,"fixture.txt");
    let batch=MetadataBatch::open(&gate,index..index+1,false).unwrap();
    assert_eq!(batch.roots.iter().filter(|root|root.is_some()).count(),1);
    for root in batch.roots.iter().flatten() {
        assert!(rustix::io::fcntl_getfd(root).unwrap().contains(rustix::io::FdFlags::CLOEXEC));
    }
    batch.check(index).unwrap();batch.finish().unwrap();
    // Count only this fixture's directory FDs, not unrelated concurrent tests.
    let roots=gate.inventory.roots.iter().map(|i|gate.ancestors[*i].path.clone()).collect::<BTreeSet<_>>();
    let held=fs::read_dir("/proc/self/fd").unwrap().filter_map(|entry|
        entry.ok().and_then(|e|fs::read_link(e.path()).ok())).filter(|path|roots.contains(path)).count();
    assert_eq!(held,0,"no root FD survives the synchronous batch");
}

#[test]
fn root_fds_close_after_file_failure_and_final_ancestry_failure() {
    for final_boundary in [false,true] {
        let f=fixture();let gate=open(&f);let index=current_file(&gate,"fixture.txt");
        let result=(|| -> Result<()> {
            let batch=MetadataBatch::open(&gate,index..index+1,false)?;
            if final_boundary {
                batch.check(index)?;
                fs::set_permissions(gate.pins[index].path.parent().unwrap(),fs::Permissions::from_mode(0o750)).unwrap();
                batch.finish()
            } else {
                fs::set_permissions(&gate.pins[index].path,fs::Permissions::from_mode(0o600)).unwrap();
                batch.check(index)?;
                batch.finish()
            }
        })();
        assert!(result.is_err());
        let roots=gate.inventory.roots.iter().map(|i|gate.ancestors[*i].path.clone()).collect::<BTreeSet<_>>();
        let held=fs::read_dir("/proc/self/fd").unwrap().filter_map(|entry|
            entry.ok().and_then(|e|fs::read_link(e.path()).ok())).filter(|path|roots.contains(path)).count();
        assert_eq!(held,0,"no directory FD after failed boundary");
    }
}

#[test]
fn outside_inventory_pins_remain_absolute_and_fresh() {
    let f=fixture();let mut gate=open(&f);let path=f.root.join("outside-release");
    fs::write(&path,b"private mutable input").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
    gate.pins.push(Pin{path:path.clone(),metadata:stamp(&fs::symlink_metadata(&path).unwrap())});
    let index=gate.pins.len()-1;reindex(&mut gate);
    assert!(gate.inventory.pins[index].is_none());
    clear();let batch=MetadataBatch::open(&gate,index..index+1,false).unwrap();batch.check(index).unwrap();batch.finish().unwrap();
    let work=clear();assert_eq!(work.absolute_pins,1);assert_eq!(work.relative_pins,0);assert_eq!(work.root_opens,0);
    fs::write(&path,b"changed").unwrap();assert_eq!(gate.check().unwrap_err(),"activation_changed");
}

#[test]
fn background_cursors_cover_every_release_file_for_both_native_slice_counts() {
    for slices in [10,50] {
        let f=fixture();let gate=open(&f);let mut cursor=0;clear();let mut turns=0;
        loop {
            gate.check_background(&mut cursor,slices).unwrap();turns+=1;
            if cursor==0 { break; }assert!(turns<slices);
        }
        let checked=CHECKED_PATHS.with(|paths|paths.borrow().clone());
        for (index,pin) in gate.pins.iter().enumerate() {
            if gate.inventory.pins[index].is_some() {
                assert_eq!(checked.iter().filter(|path|*path==&pin.path).count(),1);
            }
        }
        assert!(turns<=slices);
        let index=current_file(&gate,"fixture.txt");
        fs::set_permissions(&gate.pins[index].path,fs::Permissions::from_mode(0o600)).unwrap();
        // Request admission sees the change even before its background slice.
        assert_eq!(gate.require_dispatch("configuration/2").unwrap_err(),"activation_changed");
    }
}

#[test]
fn metadata_cost_counter_fixture_covers_one_and_two_releases_without_dropping_files() {
    for releases in [1,2] {
        let mut f=fixture();
        if releases==1 {
            f.value["fallback"]=Value::Null;f.value["retained"]=json!([f.value["current"]]);
            f.value["qualification"]["record"]["fallback"]=Value::Null;
            f.value["qualification"]["sha256"]=json!(raw_digest(&canonical(&f.value["qualification"]["record"]).unwrap()));
            f.publish();
        }
        let mut gate=open(&f);
        // Explicit synthetic admitted-pin workload, not a modified release
        // manifest accepted by production: exercise real repeated metadata IO.
        for id in gate.value["retained"].as_array().unwrap() {
            let root=f.root.join("releases").join(id.as_str().unwrap());
            for n in 0..256 {
                let path=root.join(format!("cost-{n:04}"));fs::write(&path,b"x").unwrap();
                fs::set_permissions(&path,fs::Permissions::from_mode(0o400)).unwrap();
                gate.pins.push(Pin{metadata:stamp(&fs::symlink_metadata(&path).unwrap()),path});
            }
        }
        reindex(&mut gate);clear();old_inventory_check(&gate).unwrap();let old=clear();
        gate.check().unwrap();let new=clear();
        assert_eq!(new.relative_pins+new.absolute_pins,old.absolute_pins);
        assert_eq!(new.root_opens,releases);assert_eq!(new.root_fstats,2*releases);
        assert_eq!(new.ancestor_checks,2*old.ancestor_checks);
        assert!(new.lookup_bytes<old.lookup_bytes,"shorter kernel lookup arguments, not fewer required file checks");
        eprintln!("{}",json!({"scope":"disposable real-file metadata counter fixture; not installed timing",
            "releases":releases,"file_pins":gate.pins.len(),"ancestor_pins":gate.ancestors.len(),
            "old_absolute_pins":old.absolute_pins,"new_absolute_pins":new.absolute_pins,"new_relative_pins":new.relative_pins,
            "old_ancestor_checks":old.ancestor_checks,"new_ancestor_checks":new.ancestor_checks,
            "root_opens":new.root_opens,"root_fstats":new.root_fstats,
            "old_counted_lookup_bytes":old.lookup_bytes,"new_counted_lookup_bytes":new.lookup_bytes}));
    }
}
