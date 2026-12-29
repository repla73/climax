//! Bind the public native replay slot to the same root-private allocation book.
use super::*;
impl Book {
    pub fn verify_snapshot_policy(&self,name:&str,spec:&Value,peak:u64,inodes:u64)->Result<()> {
        self.check()?;let store=self.store(&json!(name))?;
        keys(spec,&["source","directory","gate","database","filesystem","source_files","source_total_bytes","files"])?;
        for field in ["source","directory","gate"] {keys(&spec[field],&["path","identity"])?;}
        let database=match name {"broker"=>"broker.sqlite3","supervisor"=>"physical.sqlite3","admin"=>"helper.sqlite3",
            _=>return Err("capacity_snapshot_domain".into())};
        need(spec["database"]==database,"capacity_snapshot_database")?;
        let source=selected_data(store)?;let scratch=path(&spec["directory"]["path"])?;
        need(Path::new(text(&spec["source"]["path"])?)==source
            && spec["source"]["identity"]==Identity::of(&fs::symlink_metadata(&source).map_err(err)?).value(),
            "capacity_snapshot_source")?;
        need(spec["directory"]["identity"]["uid"]==store["data_identity"]["uid"]
            && spec["directory"]["identity"]["gid"]==store["data_identity"]["gid"]
            && spec["directory"]["identity"]["mode"]==0o40700,"capacity_snapshot_owner")?;
        directory(&scratch,&spec["directory"]["identity"])?;
        need(spec["filesystem"]==store["mount"] && mount(&scratch)?==store["mount"],
            "capacity_snapshot_filesystem")?;
        let files=spec["files"].as_object().ok_or("capacity_snapshot_files")?;
        let names=[database.to_owned(),format!("{database}-wal"),format!("{database}-shm")];
        need(files.len()==3 && names.iter().all(|n|files.contains_key(n)),"capacity_snapshot_files")?;
        let mut copied=0u64;let unit=integer(&store["mount"]["allocation_unit"])?;
        for bound in files.values() {
            let bound=integer(bound)?;need(bound>0,"capacity_snapshot_bound")?;
            let rounded=bound.checked_add(unit-1).ok_or("capacity_overflow")?/unit*unit;
            copied=copied.checked_add(rounded).ok_or("capacity_overflow")?;
        }
        // Minimum window for DB/WAL/SHM copies plus native WAL/SHM/floor inode
        // creation on recovery. Source qualification must also cover SQL peaks.
        need(peak>=copied && inodes>=6 && integer(&files[&names[2]])?<=1_048_576,
            "capacity_snapshot_bound")?;
        let source_files=spec["source_files"].as_object().ok_or("capacity_snapshot_files")?;
        need(!source_files.is_empty() && source_files.len()<=16
            && source_files.get("writer.lock")==Some(&json!(0))
            && source_files.get(database)==files.get(database)
            && source_files.get(&names[1]).is_none_or(|bound|Some(bound)==files.get(&names[1]))
            && integer(&spec["source_total_bytes"])?>0,"capacity_snapshot_bound")?;
        for (file,bound) in source_files {
            integer(bound)?;
            need(store["files"].as_array().ok_or("capacity_files")?.contains(&json!(file)),
                "capacity_snapshot_unaccounted_source")?;
        }
        let auxiliary=auxiliary_files(store)?;
        for file in names.iter().map(String::as_str).chain(std::iter::once("writer.lock")) {
            let target=scratch.join(file);
            let (_,pin)=auxiliary.iter().find(|(p,_)|*p==target).ok_or("capacity_snapshot_unaccounted")?;
            need(pin["parent_identity"]==spec["directory"]["identity"]
                && pin["uid"]==store["data_identity"]["uid"] && pin["gid"]==store["data_identity"]["gid"]
                && pin["mode"]==0o100600,"capacity_snapshot_unaccounted")?;
        }
        let gate=scratch.join("writer.lock");
        need(Path::new(text(&spec["gate"]["path"])?)==gate,"capacity_snapshot_gate")?;
        let m=fs::symlink_metadata(&gate).map_err(err)?;
        need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1 && m.len()==0
            && m.uid() as u64==integer(&store["data_identity"]["uid"])?
            && m.gid() as u64==integer(&store["data_identity"]["gid"])?
            && m.mode()&0o7777==0o600 && Identity::of(&m).value()==spec["gate"]["identity"],
            "capacity_snapshot_gate")?;
        Ok(())
    }
}
