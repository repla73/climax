//! The independently protected bridge is a permanent part of a migrated floor.
//! It authenticates archive retention and the actual selected checkpoint owner.
//! This reader grants no permission to create, select or roll back a store.
use super::*;
use climax_ipc::{Result as NativeResult, need, err, keys, production as disk};
use climax_ipc::migration::{ProtectedBridge, BRIDGE};
use serde_json::{Value,json};
use std::io::Read;

pub(crate) const MARKER:&str="MIGRATION";
pub(crate) const SELECTION:&str="climax.broker-migration-selection/1";
pub(crate) const CAPABILITY:&str="broker.migrated-history/1";

pub(super) fn identity(m:&fs::Metadata)->Value {
    json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})
}
fn stamp(m:&fs::Metadata)->Value {
    json!([identity(m),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()])
}
fn present(path:&Path)->NativeResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(err(e)),
    }
}
fn decode_floor(v:&Value)->NativeResult<RecoveryFloor> {
    keys(v,&["revision","sequence","claims","attempts","digest"])?;
    climax_contracts::schema::validate(&v["digest"],"digest")?;
    let sequence=v["sequence"].as_i64().ok_or("migration_floor")?;need(sequence>=0,"migration_floor")?;
    Ok(RecoveryFloor{revision:climax_ipc::uint(&v["revision"])?,sequence,
        claims:climax_ipc::uint(&v["claims"])?,attempts:climax_ipc::uint(&v["attempts"])?,
        digest:climax_ipc::text(&v["digest"])?.into()})
}

pub(crate) struct Selection {
    history:AuthenticatedHistory, root:PathBuf, marker:File, marker_stamp:Value,
    initial:RecoveryFloor, image_sha256:String,
}
impl Selection {
    /// Missing either half of selection is not a fresh /2 installation. Even a
    /// dangling marker prevents downgrade to the unbridged reader contract.
    pub(crate) fn open(state:&Path, broker:&Record, selected_floor:&Value)->NativeResult<Option<Self>> {
        let root=state.join("broker");let path=root.join(MARKER);
        let reference=selected_floor.get("migration");
        need(present(&path)?==reference.is_some(),"migration_selection_incomplete")?;
        let Some(reference)=reference else {return Ok(None);};
        need(selected_floor["schema"]=="climax.broker-floor/2" && selected_floor["format"]=="climax.broker-store/2",
            "migration_floor_format")?;
        keys(reference,&["custody","path","sha256","identity"])?;
        let bridge=ProtectedBridge::open(Path::new(climax_ipc::text(&reference["path"])?),
            climax_ipc::text(&reference["sha256"])?)?;
        need(bridge.reference()==*reference,"migration_bridge_reference")?;
        let value=disk::load(&path)?;
        keys(&value,&["schema","bridge"])?;
        need(value["schema"]==SELECTION && value["bridge"]==*reference,"migration_marker")?;
        let mut marker=File::from(rustix::fs::open(&path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW
            |rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK,rustix::fs::Mode::empty()).map_err(err)?);
        let metadata=marker.metadata().map_err(err)?;
        let mut raw=Vec::new();(&mut marker).take(16_385).read_to_end(&mut raw).map_err(err)?;
        need(metadata.is_file() && metadata.nlink()==1 && metadata.uid()==rustix::process::geteuid().as_raw()
            && metadata.mode()&0o7777==0o600 && metadata.len()<=16_384
            && raw==climax_contracts::canonical::canonical(&value)?,"migration_marker")?;
        let b=bridge.value();
        keys(b,&["schema","transaction_id","owner","source","archive_manifest","old_floor",
            "target","reader","conversion","phase"])?;
        need(b["schema"]==BRIDGE && b["owner"]==*broker.value() && b["conversion"]==1 && b["phase"]=="M3",
            "migration_bridge_schema")?;
        climax_contracts::schema::validate(&b["transaction_id"],"id")?;
        let old=decode_floor(&b["old_floor"])?;
        let t=&b["target"];
        keys(t,&["path","root","files","format","sqlite","floor","logical_head"])?;
        need(t["path"].as_str()==root.to_str() && t["format"]=="climax.broker-store/2"
            && t["sqlite"]==json!({"application_id":1129073972,"user_version":3,
                "source_id":SOURCE_ID,"schema_sha256":hash(checkpoint::SQL.as_bytes())}),"migration_target_contract")?;
        let initial=decode_floor(&t["floor"])?;
        need(initial.revision==old.revision && initial.sequence==old.sequence && initial.claims==old.claims
            && initial.attempts==old.attempts && initial.digest!=old.digest,"migration_floor_mapping")?;
        keys(&b["reader"],&["release_sha256","broker_image_sha256","capabilities"])?;
        for key in ["release_sha256","broker_image_sha256"] {
            climax_contracts::schema::validate(&b["reader"][key],"digest")?;
        }
        let capabilities=b["reader"]["capabilities"].as_array().ok_or("migration_reader")?;
        need(capabilities==&vec![json!(checkpoint::CAPABILITY),json!(CAPABILITY)],"migration_reader")?;
        keys(&t["logical_head"],&["sha256","encoded_bytes"])?;
        climax_contracts::schema::validate(&t["logical_head"]["sha256"],"digest")?;
        need(climax_ipc::uint(&t["logical_head"]["encoded_bytes"])?<=codec::MAX_IMAGE as u64,"migration_image_limit")?;
        let image_sha256=climax_ipc::text(&t["logical_head"]["sha256"])?.into();
        let history=AuthenticatedHistory::open(&bridge,broker)?;
        need(history.proof()["logical_head"]==t["logical_head"],"migration_logical_mapping")?;
        let result=Self{history,root,marker,marker_stamp:stamp(&metadata),initial,image_sha256};
        result.check()?;Ok(Some(result))
    }
    pub(crate) fn reference(&self)->Value {self.history.bridge().reference()}
    pub(crate) fn revision_image(&mut self,revision:u64)->NativeResult<(Value,Vec<u8>)> {
        self.check()?;let state=self.history.revision(revision)?;
        let image=codec::encode(&state)?;
        let proof=json!({"schema":"climax.authenticated-history-image/1","bridge":self.reference(),
            "revision":revision,"history":self.history.proof(),"image_sha256":hash(&image),
            "image_bytes":image.len(),"encoding":"broker-canonical-state/1"});
        self.check()?;Ok((proof,image))
    }
    pub(crate) fn check(&self)->NativeResult<()> {
        self.history.check()?;
        let t=&self.history.bridge().value()["target"];
        let root=fs::symlink_metadata(&self.root).map_err(err)?;
        need(root.is_dir() && !root.file_type().is_symlink()
            && fs::canonicalize(&self.root).map_err(err)?==self.root && identity(&root)==t["root"],"migration_target_changed")?;
        keys(&t["files"],&["FORMAT","broker.sqlite3","writer.lock"])?;
        for name in ["FORMAT","broker.sqlite3","writer.lock"] {
            let m=fs::symlink_metadata(self.root.join(name)).map_err(err)?;
            need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
                && identity(&m)==t["files"][name],"migration_target_changed")?;
            if name=="writer.lock" {need(m.len()==0,"migration_target_changed")?;}
        }
        need(fs::read(self.root.join("FORMAT")).map_err(err)?==checkpoint::FORMAT,"migration_target_format")?;
        need(stamp(&self.marker.metadata().map_err(err)?)==self.marker_stamp
            && stamp(&fs::symlink_metadata(self.root.join(MARKER)).map_err(err)?)==self.marker_stamp,"migration_marker_changed")
    }
    pub(crate) fn verify_head(&self,state:&DomainState,floor:&RecoveryFloor)->NativeResult<()> {
        self.check()?;
        need(state.broker.value()==&self.history.bridge().value()["owner"]
            && floor.revision>=self.initial.revision && floor.sequence>=self.initial.sequence
            && floor.claims>=self.initial.claims && floor.attempts>=self.initial.attempts,"migration_head_regressed")?;
        if floor.revision==self.initial.revision {
            need(floor==&self.initial && hash(&codec::encode(state)?)==self.image_sha256,"migration_initial_checkpoint")?;
        }
        Ok(())
    }
}
