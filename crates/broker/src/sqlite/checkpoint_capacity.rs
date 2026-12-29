//! A physical page pool for the bounded /2 representation, prepared before
//! admission under the caller's reserved native storage write. No logical row,
//! protected floor, retry claim or historical receipt is retired here.
use super::*;
use serde_json::{json,Value};
pub(crate) const MODEL:&str=climax_ipc::completion_capacity::CHECKPOINT_POOL_MODEL;
pub(crate) const MIN_BYTES:u64=climax_ipc::completion_capacity::CHECKPOINT_POOL_MIN_BYTES;
/// Calculated page occupancy bound for the exact pinned schema/SQLite source.
/// See docs/development/CLIMAX-CHECKPOINT-CAPACITY.md. This is deliberately
/// distinct from measured allocation, latency, CPU and RSS.
fn source_bound()->Result<Value> {
    const SCHEMA_SHA:&str="72fd0f8ea7bbe5e54462434dac4b353eb67ae7080d309c43270005955d314d21";
    require(hash(checkpoint::SQL.as_bytes())==SCHEMA_SHA && codec::MAX_IMAGE==16*1_048_576
        && checkpoint::TAIL_ROWS==64 && checkpoint::TAIL_BYTES==4*1_048_576
        && checkpoint::DB_BYTES==64*1_048_576 && MIN_BYTES==48*1_048_576,
        "checkpoint_capacity_source_changed")?;
    let records=2u64*(checkpoint::TAIL_ROWS as u64+2)+3+8;
    // Two complete images + tail; double the separately checked 1 MiB
    // non-journal byte bound to include old/new metadata coexistence.
    let payload=2*codec::MAX_IMAGE as u64+checkpoint::TAIL_BYTES as u64
        +2*1_048_576+512*records;
    let overflow=payload.div_ceil(4092)+records;
    let btree=2*records+6;
    // Three mutated trees; five new participants per level plus root work.
    // 33 levels exceeds the source's finite page-number/fanout height bound.
    let balancing=3*(5*33+2);
    let pages=overflow+btree+balancing+2;
    require(pages*4096<MIN_BYTES,"checkpoint_capacity_bound")?;
    Ok(json!({"kind":"calculated_source_bound","schema_sha256":SCHEMA_SHA,
        "sqlite_source_sha256":"b1dd5d74ec7f29055a6684fa06fb3c2f6821c87dd38f9a458dfd2e8a1db28189",
        "records":records,"payload_bytes":payload,"overflow_pages":overflow,
        "btree_pages":btree,"balancing_pages":balancing,"page_bound":pages,
        "byte_bound":pages*4096,"funded_minimum_bytes":MIN_BYTES}))
}
impl SqliteStore {
    /// The caller must already own the native writer and a complete physical
    /// write/recovery reservation. Production provisioning uses the stopped
    /// installer/candidate path; this is never an ordinary submit side effect.
    pub(crate) fn prepare_checkpoint_capacity(&mut self)->Result<Value> {
        require(!self.poisoned.get(),"quarantined")?;
        source_bound()?;
        require(check_schema(&self.conn)?==3,"incompatible_reader")?;
        let head=self.bounded.as_ref().ok_or("incompatible_reader")?;
        require(head.acknowledged==head.state.revision,"floor_publication_required")?;
        checkpoint::point(&self.conn,head)?;
        checkpoint::limits(&self.conn)?;
        let vacuum:i64=sql(self.conn.pragma_query_value(None,"auto_vacuum",|r|r.get(0)))?;
        require(vacuum==0,"checkpoint_capacity_autovacuum")?;
        // Bound the non-journal payload independently of current image size.
        // The exact schema has one identity, one high_water, one migration and
        // one UNIQUE digest index. Path/identity metadata cannot use the pool.
        let metadata:i64=sql(self.conn.query_row(
            "SELECT (SELECT coalesce(sum(length(CAST(binding AS BLOB))+length(CAST(container_id AS BLOB))+length(CAST(mode AS BLOB))),0) FROM identity) +
            (SELECT coalesce(sum(length(CAST(source_sha256 AS BLOB))),0) FROM migrations) +
            (SELECT coalesce(sum(length(CAST(digest AS BLOB))),0) FROM high_water) +
            (SELECT coalesce(sum(length(CAST(sql AS BLOB))),0) FROM sqlite_schema)",[],|r|r.get(0)))?;
        require((0..=1_048_576).contains(&metadata),"checkpoint_capacity_metadata")?;
        let file:File=rustix::fs::open(self.path.join("broker.sqlite3"),
            rustix::fs::OFlags::RDWR|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty()).map_err(|_|"unready")?.into();
        let held=io(file.metadata())?;
        require(held.is_file() && held.nlink()==1 && held.uid()==rustix::process::geteuid().as_raw(),
            "checkpoint_capacity_owner")?;
        let before=self.floor()?;
        let pages:i64=sql(self.conn.pragma_query_value(None,"page_count",|r|r.get(0)))?;
        self.poisoned.set(true);
        // SQLite's page_count includes committed WAL pages. Materialize them in
        // the main database before verifying or funding its physical inode.
        self.checkpoint_unchecked()?;
        if pages as u64*4096<MIN_BYTES {
            sql(self.conn.pragma_update(None,"max_page_count",(checkpoint::DB_BYTES/4096) as i64))?;
            #[cfg(test)] super::fault("capacity_pool_before_fill");
            let tx=sql(self.conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
            sql(tx.execute_batch("CREATE TABLE completion_capacity_padding(payload BLOB NOT NULL) STRICT;"))?;
            #[cfg(test)] super::fault("capacity_pool_after_table");
            // At most 48 one-MiB rows; the final chunk remains more than 14 MiB
            // below the native ceiling. A FULL/IO failure leaves this owner poisoned.
            // DROP and all allocations commit atomically, leaving the exact schema.
            for index in 0..48 {
                let pages:i64=sql(tx.pragma_query_value(None,"page_count",|r|r.get(0)))?;
                if pages as u64*4096>=MIN_BYTES {break;}
                sql(tx.execute("INSERT INTO completion_capacity_padding VALUES(zeroblob(1048576))",[]))?;
                #[cfg(test)] if index==0 {super::fault("capacity_pool_after_first_chunk");}
                #[cfg(not(test))] let _=index;
            }
            sql(tx.execute_batch("DROP TABLE completion_capacity_padding;"))?;
            #[cfg(test)] super::fault("capacity_pool_after_drop");
            sql(tx.commit())?;
            #[cfg(test)] super::fault("capacity_pool_after_commit");
            self.checkpoint_unchecked()?;
            #[cfg(test)] super::fault("capacity_pool_after_checkpoint");
        }
        require(check_schema(&self.conn)?==3,"incompatible_reader")?;
        checkpoint::point(&self.conn,head)?;
        checkpoint::limits(&self.conn)?;
        fund_pages(&file,&self.path,held.dev(),held.ino())?;
        #[cfg(test)] super::fault("capacity_pool_after_fallocate");
        sync_dir(&self.path)?;
        #[cfg(test)] super::fault("capacity_pool_after_directory");
        require(funded_readonly(&self.conn,&self.path)?,"checkpoint_capacity_allocation")?;
        let report=checkpoint_capacity_report(&self.conn,&before)?;
        self.poisoned.set(false);Ok(report)
    }
}
fn checkpoint_capacity_report(conn:&Connection,floor:&RecoveryFloor)->Result<Value> {
    let read=|name:&str|->Result<i64>{sql(conn.pragma_query_value(None,name,|r|r.get(0)))};
    let pages=read("page_count")?;let free=read("freelist_count")?;
    require(read("page_size")?==4096 && read("auto_vacuum")?==0 && pages>=0 && free>=0 && free<=pages
        && (MIN_BYTES..=checkpoint::DB_BYTES).contains(&(pages as u64*4096)),"checkpoint_capacity_pages")?;
    // Future per-original native guards keep the SQL cap at these funded pages.
    sql(conn.pragma_update(None,"max_page_count",pages))?;
    require(read("max_page_count")?==pages,"checkpoint_capacity_page_limit")?;
    Ok(json!({"model":MODEL,"database_bytes":pages*4096,"freelist_bytes":free*4096,
        "page_size":4096,"auto_vacuum":0,"protected_revision":floor.revision,"protected_digest":floor.digest,
        "allocation_bound":source_bound()?}))
}

fn fund_pages(file:&File,path:&Path,dev:u64,ino:u64)->Result<()> {
    let held=io(file.metadata())?;let named=io(fs::symlink_metadata(path.join("broker.sqlite3")))?;
    require(held.is_file() && held.nlink()==1 && named.is_file() && named.nlink()==1
        && (held.dev(),held.ino())==(dev,ino) && (named.dev(),named.ino())==(dev,ino)
        && (MIN_BYTES..=checkpoint::DB_BYTES).contains(&held.len()),"checkpoint_capacity_owner")?;
    rustix::fs::fallocate(file,rustix::fs::FallocateFlags::empty(),0,held.len()).map_err(|_|"unready")?;
    io(file.sync_all())?;
    let after=io(file.metadata())?;
    require(after.len()==held.len() && after.blocks().checked_mul(512).is_some_and(|n|n>=after.len()),
        "checkpoint_capacity_allocation")
}

pub(super) fn funded_readonly(conn:&Connection,path:&Path)->Result<bool> {
    source_bound()?;require(check_schema(conn)?==3,"incompatible_reader")?;
    checkpoint::limits(conn)?;
    let page:i64=sql(conn.pragma_query_value(None,"page_size",|r|r.get(0)))?;
    let pages:i64=sql(conn.pragma_query_value(None,"page_count",|r|r.get(0)))?;
    let vacuum:i64=sql(conn.pragma_query_value(None,"auto_vacuum",|r|r.get(0)))?;
    require(page==4096 && pages>=0 && vacuum==0,"checkpoint_capacity_pages")?;
    let file:File=rustix::fs::open(path.join("broker.sqlite3"),
        rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty()).map_err(|_|"unready")?.into();
    let held=io(file.metadata())?;let named=io(fs::symlink_metadata(path.join("broker.sqlite3")))?;
    require(held.is_file() && held.nlink()==1 && named.is_file() && named.nlink()==1
        && held.uid()==rustix::process::geteuid().as_raw()
        && (held.dev(),held.ino(),held.len())==(named.dev(),named.ino(),named.len())
        && pages as u64*4096==held.len() && held.len()<=checkpoint::DB_BYTES,
        "checkpoint_capacity_owner")?;
    Ok(held.len()>=MIN_BYTES && held.blocks().checked_mul(512).is_some_and(|n|n>=held.len()))
}
