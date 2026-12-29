//! Storage-only replay of an already admitted original. No logical event,
//! renewed credit, grant, effect or synthetic state transition is created.
use super::*;
impl Book {
    pub fn check_accounted_storage(&self,binding:&Value,name:&str,peak:u64,inodes:u64,
        digest:&str,usage:&Value)->Result<()> {
        climax_contracts::schema::validate(&json!(digest),"digest")?;
        self.logical_transfer_kind(binding,name,usage,usage,true)?;
        self.ready_transfer(binding,name,peak,inodes)?;Ok(())
    }
    pub fn start_accounted_storage(self,binding:&Value,name:&str,peak:u64,inodes:u64,
        digest:&str,usage:&Value)->Result<CompletionWrite> {
        let logical=self.logical_transfer_kind(binding,name,usage,usage,true)?;
        let transfer=self.start_transfer(binding,name,peak,inodes,Some(digest),Some(logical))?;
        Ok(CompletionWrite{book:self,transfer})
    }
}
