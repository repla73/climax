//! Real-root stopped-installer observation of the fixed administrative owner.
//! No initialization, policy change, key export, launch token or recovery write.
use super::*;

pub(super) fn entry(expected:&str)->Result<()> {
    need(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root(),
        "admin_completion_real_root_required")?;
    climax_contracts::schema::validate(&json!(expected),"digest")?;
    let policy_file=crate::workload::protected_path(Path::new(POLICY),0,false,false)?;
    let policy_raw=read_file(&policy_file,MAX)?;
    need(raw_digest(&policy_raw)==expected,"admin_completion_policy_changed")?;
    let policy=climax_contracts::canonical::committed(&policy_raw)?;validate_policy(&policy)?;
    let installation=super::super::Installation::decode(&canonical(&policy["installation"])?)?;
    need(policy_file.metadata()?.mode()&0o7777==0o640
        && policy_file.metadata()?.gid() as u64==policy["broker_peer"]["gid"].as_u64().ok_or("admin_peer")?,
        "admin_policy_custody")?;
    need(fs::read_link("/proc/self/exe")?==Path::new(LAUNCHER),"admin_launcher_path")?;
    let launcher=crate::workload::protected_path(Path::new(LAUNCHER),0,false,false)?;
    let own=File::open("/proc/self/exe")?;
    need(own.metadata()?.dev()==launcher.metadata()?.dev() && own.metadata()?.ino()==launcher.metadata()?.ino(),
        "admin_launcher_image")?;
    let activation=crate::workload::protected_path(path(&policy["activation"]["path"])?,
        policy["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32,false,false)?;
    let release=crate::workload::protected_path(path(&policy["release"]["manifest_path"])?,0,false,false)?;
    let lease=activation_lease(&policy,&activation)?;
    let pins=Pins{policy:policy_file,policy_raw,launcher,activation,release,_lease:lease};
    pins.check(&policy,&Value::Null)?;
    let key_file=crate::workload::protected_path(path(&policy["journal_key_path"])?,0,false,true)?;
    need(key_file.metadata()?.mode()&0o7777==0o600 && key_file.metadata()?.gid()==0,"admin_key_custody")?;
    let mut key:[u8;32]=read_file(&key_file,32)?.try_into().map_err(|_|"admin_key_size")?;
    let floor_file=crate::workload::protected_path(path(&policy["floor_path"])?,0,false,true)?;
    let floor_raw=read_file(&floor_file,4096)?;
    let floor=super::super::Floor::decode(&climax_contracts::canonical::committed(&floor_raw)?)?;
    let pending=path(&policy["floor_path"])?.with_file_name(format!(".{}.pending",
        path(&policy["floor_path"])?.file_name().and_then(|p|p.to_str()).ok_or("admin_checkpoint_path")?));
    let no_pending=||->Result<()> {
        match fs::symlink_metadata(&pending) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
            Err(e)=>Err(e.into()),Ok(_)=>Err("admin_completion_floor_pending".into()),
        }
    };
    no_pending()?;
    let inspected=super::super::store::Store::inspect_completion(path(&policy["state_root"])?,&installation,&key,&floor);
    key.fill(0);let inspected=inspected?;
    let check=||->Result<()> {
        pins.check(&policy,&Value::Null)?;inspected.check()?;
        let current=crate::workload::protected_path(path(&policy["floor_path"])?,0,false,true)?;
        no_pending()?;need(read_file(&current,4096)?==floor_raw,"admin_completion_floor_changed")
    };
    let mut input=std::io::stdin().lock();let mut output=std::io::stdout().lock();
    let send=|output:&mut std::io::StdoutLock<'_>,value:&Value|->Result<()> {
        let raw=canonical(value)?;need(raw.len()<=MAX,"admin_frame_bounds")?;
        output.write_all(&(raw.len() as u32).to_be_bytes())?;output.write_all(&raw)?;output.flush()?;Ok(())
    };
    check()?;send(&mut output,&inspected.report)?;
    loop {
        let mut header=[0;4];
        match input.read(&mut header[..1]) {Ok(0)=>break,Ok(_)=>(),Err(e)=>return Err(e.into())}
        input.read_exact(&mut header[1..])?;let n=u32::from_be_bytes(header) as usize;
        need(n>0 && n<=MAX,"admin_frame_bounds")?;let mut raw=vec![0;n];input.read_exact(&mut raw)?;
        need(climax_contracts::canonical::committed(&raw)?==json!({"action":"check"}),"admin_completion_arguments")?;
        check()?;send(&mut output,&json!({"unchanged":true}))?;
    }
    check()
}
