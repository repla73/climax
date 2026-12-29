//! Root-selected Linux ABI receipt. These are dispatch-time measurements of the
//! trusted OS, never a claim that future dlopen uses immutable platform bytes.
use crate::{Result, err, keys, need, text, uint};
use climax_contracts::canonical::{canonical, raw_digest};
use serde_json::{Value, json};
use std::{collections::{BTreeMap,BTreeSet},fs,
    os::unix::fs::MetadataExt,path::{Path,PathBuf}};

const CACHE: &str = "/etc/ld.so.cache";
const PRELOAD: &str = "/etc/ld.so.preload";
fn sha(value: &Value) -> Result<&str> {
    let s=text(value)?;need(s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"runtime_host_digest")?;Ok(s)
}
fn measure(m: &fs::Metadata) -> Result<Value> {
    let nanos=|s:i64,n:i64| -> Result<u64> {u64::try_from(i128::from(s)*1_000_000_000+i128::from(n)).map_err(err)};
    Ok(json!({"dev":m.dev().to_string(),"ino":m.ino().to_string(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode(),"bytes":m.len(),
        "mtime_ns":nanos(m.mtime(),m.mtime_nsec())?.to_string(),"ctime_ns":nanos(m.ctime(),m.ctime_nsec())?.to_string()}))
}
// Supported OS packages may hardlink read-only root-owned dependencies. This
// predicate is only for OS receipt inputs, never package or mutable state files.
fn trusted_entry(uid:u32,mode:u32,links:u64,terminal:bool) -> bool {
    uid==0&&mode&0o022==0&&if terminal {mode&libc::S_IFMT==libc::S_IFREG&&links>0}
        else {mode&libc::S_IFMT==libc::S_IFDIR}
}
fn trusted(path:&Path) -> Result<()> {
    need(path.is_absolute()&&fs::canonicalize(path).map_err(err)?==path,"runtime_dependency_path")?;
    for p in path.ancestors() {
        let m=fs::symlink_metadata(p).map_err(err)?;
        need(trusted_entry(m.uid(),m.mode(),m.nlink(),p==path),"runtime_dependency_custody")?;
    }
    Ok(())
}
fn alias(path:&Path,roots:&[PathBuf]) -> Result<PathBuf> {
    need(path.is_absolute()&&path.components().all(|c|matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_))),"runtime_dependency_path")?;
    // Check intermediate symlink destinations as well as the lexical prefix.
    // canonicalize alone loses a writable directory traversed by a nested link.
    use std::path::Component;
    let mut actual=PathBuf::from("/");
    let mut pending=path.components().map(|c|c.as_os_str().to_owned()).collect::<std::collections::VecDeque<_>>();
    let mut links=0;
    while let Some(part)=pending.pop_front() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir)=>{actual=PathBuf::from("/");continue;},
            Some(Component::CurDir)|None=>continue,
            Some(Component::ParentDir)=>{actual.pop();continue;},
            _=>actual.push(part),
        }
        let m=fs::symlink_metadata(&actual).map_err(err)?;
        need(m.uid()==0&&(m.file_type().is_symlink()||m.mode()&0o022==0),"runtime_dependency_custody")?;
        if m.file_type().is_symlink() {
            links+=1;need(links<=40,"runtime_dependency_path")?;
            let target=fs::read_link(&actual).map_err(err)?;
            actual.pop();
            for part in target.components().rev(){pending.push_front(part.as_os_str().to_owned());}
        }
    }
    need(fs::canonicalize(path).map_err(err)?==actual,"runtime_dependency_race")?;
    need(path==Path::new(CACHE)||roots.iter().any(|r|actual.starts_with(r)),"runtime_dependency_unsupported")?;
    Ok(actual)
}
#[derive(Debug)]
struct Dependency {path:PathBuf,identity:Value,aliases:Vec<PathBuf>}
impl Dependency {
    fn unchanged(&self) -> Result<()> {
        need(measure(&fs::symlink_metadata(&self.path).map_err(err)?)?==self.identity,"runtime_host_refresh_required")
    }
}
/// Current loader resolution for a native entry point. Only the fixed OS loader
/// inspects the running program. No caller-selected command or environment is used.
#[derive(Debug)]
pub struct NativeLibraries {
    roots: Vec<PathBuf>,
    loader: PathBuf,
    image: PathBuf,
    files: std::sync::Mutex<Vec<Dependency>>,
}

impl NativeLibraries {
    pub fn running() -> Result<Self> {
        let target=crate::platform::target(&crate::platform::current()?)?;
        let abi=&target["runtime_abi"];
        let roots=abi["library_roots"].as_array().ok_or("runtime_abi_contract")?.iter()
            .map(|v|text(v).map(PathBuf::from)).collect::<Result<Vec<_>>>()?;
        let image=std::env::current_exe().map_err(err)?;
        let result=Self{roots,loader:PathBuf::from(text(&abi["interpreter"])?),image,
            files:std::sync::Mutex::new(Vec::new())};
        no_preload()?;
        if let Some(mapped)=result.loaded()? {
            *result.files.lock().map_err(|_|"runtime_dependency_race")?=mapped;
        }
        result.check()?;
        Ok(result)
    }

    fn pin(&self,name:&Path) -> Result<Dependency> {
        let path=alias(name,&self.roots)?;
        trusted(&path)?;
        let identity=measure(&fs::symlink_metadata(&path).map_err(err)?)?;
        Ok(Dependency{path,identity,aliases:vec![name.to_owned()]})
    }

    // At process start glibc has already resolved the native program and its
    // version requirements. Use the kernel's actual executable file mappings.
    // Only a replacement across that observation needs another loader process.
    fn loaded(&self) -> Result<Option<Vec<Dependency>>> {
        let maps=fs::read_to_string("/proc/self/maps").map_err(err)?;
        need(maps.len()<=1_048_576,"runtime_dependency_limit")?;
        let own=fs::metadata("/proc/self/exe").map_err(err)?;
        let mut files=vec![self.pin(Path::new(CACHE))?,self.pin(&self.loader)?];
        let mut replaced=false;
        let mut saw_image=false;
        let mut saw_loader=false;
        for line in maps.lines() {
            let mut fields=line.split_whitespace();
            let (_,Some(perms),_,Some(dev),Some(ino))=(fields.next(),fields.next(),fields.next(),fields.next(),fields.next())
                else{return Err("runtime_mapping".into());};
            if !perms.contains('x')||ino=="0"{continue;}
            let (major,minor)=dev.split_once(':').ok_or("runtime_mapping")?;
            let device=rustix::fs::makedev(u32::from_str_radix(major,16).map_err(err)?,u32::from_str_radix(minor,16).map_err(err)?);
            let inode=ino.parse::<u64>().map_err(err)?;
            if (device,inode)==(own.dev(),own.ino()){saw_image=true;continue;}
            let name=Path::new(fields.next().ok_or("runtime_mapping")?);
            need(self.roots.iter().any(|root|name.starts_with(root)),"runtime_dependency_unsupported")?;
            if fields.next()==Some("(deleted)") {replaced=true;continue;}
            let dep=self.pin(name)?;
            let metadata=fs::symlink_metadata(&dep.path).map_err(err)?;
            if (metadata.dev(),metadata.ino())!=(device,inode){replaced=true;continue;}
            saw_loader|=dep.path==files[1].path;
            files.push(dep);
            need(files.len()<=128,"runtime_dependency_limit")?;
        }
        need(saw_image,"runtime_mapping")?;
        if replaced{return Ok(None);}
        need(saw_loader,"runtime_mapping")?;
        self.check_files(&files)?;
        Ok(Some(files))
    }

    fn observe(&self) -> Result<Vec<Dependency>> {
        // The executable already passed kernel admission. Confirm the loader can
        // resolve that exact image on the current OS even after an atomic update.
        if rustix::process::geteuid().is_root(){trusted(&self.image)?;}
        let selected=fs::metadata(&self.image).map_err(err)?;
        let running=fs::metadata("/proc/self/exe").map_err(err)?;
        need((selected.dev(),selected.ino())==(running.dev(),running.ino()),"runtime_image_changed")?;
        let loader=alias(&self.loader,&self.roots)?;
        trusted(&loader)?;
        let cache=Path::new(CACHE);
        trusted(cache)?;
        let mut files=vec![self.pin(cache)?,self.pin(&self.loader)?];
        let result=std::process::Command::new(&loader).env_clear().env("LC_ALL","C")
            .arg("--list").arg(&self.image).current_dir("/").stdin(std::process::Stdio::null())
            .output().map_err(err)?;
        need(result.status.success()&&result.stdout.len()<=65536&&result.stderr.is_empty(),
             "runtime_abi_unresolved")?;
        for line in std::str::from_utf8(&result.stdout).map_err(err)?.lines() {
            let line=line.trim();
            if line.starts_with("linux-vdso.so.") {continue;}
            if let Some(header)=line.strip_prefix("(0x").and_then(|s|s.strip_suffix(')')) {
                need(files.len()==2&&!header.is_empty()&&header.len()<=16&&header.bytes().all(|b|b.is_ascii_hexdigit()),"runtime_loader_report")?;
                continue;
            }
            let mapped=line.split_once(" => ").map_or(line,|(_,path)|path);
            let (name,address)=mapped.rsplit_once(" (0x").ok_or("runtime_loader_report")?;
            need(address.strip_suffix(')').is_some_and(|v|!v.is_empty()&&v.bytes().all(|b|b.is_ascii_hexdigit())),
                "runtime_loader_report")?;
            files.push(self.pin(Path::new(name))?);
            need(files.len()<=128,"runtime_dependency_limit")?;
        }
        let after=fs::metadata(&self.image).map_err(err)?;
        need(measure(&selected)?==measure(&after)?,"runtime_dependency_race")?;
        self.check_files(&files)?;
        Ok(files)
    }

    fn check_files(&self,files:&[Dependency]) -> Result<()> {
        for file in files {
            trusted(&file.path)?;
            file.unchanged()?;
            for name in &file.aliases {
                need(alias(name,&self.roots)?==file.path,"runtime_dependency_race")?;
            }
        }
        Ok(())
    }

    pub fn check_held(&self) -> Result<()> {
        no_preload()?;
        let files=self.files.lock().map_err(|_|"runtime_dependency_race")?;
        self.check_files(&files)
    }

    pub fn check(&self) -> Result<()> {
        no_preload()?;
        let mut files=self.files.lock().map_err(|_|"runtime_dependency_race")?;
        if files.is_empty()||self.check_files(&files).is_err() {
            let first=self.observe()?;
            // Pin a stable observation across loader resolution, including aliased
            // names and the cache. Concurrent replacement refuses this admission.
            let second=self.observe()?;
            need(first.len()==second.len()&&first.iter().zip(&second).all(|(a,b)|
                a.path==b.path&&a.aliases==b.aliases&&a.identity==b.identity),"runtime_dependency_race")?;
            *files=second;
        }
        Ok(())
    }
}

fn no_preload() -> Result<()> {
    match fs::symlink_metadata(PRELOAD) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        _=>Err("runtime_loader_preload_unsupported".into()),
    }
}

#[derive(Debug)]
pub struct HostAdmission {runtime:NativeLibraries,projection:Value}
impl HostAdmission {
    pub fn open(package:&Path,manifest:&Value,receipt:&Value,features:&Value) -> Result<Self> {
        keys(receipt,&["schema","manifest_sha256","platform","contract_sha256","features","dependencies","resolutions","probes"])?;
        need(receipt["schema"]=="climax.linux-runtime-host/1"&&receipt["manifest_sha256"]==package.file_name().and_then(|n|n.to_str()).ok_or("runtime_host_binding")?
            &&receipt["platform"]==manifest["platform"]&&&receipt["features"]==features,"runtime_host_binding")?;
        let selected=feature_set(features)?;
        let pointer=&manifest["runtime_host_contract"];keys(pointer,&["schema","path","sha256"])?;
        need(pointer["schema"]=="climax.linux-runtime-abi/1"&&pointer["path"]=="runtime-host-contract.json"
            &&receipt["contract_sha256"]==pointer["sha256"],"runtime_abi_contract_required")?;
        let inventory=manifest["files"].as_array().ok_or("runtime_abi_inventory")?;
        need(inventory.iter().filter(|r|r["path"]==pointer["path"]&&r["sha256"]==pointer["sha256"]).count()==1,"runtime_abi_contract_identity")?;
        let raw=fs::read(package.join("runtime-host-contract.json")).map_err(err)?;
        need(raw.len()<=16*1_048_576&&raw_digest(&raw)==sha(&pointer["sha256"])? ,"runtime_abi_contract_identity")?;
        let contract=crate::production::release_manifest(&raw)?;
        keys(&contract,&["schema","platform","registry_sha256","baseline","elfs","features","probes"])?;
        let target=crate::platform::target(text(&manifest["platform"])?)?;
        let abi=&target["runtime_abi"];
        need(contract["schema"]==pointer["schema"]&&contract["platform"]==manifest["platform"]
            &&contract["registry_sha256"]==raw_digest(crate::platform::REGISTRY)&&contract["baseline"]==abi["baseline"],"runtime_abi_contract")?;
        let roots=abi["library_roots"].as_array().ok_or("runtime_abi_contract")?.iter().map(|v|Ok(PathBuf::from(text(v)?))).collect::<Result<Vec<_>>>()?;
        let mut images=BTreeMap::new();
        for row in contract["elfs"].as_array().ok_or("runtime_abi_inventory")? {
            keys(row,&["path","sha256","machine","interpreter","needed","rpath","runpath","version_needs","soname"])?;
            let name=text(&row["path"])?;
            need(images.insert(name.to_owned(),row).is_none()&&row["machine"]==abi["elf_machine"]
                &&(row["interpreter"].is_null()||row["interpreter"]==abi["interpreter"])
                &&inventory.iter().any(|v|v["path"]==row["path"]&&v["sha256"]==row["sha256"]),"runtime_abi_inventory")?;
        }
        let mut required=BTreeSet::new();
        for name in &selected {
            let group=&contract["features"][name];keys(group,&["roots","python_extensions"])?;
            for key in ["roots","python_extensions"] {
                for image in group[key].as_array().ok_or("runtime_abi_roots")? {
                    let name=text(image)?;need(images.contains_key(name),"runtime_abi_roots")?;required.insert(name.to_owned());
                }
            }
        }
        let rows=receipt["dependencies"].as_array().ok_or("runtime_dependency_inventory")?;
        need(!rows.is_empty()&&rows.len()<=128,"runtime_dependency_limit")?;
        let mut seen=BTreeSet::new();let mut projection=Vec::new();let mut last=String::new();
        for row in rows {
            keys(row,&["path","sha256","identity","aliases"])?;
            let path=text(&row["path"])?;need(path>last.as_str()&&seen.insert(path.to_owned()),"runtime_dependency_inventory")?;last=path.into();
            let path=Path::new(path);
            need(path==Path::new(CACHE)||roots.iter().any(|r|path.starts_with(r)),"runtime_dependency_unsupported")?;
            keys(&row["identity"],&["dev","ino","uid","gid","mode","bytes","mtime_ns","ctime_ns"])?;
            for (name,value) in row["identity"].as_object().ok_or("runtime_dependency_identity")? {
                if ["dev","ino","mtime_ns","ctime_ns"].contains(&name.as_str()) {
                    let s=text(value)?;let n=s.parse::<u64>().map_err(|_|"runtime_dependency_identity")?;
                    need(n.to_string()==s,"runtime_dependency_identity")?;
                } else {need(uint(value)?<=9_007_199_254_740_991,"runtime_dependency_identity")?;}
            }
            sha(&row["sha256"])?;
            let aliases=row["aliases"].as_array().ok_or("runtime_dependency_aliases")?;
            need(!aliases.is_empty(),"runtime_dependency_aliases")?;
            let mut previous="";
            for value in aliases {
                let name=text(value)?;
                need(name>previous&&Path::new(name).is_absolute()&&Path::new(name).components().all(|c|
                    matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_))),"runtime_dependency_aliases")?;
                previous=name;
            }
            projection.push(json!({"path":row["path"],"sha256":row["sha256"]}));
        }
        need(seen.contains(CACHE),"runtime_dependency_inventory")?;
        let resolutions=receipt["resolutions"].as_array().ok_or("runtime_resolution_inventory")?;
        let actual=resolutions.iter().map(|r|text(&r["image"]).map(str::to_owned)).collect::<Result<Vec<_>>>()?;
        need(actual==required.into_iter().collect::<Vec<_>>(),"runtime_resolution_inventory")?;
        let mut used=BTreeSet::new();
        for row in resolutions {
            keys(row,&["image","needed"])?;let mut last=String::new();
            let mut supplied=BTreeSet::new();
            for item in row["needed"].as_array().ok_or("runtime_resolution_record")? {
                keys(item,&["name","path"])?;let name=text(&item["name"])?;let path=text(&item["path"])?;
                need(name>last.as_str()&&!name.contains('/'),"runtime_resolution_record")?;last=name.into();
                supplied.insert(name.to_owned());
                need(seen.contains(path)||path.strip_prefix("@package/").is_some_and(|p|images.contains_key(p)),"runtime_resolution_dependency")?;
                if seen.contains(path){used.insert(path.to_owned());}
            }
            for name in images[text(&row["image"])?]["needed"].as_array().ok_or("runtime_abi_inventory")? {
                need(supplied.contains(text(name)?),"runtime_resolution_incomplete")?;
            }
        }
        need(used==seen.iter().filter(|name|name.as_str()!=CACHE).cloned().collect(),"runtime_resolution_dependency")?;
        let probes=contract["probes"].as_array().ok_or("runtime_abi_probes")?.iter()
            .filter(|p|p["feature"].as_str().is_some_and(|f|selected.contains(f))).collect::<Vec<_>>();
        let observed=receipt["probes"].as_array().ok_or("runtime_probe_inventory")?;need(probes.len()==observed.len(),"runtime_probe_inventory")?;
        let mut names=BTreeSet::new();
        for (expected,row) in probes.into_iter().zip(observed) {
            keys(expected,&["name","feature","command_sha256","image_sha256"])?;
            keys(row,&["name","command","image_sha256","stdout_sha256","stderr_sha256","result"])?;
            let command=row["command"].as_array().ok_or("runtime_probe_binding")?;
            need(!command.is_empty()&&command.iter().all(Value::is_string),"runtime_probe_binding")?;
            need(row["name"]==expected["name"]&&names.insert(text(&row["name"])?.to_owned())&&row["result"]=="passed"
                &&raw_digest(&canonical(&row["command"])?)==sha(&expected["command_sha256"])?
                &&row["image_sha256"]==expected["image_sha256"]
                &&inventory.iter().any(|v|v["path"]==command[0]&&v["sha256"]==row["image_sha256"]),"runtime_probe_binding")?;
            sha(&row["stdout_sha256"])?;sha(&row["stderr_sha256"])?;
        }
        for name in ["core_imports","python_packages","node_version","facade_version","native_authority","native_broker","native_supervisor",
            "help_arch_gpt.configuration_cli","help_arch_gpt.native_bootstrap"] {need(names.contains(name),"runtime_probe_inventory")?;}
        need(names.contains("openai_version")==selected.contains("openai")&&names.contains("cloudflare_version")==selected.contains("cloudflare"),"runtime_probe_inventory")?;
        Ok(Self{runtime:NativeLibraries::running()?,projection:Value::Array(projection)})
    }
    /// Called only at fresh execution admission. Atomic supported OS updates do
    /// not call this from already-started owner recovery or completion writes.
    pub fn check(&self) -> Result<()> {
        self.runtime.check()
    }
    pub fn projection(&self) -> &Value {&self.projection}
}
pub fn feature_set(value:&Value) -> Result<BTreeSet<String>> {
    let rows=value.as_array().ok_or("runtime_features")?;let mut selected=BTreeSet::new();let mut last=String::new();
    for value in rows {
        let value=text(value)?;need(["core","openai","cloudflare","tailscale"].contains(&value)&&value>last.as_str()&&selected.insert(value.into()),"runtime_features")?;last=value.into();
    }
    need(selected.contains("core"),"runtime_features")?;Ok(selected)
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn current_process_resolves_against_supported_host_loader() {
        let observed=NativeLibraries::running().unwrap();
        observed.check_held().unwrap();
        observed.check().unwrap();
    }
    #[test]
    fn trusted_os_metadata_allows_hardlinks_without_weakening_custody() {
        // Pure metadata policy coverage, not a root-owned installed-host proof.
        let file=libc::S_IFREG|0o644;let directory=libc::S_IFDIR|0o755;
        assert!(trusted_entry(0,file,1,true));assert!(trusted_entry(0,file,2,true));
        assert!(trusted_entry(0,directory,2,false));
        for (uid,mode,links,terminal) in [(1000,file,2,true),(0,file|0o020,2,true),
            (0,file|0o002,2,true),(0,libc::S_IFLNK|0o777,2,true),
            (0,libc::S_IFIFO|0o600,2,true),(0,directory,2,true),(0,file,0,true),
            (0,file,2,false),(1000,directory,2,false),(0,directory|0o002,2,false)] {
            assert!(!trusted_entry(uid,mode,links,terminal));
        }
    }
    #[test]
    fn hardlink_alias_mutation_fences_measured_os_dependency() {
        let root=std::env::temp_dir().join(format!("runtime-hardlink-fixture-{}",std::process::id()));
        fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
        let path=root.join("library.so");let alias=root.join("other-name.so");
        fs::write(&path,b"original library").unwrap();fs::hard_link(&path,&alias).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().nlink(),2);
        let dependency=Dependency{identity:measure(&fs::symlink_metadata(&path).unwrap()).unwrap(),path:path.clone(),aliases:vec![]};
        dependency.unchanged().unwrap();
        // Real local inode mutation; root custody is covered by the policy test.
        fs::write(&alias,b"changed library with different length").unwrap();
        assert_eq!(dependency.unchanged().unwrap_err(),"runtime_host_refresh_required");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn atomic_library_replacement_fences_new_admission_even_for_same_bytes() {
        let root=std::env::temp_dir().join(format!("runtime-dependency-fixture-{}",std::process::id()));
        fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
        let path=root.join("library.so");fs::write(&path,b"original library").unwrap();
        let dependency=Dependency{identity:measure(&fs::symlink_metadata(&path).unwrap()).unwrap(),path:path.clone(),aliases:vec![]};
        // The fixture tests identity semantics, not root ownership or real ABI.
        let held=std::fs::File::open(&path).unwrap();dependency.unchanged().unwrap();
        fs::write(root.join("replacement"),b"original library").unwrap();fs::rename(root.join("replacement"),&path).unwrap();
        assert_eq!(dependency.unchanged().unwrap_err(),"runtime_host_refresh_required");
        assert_ne!(held.metadata().unwrap().ino(),path.metadata().unwrap().ino());
        // The kernel-held old image is still available; replacing its pathname
        // is not itself evidence that an original-owner process must stop.
        let mut raw=String::new();use std::io::Read;held.take(1024).read_to_string(&mut raw).unwrap();
        assert_eq!(raw,"original library");fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[ignore = "requires a verified retained package and its original runtime receipt"]
    fn retained_package_native_admission() {
        let package=PathBuf::from(std::env::var_os("CLIMAX_TEST_RETAINED_PACKAGE").expect("retained package"));
        let original=PathBuf::from(std::env::var_os("CLIMAX_TEST_RUNTIME_RECEIPT").expect("runtime receipt"));
        let manifest:Value=serde_json::from_slice(&fs::read(package.join("manifest.json")).unwrap()).unwrap();
        let raw=fs::read(&original).unwrap();
        let receipt:Value=serde_json::from_slice(&raw).unwrap();
        let admission=HostAdmission::open(&package,&manifest,&receipt,&receipt["features"]).unwrap();
        admission.check().unwrap();
        let expected:Vec<_>=receipt["dependencies"].as_array().unwrap().iter()
            .map(|row|json!({"path":row["path"],"sha256":row["sha256"]})).collect();
        assert_eq!(admission.projection(),&Value::Array(expected));
        let mut changed=receipt.clone();
        changed["contract_sha256"]=json!("0".repeat(64));
        assert!(HostAdmission::open(&package,&manifest,&changed,&receipt["features"]).is_err());
        assert_eq!(fs::read(original).unwrap(),raw);
    }

    #[test]
    fn unprivileged_host_dependency_custody_is_rejected() {
        assert!(trusted(&std::env::current_exe().unwrap()).is_err());
    }
    #[test]
    fn measured_identity_keeps_nanoseconds_lossless_in_native_canonical_json() {
        let m=fs::metadata(std::env::current_exe().unwrap()).unwrap();let value=measure(&m).unwrap();
        assert!(value["mtime_ns"].is_string());assert_eq!(value["ino"],m.ino().to_string());
        canonical(&value).unwrap();
    }
    #[test]
    fn exact_feature_set_rejects_duplicates_optional_only_and_future_modules() {
        feature_set(&json!(["core"])).unwrap();feature_set(&json!(["cloudflare","core","openai","tailscale"])).unwrap();
        for value in [json!([]),json!(["openai"]),json!(["core","core"]),json!(["core","pi"]),json!(["openai","core"])] {assert!(feature_set(&value).is_err());}
    }
}
