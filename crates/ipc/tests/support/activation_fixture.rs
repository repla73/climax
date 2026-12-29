//! Test-only real file fixture. Include from a cfg(test) module; this is never
//! linked into production admission and exposes no bypass or environment flag.
#![allow(dead_code)]
use serde_json::{Value, json};
use std::{fs, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::{Path,PathBuf}};
use climax_contracts::canonical::{canonical,raw_digest};

pub struct ActivationFixture {
    pub root: PathBuf,
    pub path: PathBuf,
    pub value: Value,
    pub installation: Value,
}
fn write(path:&Path,value:&Value) {
    fs::write(path,canonical(value).unwrap()).unwrap();
    fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
}
impl ActivationFixture {
    pub fn new(domain:&str,owner:Value,floor:Value,reads:&[&str],writes:&[&str],recovery:&[&str]) -> Self {
        let format=match domain {"broker"=>"climax.broker-store/1","supervisor"=>"climax.production-physical-receipts/1",_=>"climax.authority-image-control/2"};
        Self::new_with_format(domain,owner,floor,reads,writes,recovery,format)
    }
    pub fn new_with_format(domain:&str,owner:Value,floor:Value,reads:&[&str],writes:&[&str],recovery:&[&str],format:&str) -> Self {
        let policy=json!({"schema":"climax.runtime-compatibility/3","runtime_abi":"climax.production-runtime/2","version":"0.4.2","durable_contract":"climax.production-owner/1","reads":["climax.production-owner/1"],"writes":"climax.production-owner/1","domains":{domain:{"store_format":format,"reads":reads,"writes":writes,"recovery":recovery,"migration_id":null}}});
        Self::new_with_policy(domain,owner,floor,policy)
    }
    pub fn new_with_policy(domain:&str,owner:Value,floor:Value,policy:Value) -> Self {
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let root=std::env::temp_dir().join(format!("activation-fixture-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        for name in ["releases","lifecycle","run"] {fs::DirBuilder::new().mode(0o700).create(root.join(name)).unwrap();}
        let image=match domain {"broker"=>"bin/climax-broker-service","supervisor"=>"bin/climax-supervisor-service","authority"=>"bin/climax-authority",_=>panic!("fixture domain")};
        let registry_raw=include_bytes!("../../../../schemas/climax/v1/linux-targets.json");
        let registry:Value=serde_json::from_slice(registry_raw).unwrap();
        let platform=format!("linux-{}-glibc",std::env::consts::ARCH);
        let target=&registry["targets"][&platform];
        #[cfg(target_arch="x86_64")]
        let (runtime,profile):(&[u8],&[u8])=(include_bytes!("../../../../tools/climax/production/runtime-inputs.linux-x86_64-development.json"),
            include_bytes!("../../../../schemas/climax/v1/linux-separated-workload-profile.x86_64.json"));
        #[cfg(target_arch="aarch64")]
        let (runtime,profile):(&[u8],&[u8])=(include_bytes!("../../../../tools/climax/production/runtime-inputs.linux-aarch64-development.json"),
            include_bytes!("../../../../schemas/climax/v1/linux-separated-workload-profile.json"));
        let sqlite=json!({"schema":"climax.sqlite-target-contract/1","source_contract_sha256":"a".repeat(64)});
        let build_lock=json!({"schema":"climax.native-target-build-inputs/2","qualification":"candidate_inputs_only",
            "target":platform,"registry_sha256":raw_digest(registry_raw),"runtime_lock_sha256":raw_digest(runtime),
            "sqlite_source_sha256":"a".repeat(64),"sqlite":sqlite});
        let source=json!({"schema":"synthetic.unit-test-source/1"});
        let proof=json!({"schema":"climax.native-target-build-proof/1","build_lock":build_lock,
            "source_manifest_sha256":raw_digest(&canonical(&source).unwrap())});
        let mut ids=Vec::new();
        for label in ["candidate","fallback"] {
            let directory=root.join("releases").join(label);fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();
            fs::DirBuilder::new().mode(0o700).create(directory.join("bin")).unwrap();
            fs::DirBuilder::new().mode(0o700).create(directory.join("provenance")).unwrap();
            fs::write(directory.join("linux-targets.json"),registry_raw).unwrap();
            fs::write(directory.join("provenance/runtime-inputs.json"),runtime).unwrap();
            let profile_name=format!("provenance/{}",target["separated_profile"]["file"].as_str().unwrap());
            fs::write(directory.join(&profile_name),profile).unwrap();
            write(&directory.join("provenance/native-target-build-lock.json"),&build_lock);
            write(&directory.join("provenance/sqlite-target-contract.json"),&sqlite);
            write(&directory.join("provenance/source.json"),&source);
            write(&directory.join("provenance/build-inputs.json"),&proof);
            fs::copy(std::env::current_exe().unwrap(),directory.join(image)).unwrap();
            fs::write(directory.join("fixture.txt"),label).unwrap();
            write(&directory.join("compatibility.json"),&policy);
            write(&directory.join("runtime-closure.json"),&json!({"schema":"climax.runtime-closure/2","layout":"climax.private-runtime/1","platform":platform,"required_files":[image,"compatibility.json"],"host_dependencies":[],"unresolved":[],"providers":{}}));
            let mut files=Vec::new();
            for name in [image,"fixture.txt","compatibility.json","runtime-closure.json","linux-targets.json",&profile_name,
                    "provenance/runtime-inputs.json","provenance/native-target-build-lock.json",
                    "provenance/sqlite-target-contract.json","provenance/source.json","provenance/build-inputs.json"] {
                let path=directory.join(name);let mode=if name==image{0o500}else{0o400};
                fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();let bytes=fs::read(&path).unwrap();
                files.push(json!({"path":name,"mode":mode,"bytes":bytes.len(),"sha256":raw_digest(&bytes)}));
            }
            let manifest=json!({"schema":"climax.linux-release/1","platform":platform,"profile":"climax-separated-workload-verity-v1","qualification":"native_target_candidate",
                "target_build":{"schema":"climax.native-target-build/1","registry_sha256":raw_digest(registry_raw),
                    "build_lock_sha256":raw_digest(&canonical(&build_lock).unwrap()),"runtime_lock_sha256":raw_digest(runtime),
                    "sqlite_contract_sha256":raw_digest(&canonical(&sqlite).unwrap())},"files":files,"host_dependencies":[]});
            write(&directory.join("manifest.json"),&manifest);let id=raw_digest(&canonical(&manifest).unwrap());
            fs::rename(directory,root.join("releases").join(&id)).unwrap();ids.push(id);
        }
        let qualification=json!({"schema":"climax.disposable-target-test/1","current":ids[0],"candidate":ids[0],"fallback":ids[1],
            "platform":platform,"purpose":"qualification_in_progress","result":"not_qualified"});
        let mut requirements=serde_json::Map::new();let mut owners=serde_json::Map::new();
        for (name,spec) in policy["domains"].as_object().unwrap() {
            requirements.insert(name.clone(),json!({"store_format":spec["store_format"],
                "history":if name==domain {spec["reads"].clone()} else {json!([])},
                "enabled_writes":if name==domain {spec["writes"].clone()} else {json!([])},
                "recovery":if name==domain {spec["recovery"].clone()} else {json!([])}}));
            owners.insert(name.clone(),if name==domain {json!({"owner":owner,"floor":floor})} else {json!({"owner":null,"floor":null})});
        }
        let value=json!({"schema":"climax.production-activation/1","purpose":"qualification","root":root,"release_store":root.join("releases"),"transaction_id":"test-activation-1","epoch":1,"previous":null,"mode":"active","initialization":null,"current":ids[0],"candidate":ids[0],"fallback":ids[1],"retained":ids,"requirements":{"schema":"climax.recovery-requirements/1","domains":requirements},"domains":owners,"qualification":{"sha256":raw_digest(&canonical(&qualification).unwrap()),"record":qualification}});
        fs::write(root.join("lifecycle/writer.lock"),b"").unwrap();fs::set_permissions(root.join("lifecycle/writer.lock"),fs::Permissions::from_mode(0o600)).unwrap();
        let installation=json!({"schema":"climax.installation/3","purpose":"qualification","release_store":root.join("releases"),"hostname":"disposable-fixture","release":value["current"],"revision":1,"durable_release":value["candidate"],"durable_contract":"climax.production-owner/1","bootstrap_sha256":null,"previous":null,"activation_epoch":1,"activation_digest":null});
        let path=root.join("lifecycle/activation.json");let mut out=Self{root,path,value,installation};out.publish();out
    }
    pub fn publish(&mut self) {
        let hash=raw_digest(&canonical(&self.value).unwrap());write(&self.path,&self.value);
        write(&self.root.join("lifecycle/floor.json"),&json!({"schema":"climax.activation-floor/1","epoch":self.value["epoch"],"activation_digest":hash}));
        self.installation["activation_digest"]=json!(hash);self.installation["activation_epoch"]=self.value["epoch"].clone();self.installation["release"]=self.value["current"].clone();
        write(&self.root.join("installation.json"),&self.installation);
    }
}
impl Drop for ActivationFixture {fn drop(&mut self){let _=fs::remove_dir_all(&self.root);}}
