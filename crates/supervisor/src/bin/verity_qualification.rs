//! Explicit scratch-only resolver fixture; excluded from ordinary builds/packages.
//! It never launches a process, accepts production ingress or opens durable state.
#[cfg(target_os = "linux")]
fn main() {
    use climax_contracts::canonical::{canonical, parse, raw_digest};
    use serde_json::json;
    use std::{
        io::{Read, Seek, SeekFrom, Write},
        os::unix::fs::MetadataExt,
        path::{Component, Path},
    };
    fn run() -> Result<(), String> {
        let args: Vec<_> = std::env::args().collect();
        if args.len() != 3
            || args[1] != "--task-owned-resolver-probe"
            || rustix::process::geteuid().is_root()
        {
            return Err("usage".into());
        }
        let path = Path::new(&args[2]);
        if !path.starts_with("/var/lib/climax-test/native/verity")
            || path.canonicalize().map_err(|e| e.to_string())? != path
        {
            return Err("scratch_only".into());
        }
        fn read_scratch(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
            if !path.starts_with("/var/lib/climax-test/native/verity")
                || path.canonicalize().map_err(|e| e.to_string())? != path
            {
                return Err("scratch_source_path".into());
            }
            let fd = rustix::fs::openat2(
                rustix::fs::CWD,
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|e| e.to_string())?;
            let file = std::fs::File::from(fd);
            let metadata = file.metadata().map_err(|e| e.to_string())?;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.len() > limit
            {
                return Err("scratch_source_identity".into());
            }
            let mut bytes = Vec::new();
            file.take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > limit {
                return Err("scratch_source_bounds".into());
            }
            Ok(bytes)
        }
        let cfg = parse(&read_scratch(path, 1_048_576)?)?;
        let source = Path::new(cfg["source"].as_str().ok_or("source")?);
        let bytes = read_scratch(source, 67_108_864)?;
        for key in ["root", "control"] {
            let value = Path::new(
                cfg["authority"][key]
                    .as_str()
                    .ok_or("scratch_authority_path")?,
            );
            if !value.starts_with("/var/lib/climax-test/native/verity")
                || value
                    .components()
                    .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
            {
                return Err("scratch_authority_path".into());
            }
        }
        let resolved = climax_supervisor::execution_store::resolve(
            &cfg["authority"],
            &cfg["command"],
            &cfg["material"],
            0,
            &bytes,
        );
        let mut pin = match resolved {
            Ok(pin) => pin,
            Err(e) => {
                println!("{}", json!({"result":"rejected","error":e}));
                return Ok(());
            }
        };
        println!("{}", json!({"result":"pinned","evidence":pin.evidence}));
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        if cfg["hold"] == true {
            let mut byte = [0];
            std::io::stdin()
                .read_exact(&mut byte)
                .map_err(|e| e.to_string())?;
            pin.executable
                .seek(SeekFrom::Start(0))
                .map_err(|e| e.to_string())?;
            let mut after = Vec::new();
            pin.executable
                .take(67_108_865)
                .read_to_end(&mut after)
                .map_err(|e| e.to_string())?;
            let result = json!({"result":"pinned_read","source_sha256":raw_digest(&after)});
            std::io::stdout()
                .write_all(&canonical(&result)?)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    if let Err(e) = run() {
        eprintln!("verity-qualification: {e}");
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("Linux-only qualification fixture");
}
