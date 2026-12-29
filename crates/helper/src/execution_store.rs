//! Shared read-only Linux execution-store resolver. No provisioning or path fallback.
//! Moved unchanged from the supervisor so broker/helper preparation uses one verifier.
//!
//! The synthetic trusted-host context carries independently authorized activation
//! data. The plan commits to that data; measured verity digests never authorize
//! themselves. Old contexts remain replayable but cannot prepare new execution.
use crate::{Result, need};
fn err(error: impl std::fmt::Display) -> Box<dyn std::error::Error + Send + Sync> {
    error.to_string().into()
}
fn keys(value: &serde_json::Value, expected: &[&str]) -> Result<()> {
    let map = value.as_object().ok_or("schema_invalid")?;
    need(map.len() == expected.len() && expected.iter().all(|key| map.contains_key(*key)), "schema_invalid")
}
use climax_contracts::{
    canonical::{canonical, hex, raw_digest, unhex},
    schema::validate,
};
use rustix::{
    fd::AsRawFd,
    fs::{Mode, OFlags, ResolveFlags},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
const LIMIT: u64 = 67_108_864;

fn s(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| "verity_schema".into())
}
fn n(v: &Value) -> Result<u64> {
    v.as_u64().ok_or_else(|| "verity_schema".into())
}
fn hash(v: &Value) -> Result<String> {
    Ok(raw_digest(&canonical(v)?))
}
fn name(v: &Value) -> Result<&str> {
    let value = s(v)?;
    need(
        !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && value.as_bytes()[0].is_ascii_alphanumeric(),
        "verity_hostile_name",
    )?;
    Ok(value)
}
fn identity(file: &File) -> Result<Value> {
    let m = file.metadata().map_err(err)?;
    Ok(
        json!({"device":m.dev(),"inode":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode() & 0o7777}),
    )
}
fn stable_policy(policy: &Value) -> bool {
    policy["schema"] == "climax.execution-store/3"
}
fn material_version(authority: &Value) -> &'static str {
    if stable_policy(&authority["policy"]) { "climax.execution-binding/2" } else { "climax.execution-binding/1" }
}
fn matches_identity(file: &File, expected: &Value) -> Result<bool> {
    let current = identity(file)?;
    Ok(if let Some(uuid) = expected.get("filesystem_uuid") {
        crate::workload::stable_material_identity(&current, uuid).map_err(err)? == *expected
    } else { current == *expected })
}
fn validate_material_identity(v: &Value, policy: &Value) -> Result<()> {
    if !stable_policy(policy) { return validate_identity(v); }
    keys(v, &["filesystem_uuid", "inode", "uid", "gid", "mode"])?;
    need(v["filesystem_uuid"] == policy["filesystem_uuid"], "verity_material_uuid")?;
    let current = json!({"device":0,"inode":v["inode"],"uid":v["uid"],"gid":v["gid"],"mode":v["mode"]});
    validate_identity(&current)?;
    need(crate::workload::stable_material_identity(&current, &v["filesystem_uuid"]).map_err(err)? == *v, "verity_material_identity")
}
fn validate_identity(v: &Value) -> Result<()> {
    keys(v, &["device", "inode", "uid", "gid", "mode"])?;
    for key in ["device", "inode", "uid", "gid", "mode"] {
        validate(&v[key], "uint")?;
    }
    need(
        n(&v["uid"])? == rustix::process::geteuid().as_raw() as u64
            && n(&v["gid"])? == rustix::process::getegid().as_raw() as u64,
        "verity_owner",
    )
}
fn check_dir(file: &File, expected: Option<&Value>) -> Result<()> {
    let m = file.metadata().map_err(err)?;
    need(
        m.is_dir()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.gid() == rustix::process::getegid().as_raw()
            && m.mode() & 0o7777 == 0o700,
        "verity_directory",
    )?;
    if let Some(expected) = expected {
        need(matches_identity(file, expected)?, "verity_directory_identity")?;
    }
    Ok(())
}
fn root(path: &Value) -> Result<File> {
    let path = Path::new(s(path)?);
    need(path.is_absolute(), "verity_absolute_root")?;
    let fd = rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(err)?;
    Ok(File::from(fd))
}
fn beneath(parent: &File, path: &str, flags: OFlags) -> Result<File> {
    let fd = rustix::fs::openat2(
        parent,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(err)?;
    Ok(File::from(fd))
}
fn regular(parent: &File, path: &str, mode: u32, expected: Option<&Value>) -> Result<File> {
    let pin = beneath(parent, path, OFlags::PATH | OFlags::NOFOLLOW)?;
    let m = pin.metadata().map_err(err)?;
    need(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.gid() == rustix::process::getegid().as_raw()
            && m.mode() & 0o7777 == mode
            && m.len() <= LIMIT,
        "verity_regular_identity",
    )?;
    if let Some(expected) = expected {
        need(matches_identity(&pin, expected)?, "verity_object_identity")?;
    }
    read_pinned_regular(&pin)
}
/// Read only through the held O_PATH inode, never the mutable source path.
fn read_pinned_regular(pin: &File) -> Result<File> {
    let expected = pin.metadata().map_err(err)?;
    need(expected.is_file(), "unready")?;
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd())).map_err(err)?;
    let actual = file.metadata().map_err(err)?;
    need(actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino(), "binding_mismatch")?;
    Ok(file)
}
fn bytes(file: &mut File, limit: u64) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(0)).map_err(err)?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).map_err(err)?;
    need(data.len() as u64 <= limit, "verity_read_bounds")?;
    Ok(data)
}
/// Independent expected digest computation from authorized source bytes, not an ioctl.
/// Fixed descriptor v1, SHA-256, 4096-byte blocks, no salt or builtin signature.
pub fn expected_verity(data: &[u8]) -> String {
    let mut nodes: Vec<[u8; 32]> = data
        .chunks(4096)
        .map(|chunk| {
            let mut block = [0u8; 4096];
            block[..chunk.len()].copy_from_slice(chunk);
            Sha256::digest(block).into()
        })
        .collect();
    while nodes.len() > 1 {
        nodes = nodes
            .chunks(128)
            .map(|level| {
                let mut block = [0u8; 4096];
                for (index, node) in level.iter().enumerate() {
                    block[index * 32..index * 32 + 32].copy_from_slice(node);
                }
                Sha256::digest(block).into()
            })
            .collect();
    }
    let mut descriptor = [0u8; 256];
    descriptor[..4].copy_from_slice(&[1, 1, 12, 0]);
    descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    if let Some(root) = nodes.first() {
        descriptor[16..48].copy_from_slice(root);
    }
    raw_digest(&descriptor)
}
fn descriptor(v: &Value) -> Result<()> {
    keys(
        v,
        &[
            "source_sha256",
            "source_size",
            "role",
            "verity",
            "verity_digest",
        ],
    )?;
    validate(&v["source_sha256"], "digest")?;
    validate(&v["verity_digest"], "digest")?;
    need(
        n(&v["source_size"])? <= LIMIT && (v["role"] == "executable" || v["role"] == "interpreter"),
        "verity_descriptor",
    )?;
    need(
        v["verity"] == json!({"version":1,"algorithm":"sha256","block_size":4096,"salt_hex":""}),
        "verity_parameters",
    )
}
fn manifest(v: &Value) -> Result<()> {
    keys(
        v,
        &[
            "schema",
            "store_id",
            "generation_id",
            "candidate_sha256",
            "compatibility",
            "objects",
        ],
    )?;
    need(
        v["schema"] == "climax.execution-generation/1",
        "verity_version",
    )?;
    for key in ["store_id", "generation_id", "compatibility"] {
        name(&v[key])?;
    }
    validate(&v["candidate_sha256"], "digest")?;
    let objects = v["objects"].as_object().ok_or("verity_objects")?;
    need(
        !objects.is_empty() && objects.len() <= 64,
        "verity_object_count",
    )?;
    let mut total = 0;
    for (key, object) in objects {
        name(&json!(key))?;
        descriptor(object)?;
        total += n(&object["source_size"])?;
    }
    need(total <= LIMIT, "verity_generation_size")
}
/// Validate the shape of authority without opening its store during old journal replay.
pub fn validate_authority(v: &Value) -> Result<()> {
    keys(
        v,
        &[
            "schema",
            "root",
            "control",
            "policy",
            "head_sha256",
            "sequence",
            "generation",
            "physical",
        ],
    )?;
    need(
        v["schema"] == if stable_policy(&v["policy"]) { "climax.execution-authority/2" } else { "climax.execution-authority/1" },
        "verity_version",
    )?;
    for key in ["root", "control"] {
        need(Path::new(s(&v[key])?).is_absolute(), "verity_absolute_root")?;
    }
    validate(&v["head_sha256"], "digest")?;
    validate(&v["sequence"], "positive")?;
    let p = &v["policy"];
    let mut policy_fields = vec!["schema", "store_id", "filesystem_profile", "filesystem_uuid", "root_identity", "control_identity", "lease_identity"];
    if p["schema"] == "climax.execution-store/2" || stable_policy(p) {
        policy_fields.push("object_mode");
        need(p["object_mode"] == 0o555, "verity_object_mode")?;
    }
    keys(p, &policy_fields)?;
    need((p["schema"] == "climax.execution-store/1" || p["schema"] == "climax.execution-store/2" || stable_policy(p)) && p["filesystem_profile"] == "ext4-verity-v1", "verity_filesystem_profile")?;
    name(&p["store_id"])?;
    need(
        s(&p["filesystem_uuid"])?.len() == 32 && unhex(s(&p["filesystem_uuid"])?)?.len() == 16,
        "verity_uuid",
    )?;
    validate_material_identity(&p["root_identity"], p)?;
    for key in ["control_identity", "lease_identity"] {
        validate_identity(&p[key])?;
    }
    manifest(&v["generation"])?;
    need(
        p["store_id"] == v["generation"]["store_id"],
        "verity_store_binding",
    )?;
    let physical = &v["physical"];
    keys(physical, &["generation", "manifest", "objects"])?;
    validate_material_identity(&physical["generation"], p)?;
    validate_material_identity(&physical["manifest"], p)?;
    let objects = physical["objects"]
        .as_object()
        .ok_or("verity_physical_objects")?;
    need(
        objects
            .keys()
            .eq(v["generation"]["objects"].as_object().unwrap().keys()),
        "verity_physical_membership",
    )?;
    for object in objects.values() {
        validate_material_identity(object, p)?;
    }
    Ok(())
}

/// Use the same held-FD UUID evidence contract as the privileged launcher, while
/// retaining this boundary's independent authorized UUID and read-only checks.
fn filesystem(file: &File, uuid: &str) -> Result<()> {
    need(
        crate::workload::launcher::material_filesystem_uuid(file).map_err(err)? == uuid,
        "verity_filesystem_uuid",
    )?;
    let stat = rustix::fs::fstatvfs(file).map_err(err)?;
    need(
        stat.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
        "verity_runtime_requires_readonly",
    )
}
#[allow(unsafe_code)]
fn measure(file: &File) -> Result<String> {
    let mut flags = 0u64;
    let mut output = [0u8; 68];
    output[2..4].copy_from_slice(&64u16.to_ne_bytes());
    // SAFETY: valid borrowed FD; fixed Linux FS_IOC_GETFLAGS/MEASURE_VERITY buffers.
    unsafe {
        need(
            libc::ioctl(file.as_raw_fd(), 0x80086601 as libc::c_ulong, &mut flags) == 0
                && flags & 0x100000 != 0,
            "verity_object_not_verity",
        )?;
        need(
            libc::ioctl(
                file.as_raw_fd(),
                0xc0046686 as libc::c_ulong,
                output.as_mut_ptr(),
            ) == 0,
            "verity_measure",
        )?;
    }
    need(
        u16::from_ne_bytes(output[0..2].try_into().unwrap()) == 1
            && u16::from_ne_bytes(output[2..4].try_into().unwrap()) == 32,
        "verity_measured_algorithm_size",
    )?;
    Ok(hex(&output[4..36]))
}
fn read_json(file: &mut File) -> Result<Value> {
    let raw = bytes(file, 1_048_576)?;
    let value = climax_contracts::canonical::parse(&raw)?;
    need(canonical(&value)? == raw, "verity_noncanonical_metadata")?;
    Ok(value)
}

pub fn object_mode(policy: &Value) -> Result<u32> {
    if policy["schema"] == "climax.execution-store/1" { Ok(0o500) } else { need((policy["schema"] == "climax.execution-store/2" || stable_policy(policy)) && policy["object_mode"] == 0o555, "verity_object_mode")?; Ok(0o555) }
}

pub struct Pinned {
    pub executable: File,
    pub evidence: Value,
    // Shared lease spans preparation, possible-start and child cleanup. The child
    // never inherits this descriptor after exec. Activation/GC require exclusive.
    pub(crate) _lease: File,
}

/// One versioned commitment per command in the already-frozen material_inputs
/// vocabulary. This leaves M01 command/carrier shapes and private Pi parsing intact.
pub fn validate_material(material: &Value, index: usize) -> Result<()> {
    keys(material, &["ref", "digest"])?;
    need(
        material["ref"] == format!("climax.execution-binding/1/{index}")
            || material["ref"] == format!("climax.execution-binding/2/{index}"),
        "verity_binding_required",
    )?;
    validate(&material["digest"], "digest")?;
    Ok(())
}

pub fn binding(
    authority: &Value,
    command: &Value,
    material: &Value,
    index: usize,
) -> Result<Value> {
    validate_authority(authority)?;
    validate_material(material, index)?;
    need(material["ref"] == format!("{}/{index}", material_version(authority)), "verity_material_version")?;
    let g = &authority["generation"];
    let role = if command["kind"] == "exec" {
        "executable"
    } else {
        "interpreter"
    };
    let mut found = None;
    for (object_id, d) in g["objects"].as_object().ok_or("verity_objects")? {
        if d["role"] != role || command["executable_digest"] != d["source_sha256"] {
            continue;
        }
        let expected = json!({"schema":material_version(authority), "store_id":g["store_id"],
            "generation_id":g["generation_id"], "generation_sha256":hash(g)?, "candidate_sha256":g["candidate_sha256"],
            "activation_sha256":authority["head_sha256"], "object_id":object_id,
            "policy_sha256":hash(&authority["policy"])?, "filesystem_uuid":authority["policy"]["filesystem_uuid"],
            "physical_generation":authority["physical"]["generation"], "physical_object":authority["physical"]["objects"][object_id],
            "source_sha256":d["source_sha256"],"source_size":d["source_size"],"role":d["role"],
            "verity":d["verity"],"verity_digest":d["verity_digest"]});
        if material["digest"] == hash(&expected)? {
            need(found.is_none(), "verity_ambiguous_object")?;
            found = Some(expected);
        }
    }
    found.ok_or_else(|| "verity_plan_binding".into())
}

/// Validate the current declared generation before service readiness. This is
/// read-only material qualification, not authorization to execute a command.
pub fn preflight(authority: &Value) -> Result<()> {
    validate_authority(authority)?;
    let (generation, _lease, _mount) = active_generation(authority)?;
    for (object_id, object) in authority["generation"]["objects"].as_object().unwrap() {
        let mut file = regular(&generation, object_id, object_mode(&authority["policy"])?,
            Some(&authority["physical"]["objects"][object_id]))?;
        let data = bytes(&mut file, LIMIT)?;
        need(raw_digest(&data) == s(&object["source_sha256"])?
            && expected_verity(&data) == s(&object["verity_digest"])?, "verity_data_mismatch")?;
    }
    Ok(())
}
fn active_generation(authority: &Value) -> Result<(File, File, Value)> {
    let g = &authority["generation"];
    let p = &authority["policy"];
    let store = root(&authority["root"])?;
    check_dir(&store, Some(&p["root_identity"]))?;
    filesystem(&store, s(&p["filesystem_uuid"])?)?;
    let mount = if stable_policy(p) { crate::workload::current_material_mount(&store).map_err(err)? } else { Value::Null };
    let control = root(&authority["control"])?;
    check_dir(&control, Some(&p["control_identity"]))?;
    let mut policy = regular(&control, "policy", 0o600, None)?;
    need(read_json(&mut policy)? == *p, "verity_policy_binding")?;
    let lease = regular(&control, "lease", 0o600, Some(&p["lease_identity"]))?;
    rustix::fs::flock(&lease, rustix::fs::FlockOperation::NonBlockingLockShared).map_err(err)?;
    let mut head = regular(&control, "head", 0o600, None)?;
    let state = read_json(&mut head)?;
    need(
        hash(&state)? == s(&authority["head_sha256"])?
            && state["sequence"] == authority["sequence"]
            && state["policy_sha256"] == hash(p)?
            && state["active"] == g["generation_id"],
        "verity_activation_floor",
    )?;
    let record = &state["generations"][s(&g["generation_id"])?];
    need(
        record["retired"] == false
            && record["manifest"] == *g
            && record["physical"] == authority["physical"],
        "verity_activation_binding",
    )?;
    let generation = beneath(
        &store,
        &format!("generations/{}", name(&g["generation_id"])?),
        OFlags::RDONLY | OFlags::DIRECTORY,
    )?;
    check_dir(&generation, Some(&authority["physical"]["generation"]))?;
    if stable_policy(p) {
        need(crate::workload::current_material_mount(&generation).map_err(err)? == mount, "verity_current_mount")?;
    }
    let names = std::fs::read_dir(format!("/proc/self/fd/{}", generation.as_raw_fd()))
        .map_err(err)?
        .map(|entry| {
            entry.map_err(err).and_then(|entry| {
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| "verity_hostile_name".into())
            })
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    let mut expected_names: std::collections::BTreeSet<_> =
        g["objects"].as_object().unwrap().keys().cloned().collect();
    expected_names.insert("manifest".into());
    need(names == expected_names, "verity_generation_membership")?;
    // Publication covers the whole generation. Missing/substituted companion
    // objects cannot leave a partially published generation runnable.
    for (key, object) in g["objects"].as_object().unwrap() {
        let member = regular(
            &generation,
            key,
            object_mode(p)?,
            Some(&authority["physical"]["objects"][key]),
        )?;
        need(
            member.metadata().map_err(err)?.len() == n(&object["source_size"])?
                && measure(&member)? == s(&object["verity_digest"])?,
            "verity_generation_member",
        )?;
    }
    let mut marker = regular(
        &generation,
        "manifest",
        0o400,
        Some(&authority["physical"]["manifest"]),
    )?;
    let marker_bytes = canonical(g)?;
    need(
        measure(&marker)? == expected_verity(&marker_bytes)
            && bytes(&mut marker, 1_048_576)? == marker_bytes,
        "verity_generation_manifest",
    )?;
    Ok((generation, lease, mount))
}

pub fn resolve(
    authority: &Value,
    command: &Value,
    material: &Value,
    index: usize,
    verified_source: &[u8],
) -> Result<Pinned> {
    let b = binding(authority, command, material, index)?;
    let g = &authority["generation"];
    let object_id = name(&b["object_id"])?;
    let d = &g["objects"][object_id];
    need(
        verified_source.len() as u64 == n(&d["source_size"])?
            && raw_digest(verified_source) == s(&d["source_sha256"])?
            && expected_verity(verified_source) == s(&d["verity_digest"])?,
        "verity_independent_expected_mismatch",
    )?;
    let p = &authority["policy"];
    let (generation, lease, mount) = active_generation(authority)?;
    let mut executable = regular(
        &generation,
        object_id,
        object_mode(p)?,
        Some(&authority["physical"]["objects"][object_id]),
    )?;
    filesystem(&executable, s(&p["filesystem_uuid"])?)?;
    need(
        executable.metadata().map_err(err)?.len() == n(&d["source_size"])?
            && measure(&executable)? == s(&d["verity_digest"])?,
        "verity_digest_mismatch",
    )?;
    // Read through verity to detect data/tree corruption before possible-start.
    need(
        raw_digest(&bytes(&mut executable, LIMIT)?) == s(&d["source_sha256"])?,
        "verity_data_mismatch",
    )?;
    let stable = stable_policy(p);
    let mut evidence = json!({"schema":if stable { "climax.execution-observation/2" } else { "climax.execution-observation/1" }, "binding":b,
        "filesystem_uuid":p["filesystem_uuid"],"generation":identity(&generation)?,
        "object":identity(&executable)?, "measured_verity_digest":d["verity_digest"]});
    if stable {
        need(crate::workload::current_material_mount(&executable).map_err(err)? == mount, "verity_current_mount")?;
        evidence["mount"] = mount;
        crate::workload::validate_stable_material_observation(&evidence).map_err(err)?;
    }
    Ok(Pinned {
        executable,
        evidence,
        _lease: lease,
    })
}

pub fn validate_observation(
    value: &Value,
    command: &Value,
    material: &Value,
    index: usize,
    authority: &Value,
) -> Result<()> {
    let stable = stable_policy(&authority["policy"]);
    let mut fields = vec!["schema", "binding", "filesystem_uuid", "generation", "object", "measured_verity_digest"];
    if stable { fields.push("mount"); }
    keys(value, &fields)?;
    need(value["schema"] == if stable { "climax.execution-observation/2" } else { "climax.execution-observation/1" }, "verity_observation_version")?;
    if stable { crate::workload::validate_stable_material_observation(value).map_err(err)?; }
    validate_authority(authority)?;
    // Historical physical observations bind to their original T0 material
    // commitment, never to today's activation. New launches are checked against
    // the exact current external authority by resolve() before consumption.
    validate_material(material, index)?;
    let b = &value["binding"];
    keys(
        b,
        &[
            "schema",
            "store_id",
            "generation_id",
            "generation_sha256",
            "candidate_sha256",
            "activation_sha256",
            "object_id",
            "source_sha256",
            "source_size",
            "role",
            "verity",
            "verity_digest",
            "policy_sha256",
            "filesystem_uuid",
            "physical_generation",
            "physical_object",
        ],
    )?;
    need(
        b["schema"] == material_version(authority)
            && material["ref"] == format!("{}/{index}", material_version(authority))
            && hash(b)? == s(&material["digest"])?,
        "verity_observation_commitment",
    )?;
    for key in ["store_id", "generation_id", "object_id"] {
        name(&b[key])?;
    }
    for key in [
        "generation_sha256",
        "candidate_sha256",
        "activation_sha256",
        "policy_sha256",
    ] {
        validate(&b[key], "digest")?;
    }
    descriptor(
        &json!({"source_sha256":b["source_sha256"],"source_size":b["source_size"],
        "role":b["role"],"verity":b["verity"],"verity_digest":b["verity_digest"]}),
    )?;
    let p = &authority["policy"];
    validate_material_identity(&b["physical_generation"], p)?;
    validate_material_identity(&b["physical_object"], p)?;
    need(
        b["source_sha256"] == command["executable_digest"]
            && b["role"]
                == if command["kind"] == "exec" {
                    "executable"
                } else {
                    "interpreter"
                }
            && b["store_id"] == p["store_id"]
            && b["policy_sha256"] == hash(p)?
            && b["filesystem_uuid"] == p["filesystem_uuid"]
            && (stable || (b["physical_generation"]["device"] == p["root_identity"]["device"]
                && b["physical_object"]["device"] == p["root_identity"]["device"]))
            && b["physical_generation"]["mode"] == 0o700
            && b["physical_object"]["mode"] == object_mode(p)?
            && value["filesystem_uuid"] == b["filesystem_uuid"]
            && (stable || (value["generation"] == b["physical_generation"]
                && value["object"] == b["physical_object"]))
            && value["measured_verity_digest"] == b["verity_digest"],
        "verity_observation_binding",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stable_fixture() -> (Value, Value, Value, Value) {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let physical = |inode, mode| json!({"filesystem_uuid":"f".repeat(32),"inode":inode,"uid":uid,"gid":gid,"mode":mode});
        let root = physical(12, 0o700);
        let generation = physical(20, 0o700);
        let object = physical(21, 0o555);
        let marker = physical(22, 0o400);
        let control = json!({"device":99,"inode":90,"uid":uid,"gid":gid,"mode":0o700});
        let lease = json!({"device":99,"inode":91,"uid":uid,"gid":gid,"mode":0o600});
        let descriptor = json!({"source_sha256":raw_digest(b"fixture"),"source_size":7,"role":"executable",
            "verity":{"version":1,"algorithm":"sha256","block_size":4096,"salt_hex":""},"verity_digest":expected_verity(b"fixture")});
        let authority = json!({"schema":"climax.execution-authority/2","root":"/material/store","control":"/external/control",
            "policy":{"schema":"climax.execution-store/3","store_id":"test","filesystem_profile":"ext4-verity-v1",
                "filesystem_uuid":"f".repeat(32),"root_identity":root,"control_identity":control,"lease_identity":lease,"object_mode":0o555},
            "head_sha256":"a".repeat(64),"sequence":2,
            "generation":{"schema":"climax.execution-generation/1","store_id":"test","generation_id":"g1","candidate_sha256":"b".repeat(64),"compatibility":"test","objects":{"tool":descriptor}},
            "physical":{"generation":generation,"manifest":marker,"objects":{"tool":object}}});
        let command = json!({"kind":"exec","executable_digest":descriptor["source_sha256"]});
        let mut b = descriptor;
        for (k,v) in json!({"schema":"climax.execution-binding/2","store_id":"test","generation_id":"g1",
            "generation_sha256":hash(&authority["generation"]).unwrap(),"candidate_sha256":"b".repeat(64),
            "activation_sha256":"a".repeat(64),"object_id":"tool","policy_sha256":hash(&authority["policy"]).unwrap(),
            "filesystem_uuid":"f".repeat(32),"physical_generation":generation,"physical_object":object}).as_object().unwrap() {
            b[k] = v.clone();
        }
        let material = json!({"ref":"climax.execution-binding/2/0","digest":hash(&b).unwrap()});
        (authority, command, material, b)
    }

    #[test]
    fn explicit_script_uses_interpreter_binding_without_reclassifying_exec() {
        let (mut authority, mut command, _, mut expected) = stable_fixture();
        authority["generation"]["objects"]["tool"]["role"] = json!("interpreter");
        expected["role"] = json!("interpreter");
        expected["generation_sha256"] = json!(hash(&authority["generation"]).unwrap());
        let material = json!({"ref":"climax.execution-binding/2/0","digest":hash(&expected).unwrap()});
        let unchanged = canonical(&authority).unwrap();
        // Same source hash and physical material are insufficient for an exec
        // invocation: role remains part of the authenticated commitment.
        assert_eq!(binding(&authority,&command,&material,0).unwrap_err().to_string(), "verity_plan_binding");
        command["kind"] = json!("script");
        assert_eq!(binding(&authority,&command,&material,0).unwrap(), expected);
        assert_eq!(canonical(&authority).unwrap(), unchanged);
        let mut corrupt = material.clone(); corrupt["digest"] = json!("0".repeat(64));
        assert_eq!(binding(&authority,&command,&corrupt,0).unwrap_err().to_string(), "verity_plan_binding");
        let mut wrong = command.clone(); wrong["executable_digest"] = json!("0".repeat(64));
        assert_eq!(binding(&authority,&wrong,&material,0).unwrap_err().to_string(), "verity_plan_binding");
        let mut changed_physical = authority.clone();
        changed_physical["physical"]["objects"]["tool"]["inode"] = json!(999);
        assert!(binding(&changed_physical,&command,&material,0).is_err());
        let mut changed_head = authority.clone(); changed_head["head_sha256"] = json!("c".repeat(64));
        assert!(binding(&changed_head,&command,&material,0).is_err());
        let mut wrong_role = authority.clone();
        wrong_role["generation"]["objects"]["tool"]["role"] = json!("executable");
        assert!(binding(&wrong_role,&command,&material,0).is_err());
    }

    fn observation(b: &Value, device: u64, mount: &str, boot: &str) -> Value {
        let current = |stable: &Value| {
            let mut value = stable.clone();
            value.as_object_mut().unwrap().remove("filesystem_uuid");
            value["device"] = json!(device); value
        };
        json!({"schema":"climax.execution-observation/2","binding":b,"filesystem_uuid":b["filesystem_uuid"],
            "generation":current(&b["physical_generation"]),"object":current(&b["physical_object"]),
            "measured_verity_digest":b["verity_digest"],"mount":{"device":device,"mount_id":mount,"boot_id":boot}})
    }

    #[test]
    fn stable_material_keeps_commitment_and_replays_history_across_loop_reassignment() {
        let (a,c,m,b) = stable_fixture();
        let committed = canonical(&a).unwrap();
        assert_eq!(binding(&a,&c,&m,0).unwrap(), b);
        let first = observation(&b, 1796, "100", "00000000-0000-4000-8000-000000000001");
        let next = observation(&b, 1803, "201", "00000000-0000-4000-8000-000000000002");
        assert_ne!(first["mount"], next["mount"]);
        for historical in [first.clone(), next, first] {
            validate_observation(&historical,&c,&m,0,&a).unwrap();
            assert_eq!(binding(&a,&c,&m,0).unwrap(), b);
            assert_eq!(canonical(&a).unwrap(), committed);
        }
    }

    #[test]
    fn stable_material_rejects_mixed_versions_and_changed_stable_identity() {
        let (a,c,m,b) = stable_fixture();
        for (path,value) in [("/schema",json!("climax.execution-authority/1")),
            ("/policy/schema",json!("climax.execution-store/2")),
            ("/policy/root_identity/filesystem_uuid",json!("e".repeat(32))),
            ("/physical/objects/tool/filesystem_uuid",json!("e".repeat(32)))] {
            let mut bad=a.clone(); *bad.pointer_mut(path).unwrap()=value;
            assert!(validate_authority(&bad).is_err(), "{path}");
        }
        let mut wrong=m.clone();wrong["ref"]=json!("climax.execution-binding/1/0");
        assert!(binding(&a,&c,&wrong,0).is_err());
        let value=observation(&b,1796,"100","00000000-0000-4000-8000-000000000001");
        for (path,change) in [("/schema",json!("climax.execution-observation/1")),
            ("/object/device",json!(1803)),("/object/inode",json!(99)),("/object/uid",json!(0)),
            ("/object/mode",json!(0o755)),("/generation/inode",json!(99)),("/filesystem_uuid",json!("e".repeat(32))),
            ("/mount/mount_id",json!("0100")),("/mount/boot_id",json!("stale")),("/mount/device",json!(99))] {
            let mut bad=value.clone(); *bad.pointer_mut(path).unwrap()=change;
            assert!(validate_observation(&bad,&c,&m,0,&a).is_err(),"{path}");
        }
    }

    #[test]
    fn separated_mode_is_explicit_and_never_reinterprets_v1() {
        assert_eq!(object_mode(&json!({"schema":"climax.execution-store/1"})).unwrap(), 0o500);
        assert_eq!(object_mode(&json!({"schema":"climax.execution-store/2","object_mode":0o555})).unwrap(), 0o555);
        for mode in [0o500,0o700,0o777,0o4755] {
            assert!(object_mode(&json!({"schema":"climax.execution-store/2","object_mode":mode})).is_err());
        }
        assert_eq!(object_mode(&json!({"schema":"climax.execution-store/3","object_mode":0o555})).unwrap(), 0o555);
        assert!(object_mode(&json!({"schema":"climax.execution-store/4","object_mode":0o555})).is_err());
    }

    #[test]
    fn descriptor_known_answers() {
        assert_eq!(
            expected_verity(b""),
            "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95"
        );
    }
    #[test]
    fn hostile_names() {
        for value in ["", ".", "..", "a/b", "a\\b", "A", "-a", "a\0b", "a\nb", "λ"] {
            assert!(name(&json!(value)).is_err());
        }
        assert!(name(&json!("generation-001")).is_ok());
    }
}

