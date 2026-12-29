//! M15 inactive, fixture-root-only package, update, rollback, and uninstall mechanics.
//!
//! The crate never installs a service or selects a host runtime. Every mutating
//! operation requires a task-owned fixture-root marker and only changes paths
//! below that root. Network transports and unsafe TUF expiry bypasses are absent.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use tough::{ExpirationEnforcement, FilesystemTransport, IntoVec, RepositoryLoader, TargetName};
use url::Url;

const FIXTURE_MARKER: &str = ".climax-m15-fixture-root";
/// Accepts the 122,678,944-byte verified Node 24.20.0 arm64 executable while
/// retaining a finite per-file inventory bound for fixture and bundle sources.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Fail-closed M15 error. Strings are stable rejection categories for evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error(&'static str);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
fn fail<T>(message: &'static str) -> Result<T> {
    Err(Error(message))
}
fn need(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { fail(message) }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Provenance {
    pub source_revision: String,
    pub cargo_lock_sha256: String,
    pub dependency_graph_sha256: String,
    /// Digest of the immutable bundle payload inventory. This is computed
    /// from the manifest, never accepted from a packager.
    pub artifact_payload_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeRuntime {
    pub version: String,
    pub executable: String,
    pub executable_sha256: String,
    /// `verified_tuf` is reserved for a target accepted through `verify_tuf_repository`.
    /// `verified_toolchain` denotes an independently verified private build input.
    /// `synthetic_fixture` is admissible only in a test-only bundle and is never activatable.
    pub origin: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackageFile {
    pub path: String,
    pub mode: u32,
    pub role: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BundleInput {
    pub release: String,
    pub platform: String,
    pub profile: String,
    pub platform_status: String,
    pub fixture_only: bool,
    pub node: NodeRuntime,
    pub files: Vec<PackageFile>,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManifestFile {
    pub path: String,
    pub mode: u32,
    pub role: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BundleManifest {
    pub schema: String,
    pub release: String,
    pub platform: String,
    pub profile: String,
    pub platform_status: String,
    pub immutable: bool,
    pub fixture_only: bool,
    pub node: NodeRuntime,
    pub files: Vec<ManifestFile>,
    pub layout: BundleLayout,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BundleLayout {
    pub bundle_root: String,
    pub staging_root: String,
    pub state_root: String,
    pub trust_root: String,
    pub service_root: String,
}

impl BundleLayout {
    fn fixed(release: &str) -> Result<Self> {
        safe_segment(release)?;
        Ok(Self {
            bundle_root: format!("versions/{release}"),
            staging_root: format!("staging/{release}"),
            state_root: "state".into(),
            trust_root: "trust".into(),
            service_root: "service".into(),
        })
    }
    fn validate(&self) -> Result<()> {
        for value in [
            &self.bundle_root,
            &self.staging_root,
            &self.state_root,
            &self.trust_root,
            &self.service_root,
        ] {
            safe_relative(value)?;
        }
        need(
            self.bundle_root != self.staging_root
                && self.state_root != self.trust_root
                && !self.state_root.starts_with("versions/")
                && !self.trust_root.starts_with("versions/")
                && !self.service_root.starts_with("versions/"),
            "mutable_domain_overlap",
        )
    }
}

fn safe_segment(value: &str) -> Result<()> {
    need(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "unsafe_release",
    )
}
fn safe_relative(value: &str) -> Result<()> {
    need(
        !value.is_empty() && value.len() <= 512 && !value.contains('\\'),
        "unsafe_package_path",
    )?;
    let path = Path::new(value);
    need(
        !path.is_absolute() && path.components().all(|c| matches!(c, Component::Normal(_))),
        "unsafe_package_path",
    )
}
fn root(root: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(root).map_err(|_| Error("fixture_root_missing"))?;
    need(
        root.is_absolute() && metadata.is_dir() && !metadata.file_type().is_symlink(),
        "unsafe_fixture_root",
    )
}
fn child(root_path: &Path, relative: &str) -> Result<PathBuf> {
    root(root_path)?;
    safe_relative(relative)?;
    Ok(root_path.join(relative))
}
fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn inventory_sha256<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_value(value)
        .and_then(|value| serde_json::to_vec(&value))
        .map(|bytes| sha(&bytes))
        .map_err(|_| Error("artifact_binding_invalid"))
}
fn sha256_hex(value: &str, error: &'static str) -> Result<()> {
    need(
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        error,
    )
}
fn read_regular(path: &Path, max: u64) -> Result<(Vec<u8>, u32)> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Error("owned_path_missing"))?;
    need(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.nlink() == 1
            && metadata.len() <= max,
        "unsafe_package_file",
    )?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .map_err(|_| Error("owned_path_unreadable"))?
        .read_to_end(&mut bytes)
        .map_err(|_| Error("owned_path_unreadable"))?;
    need(bytes.len() as u64 == metadata.len(), "short_owned_path")?;
    Ok((bytes, metadata.mode() & 0o777))
}
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| Error("fixture_write_failed"))?;
    file.write_all(bytes)
        .map_err(|_| Error("fixture_write_failed"))?;
    file.sync_all().map_err(|_| Error("fixture_write_failed"))
}
fn replace_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp = path.with_extension("m15-new");
    if temp.exists() {
        return fail("stale_atomic_write");
    }
    write_new(&temp, bytes, 0o600)?;
    fs::rename(&temp, path).map_err(|_| Error("fixture_rename_failed"))
}

/// Creates the explicit marker required before any fixture-only mutation.
pub fn prepare_fixture_root(root_path: &Path) -> Result<()> {
    need(root_path.is_absolute(), "unsafe_fixture_root")?;
    fs::create_dir_all(root_path).map_err(|_| Error("fixture_root_create_failed"))?;
    fs::set_permissions(root_path, fs::Permissions::from_mode(0o700))
        .map_err(|_| Error("fixture_root_create_failed"))?;
    let marker = root_path.join(FIXTURE_MARKER);
    if marker.exists() {
        return fail("fixture_marker_exists");
    }
    write_new(&marker, b"climax.m15-fixture-root/1\n", 0o600)
}
fn fixture_root(root_path: &Path) -> Result<()> {
    root(root_path)?;
    let (marker, mode) = read_regular(&root_path.join(FIXTURE_MARKER), 128)?;
    need(
        marker == b"climax.m15-fixture-root/1\n" && mode == 0o600,
        "fixture_marker_invalid",
    )
}

fn collect_source_paths(
    root_path: &Path,
    directory: &Path,
    found: &mut BTreeSet<String>,
) -> Result<()> {
    for entry in fs::read_dir(directory).map_err(|_| Error("package_tree_unreadable"))? {
        let entry = entry.map_err(|_| Error("package_tree_unreadable"))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|_| Error("package_tree_unreadable"))?;
        if metadata.file_type().is_symlink() {
            return fail("unsafe_package_tree");
        }
        if metadata.is_dir() {
            collect_source_paths(root_path, &path, found)?;
            continue;
        }
        need(
            metadata.is_file() && metadata.nlink() == 1,
            "unsafe_package_tree",
        )?;
        let relative = path
            .strip_prefix(root_path)
            .map_err(|_| Error("unsafe_package_tree"))?
            .to_str()
            .ok_or(Error("unsafe_package_tree"))?;
        safe_relative(relative)?;
        need(found.insert(relative.into()), "unsafe_package_tree")?;
    }
    Ok(())
}
fn validate_bundle_input(input: &BundleInput) -> Result<()> {
    safe_segment(&input.release)?;
    need(input.node.version == "24.20.0", "node_version_unpinned")?;
    safe_relative(&input.node.executable)?;
    need(
        input.node.executable == "runtime/node/bin/node",
        "node_layout_invalid",
    )?;
    need(
        matches!(
            input.node.origin.as_str(),
            "verified_tuf" | "verified_toolchain" | "synthetic_fixture"
        ),
        "node_origin_invalid",
    )?;
    need(
        !(input.node.origin == "synthetic_fixture" && !input.fixture_only),
        "synthetic_node_not_activatable",
    )?;
    match input.platform.as_str() {
        "linux" => need(
            input.profile != "climax-linux-restricted-oci-v1",
            "q10_crun_1_29_1_not_shippable",
        )?,
        "macos" => need(
            input.platform_status == "unqualified_disabled" && input.fixture_only,
            "q11_macos_unqualified",
        )?,
        _ => return fail("unsupported_package_platform"),
    }
    need(!input.files.is_empty(), "package_file_set_empty")
}

/// Deterministically inventories an immutable bundle from regular source files.
pub fn build_bundle(source_root: &Path, input: &BundleInput) -> Result<BundleManifest> {
    root(source_root)?;
    validate_bundle_input(input)?;
    let mut expected_paths = BTreeSet::new();
    for file in &input.files {
        safe_relative(&file.path)?;
        need(
            expected_paths.insert(file.path.clone()),
            "duplicate_package_path",
        )?;
    }
    let mut actual_paths = BTreeSet::new();
    collect_source_paths(source_root, source_root, &mut actual_paths)?;
    need(actual_paths == expected_paths, "package_tree_mismatch")?;
    let mut files = Vec::with_capacity(input.files.len());
    let mut node_seen = false;
    for file in &input.files {
        let (bytes, mode) = read_regular(&child(source_root, &file.path)?, MAX_FILE_BYTES)?;
        need(mode == file.mode, "package_mode_mismatch")?;
        if file.path == input.node.executable {
            node_seen = true;
            need(
                mode & 0o111 != 0 && sha(&bytes) == input.node.executable_sha256,
                "node_identity_mismatch",
            )?;
        }
        files.push(ManifestFile {
            path: file.path.clone(),
            mode,
            role: file.role.clone(),
            bytes: bytes.len() as u64,
            sha256: sha(&bytes),
        });
    }
    need(node_seen, "private_node_missing")?;
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let layout = BundleLayout::fixed(&input.release)?;
    layout.validate()?;
    let mut manifest = BundleManifest {
        schema: "climax.m15-bundle/1".into(),
        release: input.release.clone(),
        platform: input.platform.clone(),
        profile: input.profile.clone(),
        platform_status: input.platform_status.clone(),
        immutable: true,
        fixture_only: input.fixture_only,
        node: input.node.clone(),
        files,
        layout,
        provenance: input.provenance.clone(),
    };
    need(
        manifest.provenance.artifact_payload_sha256.is_empty(),
        "artifact_payload_digest_supplied",
    )?;
    manifest.provenance.artifact_payload_sha256 = artifact_payload_digest(&manifest)?;
    Ok(manifest)
}
pub fn artifact_payload_digest(manifest: &BundleManifest) -> Result<String> {
    let value = serde_json::json!({
        "schema": manifest.schema,
        "release": manifest.release,
        "platform": manifest.platform,
        "profile": manifest.profile,
        "platform_status": manifest.platform_status,
        "immutable": manifest.immutable,
        "fixture_only": manifest.fixture_only,
        "node": manifest.node,
        "files": manifest.files,
        "layout": manifest.layout,
    });
    let bytes = serde_json::to_vec(&value).map_err(|_| Error("bundle_manifest_invalid"))?;
    Ok(sha(&bytes))
}
fn validate_manifest(manifest: &BundleManifest) -> Result<()> {
    need(
        manifest.schema == "climax.m15-bundle/1" && manifest.immutable && manifest.fixture_only,
        "bundle_manifest_invalid",
    )?;
    safe_segment(&manifest.release)?;
    validate_bundle_input(&BundleInput {
        release: manifest.release.clone(),
        platform: manifest.platform.clone(),
        profile: manifest.profile.clone(),
        platform_status: manifest.platform_status.clone(),
        fixture_only: manifest.fixture_only,
        node: manifest.node.clone(),
        files: manifest
            .files
            .iter()
            .map(|file| PackageFile {
                path: file.path.clone(),
                mode: file.mode,
                role: file.role.clone(),
            })
            .collect(),
        provenance: manifest.provenance.clone(),
    })?;
    manifest.layout.validate()?;
    need(
        manifest.layout == BundleLayout::fixed(&manifest.release)?,
        "bundle_layout_not_canonical",
    )?;
    let mut files = BTreeSet::new();
    let mut node_seen = false;
    for file in &manifest.files {
        safe_relative(&file.path)?;
        need(files.insert(file.path.clone()), "duplicate_package_path")?;
        need(file.bytes <= MAX_FILE_BYTES, "package_file_too_large")?;
        sha256_hex(&file.sha256, "package_digest_invalid")?;
        if file.path == manifest.node.executable {
            node_seen = true;
            need(
                file.sha256 == manifest.node.executable_sha256 && file.mode & 0o111 != 0,
                "node_identity_mismatch",
            )?;
        }
    }
    need(node_seen, "private_node_missing")?;
    sha256_hex(&manifest.provenance.cargo_lock_sha256, "provenance_invalid")?;
    sha256_hex(
        &manifest.provenance.dependency_graph_sha256,
        "provenance_invalid",
    )?;
    need(
        !manifest.provenance.source_revision.is_empty(),
        "provenance_invalid",
    )?;
    need(
        manifest.provenance.artifact_payload_sha256 == artifact_payload_digest(manifest)?,
        "artifact_payload_binding_invalid",
    )
}

fn validate_payload_tree(source_root: &Path, manifest: &BundleManifest) -> Result<()> {
    root(source_root)?;
    validate_manifest(manifest)?;
    let mut actual = BTreeSet::new();
    collect_source_paths(source_root, source_root, &mut actual)?;
    let expected = manifest
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect::<BTreeSet<_>>();
    need(actual == expected, "sealed_payload_tree_mismatch")?;
    for file in &manifest.files {
        let (bytes, mode) = read_regular(&child(source_root, &file.path)?, MAX_FILE_BYTES)?;
        need(
            mode == file.mode && bytes.len() as u64 == file.bytes && sha(&bytes) == file.sha256,
            "sealed_payload_substitution",
        )?;
    }
    Ok(())
}
pub fn manifest_bytes(manifest: &BundleManifest) -> Result<Vec<u8>> {
    validate_manifest(manifest)?;
    serde_json::to_vec(manifest).map_err(|_| Error("bundle_manifest_invalid"))
}
pub fn manifest_digest(manifest: &BundleManifest) -> Result<String> {
    Ok(sha(&manifest_bytes(manifest)?))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DependencyIdentity {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: String,
    pub license: String,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Sbom {
    pub schema: String,
    pub bundle_sha256: String,
    pub dependencies: Vec<DependencyIdentity>,
}
/// Produces a stable source/build-bound dependency record and rejects incomplete identities.
#[allow(dead_code)]
#[cfg(test)]
fn generate_legacy_fixture_sbom(
    manifest: &BundleManifest,
    dependencies: &[DependencyIdentity],
) -> Result<Sbom> {
    let mut dependencies = dependencies.to_vec();
    dependencies.sort_by(|left, right| {
        (left.name.as_str(), left.version.as_str())
            .cmp(&(right.name.as_str(), right.version.as_str()))
    });
    let mut seen = BTreeSet::new();
    for dependency in &dependencies {
        need(
            !dependency.name.is_empty()
                && !dependency.version.is_empty()
                && dependency.source == "registry+https://github.com/rust-lang/crates.io-index"
                && dependency.checksum.len() == 64
                && !dependency.license.is_empty(),
            "sbom_dependency_incomplete",
        )?;
        need(
            seen.insert((dependency.name.clone(), dependency.version.clone())),
            "sbom_dependency_duplicate",
        )?;
    }
    Ok(Sbom {
        schema: "climax.m15-sbom/1".into(),
        bundle_sha256: manifest_digest(manifest)?,
        dependencies,
    })
}
#[allow(dead_code)]
fn sbom_bytes(sbom: &Sbom) -> Result<Vec<u8>> {
    serde_json::to_vec(sbom).map_err(|_| Error("sbom_invalid"))
}

/// Release-specific qualification policy, generated from the complete locked
/// Cargo/npm archives, installed payload, private runtime and build inventory.
/// Changes require regenerating and reviewing this source-controlled policy;
/// a TUF signer cannot weaken the expected inventory with a caller subset.
const QUALIFIED_INVENTORY_SHA256: &str =
    "2297dbed097788261a04f87601a5aa4102dd4b6e7fce8c72e63560d51a1335ee";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBoundSbom {
    pub schema: String,
    pub bundle_sha256: String,
    pub artifact_payload_sha256: String,
    pub inventory_sha256: String,
    pub inventory: Value,
}
fn validate_artifact_bound_sbom(manifest: &BundleManifest, sbom: &ArtifactBoundSbom) -> Result<()> {
    let expected = &sbom.inventory;
    let inventory_digest = inventory_sha256(expected)?;
    need(
        inventory_digest == QUALIFIED_INVENTORY_SHA256,
        "sealed_inventory_omission_or_substitution",
    )?;
    need(
        expected["native_build_complete"] == true,
        "qualified_native_build_incomplete",
    )?;
    let expected_files: Vec<ManifestFile> =
        serde_json::from_value(expected["payload_files"].clone())
            .map_err(|_| Error("qualified_inventory_invalid"))?;
    need(
        manifest.files == expected_files,
        "sealed_inventory_payload_mismatch",
    )?;
    need(
        sbom.schema == "climax.m15-artifact-sbom/2"
            && sbom.bundle_sha256 == manifest_digest(manifest)?
            && sbom.artifact_payload_sha256 == artifact_payload_digest(manifest)?
            && sbom.inventory_sha256 == inventory_digest
            && manifest.provenance.dependency_graph_sha256 == inventory_digest
            && manifest.provenance.cargo_lock_sha256 == expected["cargo_lock_sha256"]
            && manifest.provenance.source_revision == expected["build_source_sha256"]
            && manifest.node.executable_sha256 == expected["private_node"]["node_binary_sha256"]
            && manifest.node.origin == "verified_toolchain",
        "sealed_artifact_binding_invalid",
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DurableFloor {
    pub schema_version: u64,
    pub owner_claim_high_water: u64,
    pub trust_metadata_version: u64,
    pub effect_sequence: u64,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BinaryCompatibility {
    pub minimum_schema_version: u64,
    pub maximum_schema_version: u64,
    pub supports_owner_claim_high_water: u64,
    pub supports_trust_metadata_version: u64,
    pub supports_effect_sequence: u64,
}
/// A target binary may only consume the current durable floor; this never rewrites it.
pub fn require_compatible_binary(floor: &DurableFloor, binary: &BinaryCompatibility) -> Result<()> {
    need(
        binary.minimum_schema_version <= floor.schema_version
            && floor.schema_version <= binary.maximum_schema_version,
        "schema_rollback_incompatible",
    )?;
    need(
        floor.owner_claim_high_water <= binary.supports_owner_claim_high_water,
        "owner_claim_rollback_incompatible",
    )?;
    need(
        floor.trust_metadata_version <= binary.supports_trust_metadata_version,
        "trust_rollback_incompatible",
    )?;
    need(
        floor.effect_sequence <= binary.supports_effect_sequence,
        "effect_history_rollback_incompatible",
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ActivationReceipt {
    pub release: String,
    pub manifest_sha256: String,
    pub state_changed: bool,
}
#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ActivationIntent {
    release: String,
    manifest_sha256: String,
}
/// Writes a test-only staged bundle below a marked fixture root.
#[allow(dead_code)]
fn stage_fixture_bundle(root_path: &Path, manifest: &BundleManifest) -> Result<()> {
    fixture_root(root_path)?;
    need(manifest.fixture_only, "fixture_bundle_required")?;
    let staging = child(root_path, &manifest.layout.staging_root)?;
    fs::create_dir_all(&staging).map_err(|_| Error("fixture_stage_create_failed"))?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))
        .map_err(|_| Error("fixture_stage_create_failed"))?;
    write_new(
        &staging.join("manifest.json"),
        &manifest_bytes(manifest)?,
        0o600,
    )
}
/// Activates only a synthetic bundle in a marked fixture root. It never starts a service.
#[allow(dead_code)]
fn activate_fixture_bundle(
    root_path: &Path,
    manifest: &BundleManifest,
    floor: &DurableFloor,
    binary: &BinaryCompatibility,
) -> Result<ActivationReceipt> {
    fixture_root(root_path)?;
    need(manifest.fixture_only, "fixture_bundle_required")?;
    require_compatible_binary(floor, binary)?;
    let staged = child(root_path, &manifest.layout.staging_root)?;
    let expected = manifest_bytes(manifest)?;
    let (actual, _) = read_regular(&staged.join("manifest.json"), MAX_FILE_BYTES)?;
    need(actual == expected, "staged_manifest_substitution")?;
    let version = child(root_path, &manifest.layout.bundle_root)?;
    if version.exists() {
        return fail("immutable_release_exists");
    }
    let versions = root_path.join("versions");
    fs::create_dir_all(&versions).map_err(|_| Error("fixture_stage_create_failed"))?;
    let intent = root_path.join("activation.intent");
    let manifest_sha256 = sha(&expected);
    let intent_bytes = serde_json::to_vec(&ActivationIntent {
        release: manifest.release.clone(),
        manifest_sha256: manifest_sha256.clone(),
    })
    .map_err(|_| Error("activation_intent_invalid"))?;
    write_new(&intent, &intent_bytes, 0o600)?;
    fs::rename(&staged, &version).map_err(|_| Error("fixture_rename_failed"))?;
    replace_atomic(&root_path.join("active"), manifest.release.as_bytes())?;
    fs::remove_file(intent).map_err(|_| Error("fixture_cleanup_failed"))?;
    Ok(ActivationReceipt {
        release: manifest.release.clone(),
        manifest_sha256,
        state_changed: false,
    })
}
/// Completes only the idempotent pointer write after an interrupted fixture activation.
#[allow(dead_code)]
fn recover_fixture_activation(root_path: &Path) -> Result<()> {
    fixture_root(root_path)?;
    let intent_path = root_path.join("activation.intent");
    let (intent_bytes, _) = read_regular(&intent_path, 4096)?;
    let intent: ActivationIntent =
        serde_json::from_slice(&intent_bytes).map_err(|_| Error("activation_intent_invalid"))?;
    safe_segment(&intent.release)?;
    need(
        intent.manifest_sha256.len() == 64,
        "activation_intent_invalid",
    )?;
    let version = root_path.join("versions").join(&intent.release);
    let metadata =
        fs::symlink_metadata(&version).map_err(|_| Error("activation_recovery_unproven"))?;
    need(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "activation_recovery_unproven",
    )?;
    let (manifest, _) = read_regular(&version.join("manifest.json"), MAX_FILE_BYTES)?;
    need(
        sha(&manifest) == intent.manifest_sha256,
        "activation_recovery_unproven",
    )?;
    replace_atomic(&root_path.join("active"), intent.release.as_bytes())?;
    fs::remove_file(intent_path).map_err(|_| Error("fixture_cleanup_failed"))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct OwnedResource {
    pub path: String,
    pub mode: u32,
    pub sha256: String,
    pub retain: bool,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UninstallReport {
    pub removed: Vec<String>,
    pub retained: Vec<String>,
}
/// Removes only prevalidated exact owned files. State, trust, and evidence can be retained.
#[allow(dead_code)]
fn uninstall_fixture(root_path: &Path, resources: &[OwnedResource]) -> Result<UninstallReport> {
    fixture_root(root_path)?;
    let mut resources = resources.to_vec();
    resources.sort_by(|left, right| left.path.cmp(&right.path));
    let mut seen = BTreeSet::new();
    let mut removals = Vec::new();
    let mut retained = Vec::new();
    for resource in &resources {
        safe_relative(&resource.path)?;
        need(
            seen.insert(resource.path.clone()),
            "duplicate_owned_resource",
        )?;
        let path = child(root_path, &resource.path)?;
        let (bytes, mode) = read_regular(&path, MAX_FILE_BYTES)?;
        need(
            mode == resource.mode && sha(&bytes) == resource.sha256,
            "owned_resource_identity_changed",
        )?;
        if resource.retain {
            retained.push(resource.path.clone());
        } else {
            removals.push(path);
        }
    }
    let removed = removals
        .iter()
        .map(|path| {
            path.strip_prefix(root_path)
                .unwrap_or(path)
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    for path in removals {
        fs::remove_file(path).map_err(|_| Error("owned_resource_remove_failed"))?;
    }
    Ok(UninstallReport { removed, retained })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrustFloor {
    pub root: u64,
    pub timestamp: u64,
    pub snapshot: u64,
    pub targets: u64,
}
/// Rejects TUF metadata rollback and a fully unchanged update attempt (freeze).
pub fn advance_trust_floor(previous: &TrustFloor, next: &TrustFloor) -> Result<()> {
    need(
        next.root >= previous.root
            && next.timestamp >= previous.timestamp
            && next.snapshot >= previous.snapshot
            && next.targets >= previous.targets,
        "tuf_metadata_rollback",
    )?;
    need(next != previous, "tuf_metadata_freeze")
}
/// Verifies a repository exclusively through Tough's filesystem transport with expiry enforcement enabled.
async fn load_tuf_repository(
    root_metadata: &Path,
    metadata_dir: &Path,
    targets_dir: &Path,
    datastore: &Path,
) -> Result<tough::Repository> {
    let root_metadata = tokio::fs::read(root_metadata)
        .await
        .map_err(|_| Error("tuf_root_missing"))?;
    load_tuf_repository_bytes(&root_metadata, metadata_dir, targets_dir, datastore).await
}
/// Loads TUF from an already trusted root. Callers that have updater state must
/// use this form so a supplied root file cannot replace the persisted trust anchor.
async fn load_tuf_repository_bytes(
    root_metadata: &[u8],
    metadata_dir: &Path,
    targets_dir: &Path,
    datastore: &Path,
) -> Result<tough::Repository> {
    let metadata =
        Url::from_directory_path(metadata_dir).map_err(|_| Error("tuf_metadata_url_invalid"))?;
    let targets =
        Url::from_directory_path(targets_dir).map_err(|_| Error("tuf_targets_url_invalid"))?;
    RepositoryLoader::new(&root_metadata, metadata, targets)
        .transport(FilesystemTransport)
        .datastore(datastore)
        .expiration_enforcement(ExpirationEnforcement::Safe)
        .load()
        .await
        .map_err(|_| Error("tuf_verification_failed"))
}
/// Authenticates a named filesystem target through the signed TUF metadata before returning bytes.
pub async fn verify_tuf_target(
    root_metadata: &Path,
    metadata_dir: &Path,
    targets_dir: &Path,
    datastore: &Path,
    target_name: &str,
) -> Result<Vec<u8>> {
    safe_relative(target_name)?;
    let repository =
        load_tuf_repository(root_metadata, metadata_dir, targets_dir, datastore).await?;
    let target_name = TargetName::new(target_name).map_err(|_| Error("tuf_target_name_invalid"))?;
    let target = repository
        .read_target(&target_name)
        .await
        .map_err(|_| Error("tuf_target_verification_failed"))?
        .ok_or(Error("tuf_target_missing"))?;
    target
        .into_vec()
        .await
        .map_err(|_| Error("tuf_target_verification_failed"))
}
/// Returns a Node runtime identity only after a TUF-authenticated target exactly matches its digest.
pub async fn verify_tuf_node_runtime(
    root_metadata: &Path,
    metadata_dir: &Path,
    targets_dir: &Path,
    datastore: &Path,
    executable: &str,
) -> Result<NodeRuntime> {
    need(executable == "runtime/node/bin/node", "node_layout_invalid")?;
    let bytes = verify_tuf_target(
        root_metadata,
        metadata_dir,
        targets_dir,
        datastore,
        executable,
    )
    .await?;
    Ok(NodeRuntime {
        version: "24.20.0".into(),
        executable: executable.into(),
        executable_sha256: sha(&bytes),
        origin: "verified_tuf".into(),
    })
}
pub async fn verify_tuf_repository(
    root_metadata: &Path,
    metadata_dir: &Path,
    targets_dir: &Path,
    datastore: &Path,
) -> Result<TrustFloor> {
    let repository =
        load_tuf_repository(root_metadata, metadata_dir, targets_dir, datastore).await?;
    Ok(TrustFloor {
        root: u64::from(repository.root().signed.version),
        timestamp: u64::from(repository.timestamp().signed.version),
        snapshot: u64::from(repository.snapshot().signed.version),
        targets: u64::from(repository.targets().signed.version),
    })
}
/// Persists a trust floor only below a marked fixture root and only as a monotonic successor.
#[allow(dead_code)]
fn persist_fixture_trust_floor(root_path: &Path, next: &TrustFloor) -> Result<()> {
    fixture_root(root_path)?;
    let trust = root_path.join("trust");
    fs::create_dir_all(&trust).map_err(|_| Error("trust_store_create_failed"))?;
    let path = trust.join("floor.json");
    let bytes = serde_json::to_vec(next).map_err(|_| Error("trust_store_invalid"))?;
    if path.exists() {
        let (old, _) = read_regular(&path, 4096)?;
        let previous: TrustFloor =
            serde_json::from_slice(&old).map_err(|_| Error("trust_store_invalid"))?;
        advance_trust_floor(&previous, next)?;
        replace_atomic(&path, &bytes)
    } else {
        write_new(&path, &bytes, 0o600)
    }
}

const REQUIRED_NONREMOVABLE_DOMAINS: &[&str] = &[
    "state/m14-durable-state.json",
    "state/owned-installation.json",
    "trust/updater-state.json",
    "evidence/",
];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DurableState {
    pub schema: String,
    pub floor: DurableFloor,
    /// Canonical witness emitted from M14's accepted import, verification, and
    /// quarantined restore evidence. It includes the actual foreign-owner
    /// tombstones and retained receipt/audit/effect commitments.
    pub m14_attestation: Value,
    pub nonremovable_domains: Vec<String>,
    pub unresolved_operations: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DurableRequirements {
    pub m14_attestation_sha256: String,
    pub nonremovable_domains: Vec<String>,
    pub retain_when_unresolved: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct SealedUpdateTarget {
    schema: String,
    manifest: BundleManifest,
    artifact_sbom: ArtifactBoundSbom,
    compatibility: BinaryCompatibility,
    durable: DurableRequirements,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct VerifiedTufEvidence {
    trust: TrustFloor,
    root_sha256: String,
    timestamp_sha256: String,
    snapshot_sha256: String,
    targets_sha256: String,
    metadata_chain_sha256: String,
    target_name: String,
    target_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PendingUpdate {
    release: String,
    manifest_sha256: String,
    target_sha256: String,
    evidence: VerifiedTufEvidence,
    target: SealedUpdateTarget,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ActiveUpdate {
    release: String,
    manifest_sha256: String,
    target_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PersistentUpdaterState {
    schema: String,
    trust: TrustFloor,
    root_sha256: String,
    trusted_root: Vec<u8>,
    metadata_chain_sha256: String,
    pending: Option<PendingUpdate>,
    active: Option<ActiveUpdate>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct SealedActivationIntent {
    release: String,
    manifest_sha256: String,
    target_sha256: String,
    rollback: bool,
}

fn updater_state_path(root_path: &Path) -> PathBuf {
    root_path.join("trust/updater-state.json")
}
fn durable_state_path(root_path: &Path) -> PathBuf {
    root_path.join("state/m14-durable-state.json")
}
fn read_json<T: for<'a> Deserialize<'a>>(
    path: &Path,
    limit: u64,
    error: &'static str,
) -> Result<T> {
    let (bytes, _) = read_regular(path, limit)?;
    serde_json::from_slice(&bytes).map_err(|_| Error(error))
}
fn write_json_new<T: Serialize>(path: &Path, value: &T, error: &'static str) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error(error))?;
    write_new(path, &bytes, 0o600)
}
fn replace_json<T: Serialize>(path: &Path, value: &T, error: &'static str) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error(error))?;
    replace_atomic(path, &bytes)
}
fn load_updater_state(root_path: &Path) -> Result<PersistentUpdaterState> {
    read_json(
        &updater_state_path(root_path),
        32 * 1024 * 1024,
        "updater_state_invalid",
    )
}
fn persist_updater_state(root_path: &Path, state: &PersistentUpdaterState) -> Result<()> {
    let trust = root_path.join("trust");
    fs::create_dir_all(&trust).map_err(|_| Error("trust_store_create_failed"))?;
    let path = updater_state_path(root_path);
    if path.exists() {
        replace_json(&path, state, "updater_state_invalid")
    } else {
        write_json_new(&path, state, "updater_state_invalid")
    }
}
fn validate_nonremovable_domains(domains: &[String], error: &'static str) -> Result<()> {
    let expected = REQUIRED_NONREMOVABLE_DOMAINS
        .iter()
        .map(|domain| (*domain).to_owned())
        .collect::<Vec<_>>();
    need(domains == expected.as_slice(), error)
}
fn validate_m14_attestation(state: &DurableState) -> Result<()> {
    let witness = &state.m14_attestation;
    climax_broker::migration::validate_updater_durable_attestation(witness)
        .map_err(|_| Error("durable_state_invalid"))?;
    let operations = witness["bundle"]["operations"]
        .as_array()
        .ok_or(Error("durable_state_invalid"))?;
    let highest_effect = operations
        .iter()
        .filter_map(|op| op["t2_sequence"].as_u64())
        .max()
        .unwrap_or(0);
    let unresolved = operations
        .iter()
        .any(|op| op["classification"] != "terminal");
    need(
        witness["import_result"]["recovery_floor"]["owner_claim_high_water"]
            == state.floor.owner_claim_high_water
            && state.floor.schema_version == 14
            && state.floor.effect_sequence >= highest_effect
            && (!unresolved || state.unresolved_operations),
        "durable_state_invalid",
    )
}
fn validate_durable_state(state: &DurableState) -> Result<()> {
    need(
        state.schema == "climax.m15-m14-durable-state/2",
        "durable_state_invalid",
    )?;
    validate_nonremovable_domains(&state.nonremovable_domains, "durable_state_invalid")?;
    validate_m14_attestation(state)
}
fn load_durable_state(root_path: &Path) -> Result<DurableState> {
    let state: DurableState = read_json(
        &durable_state_path(root_path),
        1024 * 1024,
        "durable_state_invalid",
    )?;
    validate_durable_state(&state)?;
    Ok(state)
}
fn require_durable_state(
    state: &DurableState,
    requirements: &DurableRequirements,
    compatibility: &BinaryCompatibility,
) -> Result<()> {
    validate_durable_state(state)?;
    require_compatible_binary(&state.floor, compatibility)?;
    sha256_hex(
        &requirements.m14_attestation_sha256,
        "sealed_durable_invalid",
    )?;
    validate_nonremovable_domains(&requirements.nonremovable_domains, "sealed_durable_invalid")?;
    need(
        inventory_sha256(&state.m14_attestation)? == requirements.m14_attestation_sha256,
        "accepted_m14_evidence_mismatch",
    )?;
    need(
        state.nonremovable_domains == requirements.nonremovable_domains,
        "durable_retention_domain_mismatch",
    )?;
    need(
        !state.unresolved_operations || requirements.retain_when_unresolved,
        "unresolved_operation_retention_required",
    )
}
fn metadata_evidence(
    datastore: &Path,
    target_name: &str,
    trust: TrustFloor,
    target: &[u8],
) -> Result<VerifiedTufEvidence> {
    safe_relative(target_name)?;
    let root_sha256 = sha(&read_regular(&datastore.join("root.json"), MAX_FILE_BYTES)?.0);
    let timestamp_sha256 = sha(&read_regular(&datastore.join("timestamp.json"), MAX_FILE_BYTES)?.0);
    let snapshot_sha256 = sha(&read_regular(&datastore.join("snapshot.json"), MAX_FILE_BYTES)?.0);
    let targets_sha256 = sha(&read_regular(&datastore.join("targets.json"), MAX_FILE_BYTES)?.0);
    let chain = format!("{root_sha256}{timestamp_sha256}{snapshot_sha256}{targets_sha256}");
    Ok(VerifiedTufEvidence {
        trust,
        root_sha256,
        timestamp_sha256,
        snapshot_sha256,
        targets_sha256,
        metadata_chain_sha256: sha(chain.as_bytes()),
        target_name: target_name.into(),
        target_sha256: sha(target),
    })
}
fn validate_sealed_target(target: &SealedUpdateTarget) -> Result<()> {
    need(
        target.schema == "climax.m15-sealed-update/1",
        "sealed_update_invalid",
    )?;
    validate_manifest(&target.manifest)?;
    validate_artifact_bound_sbom(&target.manifest, &target.artifact_sbom)?;
    sha256_hex(
        &target.durable.m14_attestation_sha256,
        "sealed_durable_invalid",
    )?;
    validate_nonremovable_domains(
        &target.durable.nonremovable_domains,
        "sealed_durable_invalid",
    )
}
fn staged_directory(root_path: &Path, target: &SealedUpdateTarget) -> Result<PathBuf> {
    child(root_path, &target.manifest.layout.staging_root)
}
fn copy_sealed_payload(
    source_root: &Path,
    staging: &Path,
    manifest: &BundleManifest,
) -> Result<()> {
    validate_payload_tree(source_root, manifest)?;
    let payload = staging.join("payload");
    fs::create_dir_all(&payload).map_err(|_| Error("fixture_stage_create_failed"))?;
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o700))
        .map_err(|_| Error("fixture_stage_create_failed"))?;
    for file in &manifest.files {
        let source = child(source_root, &file.path)?;
        let destination = payload.join(&file.path);
        let parent = destination
            .parent()
            .ok_or(Error("fixture_stage_create_failed"))?;
        fs::create_dir_all(parent).map_err(|_| Error("fixture_stage_create_failed"))?;
        let (bytes, mode) = read_regular(&source, MAX_FILE_BYTES)?;
        need(
            mode == file.mode && sha(&bytes) == file.sha256,
            "sealed_payload_substitution",
        )?;
        write_new(&destination, &bytes, mode)?;
    }
    validate_payload_tree(&payload, manifest)
}
fn validate_staged_update(root_path: &Path, pending: &PendingUpdate) -> Result<()> {
    validate_sealed_target(&pending.target)?;
    let staged = staged_directory(root_path, &pending.target)?;
    let manifest: BundleManifest = read_json(
        &staged.join("manifest.json"),
        MAX_FILE_BYTES,
        "staged_manifest_invalid",
    )?;
    need(
        manifest == pending.target.manifest,
        "staged_manifest_substitution",
    )?;
    let (target_bytes, _) = read_regular(&staged.join("sealed-update.json"), MAX_FILE_BYTES)?;
    need(
        sha(&target_bytes) == pending.target_sha256,
        "staged_tuf_receipt_substitution",
    )?;
    let target: SealedUpdateTarget = serde_json::from_slice(&target_bytes)
        .map_err(|_| Error("staged_tuf_receipt_substitution"))?;
    need(target == pending.target, "staged_tuf_receipt_substitution")?;
    validate_payload_tree(&staged.join("payload"), &manifest)
}

/// The only public staging entry point. It verifies a signed filesystem TUF
/// target, seals the authenticated target bytes with all payload identities,
/// then commits one monotonic updater state before activation is possible.
pub async fn verify_and_stage_fixture_update(
    root_path: &Path,
    root_metadata: &Path,
    metadata_dir: &Path,
    targets_dir: &Path,
    target_name: &str,
    payload_root: &Path,
) -> Result<()> {
    fixture_root(root_path)?;
    safe_relative(target_name)?;
    let datastore = root_path.join("trust/tuf-datastore");
    fs::create_dir_all(&datastore).map_err(|_| Error("trust_store_create_failed"))?;
    let previous = if updater_state_path(root_path).exists() {
        Some(load_updater_state(root_path)?)
    } else {
        None
    };
    let bootstrap_root = match &previous {
        Some(state) => state.trusted_root.clone(),
        None => tokio::fs::read(root_metadata)
            .await
            .map_err(|_| Error("tuf_root_missing"))?,
    };
    need(!bootstrap_root.is_empty(), "updater_state_invalid")?;
    let repository =
        load_tuf_repository_bytes(&bootstrap_root, metadata_dir, targets_dir, &datastore).await?;
    let trust = TrustFloor {
        root: u64::from(repository.root().signed.version),
        timestamp: u64::from(repository.timestamp().signed.version),
        snapshot: u64::from(repository.snapshot().signed.version),
        targets: u64::from(repository.targets().signed.version),
    };
    let parsed_name = TargetName::new(target_name).map_err(|_| Error("tuf_target_name_invalid"))?;
    let authenticated = repository
        .read_target(&parsed_name)
        .await
        .map_err(|_| Error("tuf_target_verification_failed"))?
        .ok_or(Error("tuf_target_missing"))?
        .into_vec()
        .await
        .map_err(|_| Error("tuf_target_verification_failed"))?;
    let target: SealedUpdateTarget =
        serde_json::from_slice(&authenticated).map_err(|_| Error("tuf_update_target_invalid"))?;
    validate_sealed_target(&target)?;
    let evidence = metadata_evidence(&datastore, target_name, trust, &authenticated)?;
    let (trusted_root, _) = read_regular(&datastore.join("root.json"), MAX_FILE_BYTES)?;
    if let Some(previous) = &previous {
        advance_trust_floor(&previous.trust, &evidence.trust)?;
        need(
            evidence.trust.root != previous.trust.root
                || evidence.root_sha256 == previous.root_sha256,
            "tuf_root_identity_changed",
        )?;
        need(previous.pending.is_none(), "pending_update_exists")?;
    }
    let staged = staged_directory(root_path, &target)?;
    need(!staged.exists(), "staged_release_exists")?;
    fs::create_dir_all(&staged).map_err(|_| Error("fixture_stage_create_failed"))?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o700))
        .map_err(|_| Error("fixture_stage_create_failed"))?;
    copy_sealed_payload(payload_root, &staged, &target.manifest)?;
    write_json_new(
        &staged.join("manifest.json"),
        &target.manifest,
        "staged_manifest_invalid",
    )?;
    write_new(&staged.join("sealed-update.json"), &authenticated, 0o600)?;
    let pending = PendingUpdate {
        release: target.manifest.release.clone(),
        manifest_sha256: manifest_digest(&target.manifest)?,
        target_sha256: evidence.target_sha256.clone(),
        evidence: evidence.clone(),
        target,
    };
    validate_staged_update(root_path, &pending)?;
    let active = previous.and_then(|state| state.active);
    persist_updater_state(
        root_path,
        &PersistentUpdaterState {
            schema: "climax.m15-updater-state/1".into(),
            trust: evidence.trust.clone(),
            root_sha256: evidence.root_sha256.clone(),
            trusted_root,
            metadata_chain_sha256: evidence.metadata_chain_sha256.clone(),
            pending: Some(pending),
            active,
        },
    )
}

fn write_activation_intent(root_path: &Path, intent: &SealedActivationIntent) -> Result<()> {
    write_json_new(
        &root_path.join("activation.intent"),
        intent,
        "activation_intent_invalid",
    )
}
fn finish_activation(root_path: &Path, intent: &SealedActivationIntent) -> Result<()> {
    let mut state = load_updater_state(root_path)?;
    let pending = state
        .pending
        .clone()
        .ok_or(Error("activation_pending_missing"))?;
    need(
        pending.release == intent.release
            && pending.manifest_sha256 == intent.manifest_sha256
            && pending.target_sha256 == intent.target_sha256,
        "activation_intent_invalid",
    )?;
    let version = root_path.join("versions").join(&intent.release);
    validate_staged_or_version(root_path, &version, &pending)?;
    let durable = load_durable_state(root_path)?;
    require_durable_state(
        &durable,
        &pending.target.durable,
        &pending.target.compatibility,
    )?;
    replace_atomic(&root_path.join("active"), intent.release.as_bytes())?;
    persist_ownership(root_path, &pending)?;
    state.active = Some(ActiveUpdate {
        release: intent.release.clone(),
        manifest_sha256: intent.manifest_sha256.clone(),
        target_sha256: intent.target_sha256.clone(),
    });
    state.pending = None;
    persist_updater_state(root_path, &state)?;
    fs::remove_file(root_path.join("activation.intent"))
        .map_err(|_| Error("fixture_cleanup_failed"))
}
fn validate_staged_or_version(
    _root_path: &Path,
    directory: &Path,
    pending: &PendingUpdate,
) -> Result<()> {
    let metadata =
        fs::symlink_metadata(directory).map_err(|_| Error("activation_recovery_unproven"))?;
    need(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "activation_recovery_unproven",
    )?;
    let manifest: BundleManifest = read_json(
        &directory.join("manifest.json"),
        MAX_FILE_BYTES,
        "activation_recovery_unproven",
    )?;
    need(
        manifest == pending.target.manifest,
        "activation_recovery_unproven",
    )?;
    let target_bytes = read_regular(&directory.join("sealed-update.json"), MAX_FILE_BYTES)?.0;
    need(
        sha(&target_bytes) == pending.target_sha256,
        "activation_recovery_unproven",
    )?;
    validate_payload_tree(&directory.join("payload"), &manifest)
}
fn finish_rollback(root_path: &Path, intent: &SealedActivationIntent) -> Result<()> {
    let mut state = load_updater_state(root_path)?;
    need(state.pending.is_none(), "pending_update_exists")?;
    let version = root_path.join("versions").join(&intent.release);
    let target_bytes = read_regular(&version.join("sealed-update.json"), MAX_FILE_BYTES)?.0;
    need(
        sha(&target_bytes) == intent.target_sha256,
        "rollback_recovery_unproven",
    )?;
    let target: SealedUpdateTarget =
        serde_json::from_slice(&target_bytes).map_err(|_| Error("rollback_recovery_unproven"))?;
    validate_sealed_target(&target)?;
    need(
        target.manifest.release == intent.release
            && manifest_digest(&target.manifest)? == intent.manifest_sha256,
        "rollback_recovery_unproven",
    )?;
    validate_payload_tree(&version.join("payload"), &target.manifest)?;
    let durable = load_durable_state(root_path)?;
    require_durable_state(&durable, &target.durable, &target.compatibility)?;
    replace_atomic(&root_path.join("active"), intent.release.as_bytes())?;
    state.active = Some(ActiveUpdate {
        release: intent.release.clone(),
        manifest_sha256: intent.manifest_sha256.clone(),
        target_sha256: intent.target_sha256.clone(),
    });
    persist_updater_state(root_path, &state)?;
    fs::remove_file(root_path.join("activation.intent"))
        .map_err(|_| Error("fixture_cleanup_failed"))
}

/// Activates only an already TUF-sealed, fully revalidated staged payload. It
/// does not accept a caller-built manifest, compatibility floor, or receipt.
pub fn activate_sealed_fixture_update(root_path: &Path) -> Result<ActivationReceipt> {
    fixture_root(root_path)?;
    let state = load_updater_state(root_path)?;
    let pending = state
        .pending
        .clone()
        .ok_or(Error("activation_pending_missing"))?;
    validate_staged_update(root_path, &pending)?;
    let durable = load_durable_state(root_path)?;
    require_durable_state(
        &durable,
        &pending.target.durable,
        &pending.target.compatibility,
    )?;
    let version = root_path.join(&pending.target.manifest.layout.bundle_root);
    need(!version.exists(), "immutable_release_exists")?;
    fs::create_dir_all(root_path.join("versions"))
        .map_err(|_| Error("fixture_stage_create_failed"))?;
    let intent = SealedActivationIntent {
        release: pending.release.clone(),
        manifest_sha256: pending.manifest_sha256.clone(),
        target_sha256: pending.target_sha256.clone(),
        rollback: false,
    };
    write_activation_intent(root_path, &intent)?;
    fs::rename(staged_directory(root_path, &pending.target)?, &version)
        .map_err(|_| Error("fixture_rename_failed"))?;
    finish_activation(root_path, &intent)?;
    Ok(ActivationReceipt {
        release: pending.release,
        manifest_sha256: pending.manifest_sha256,
        state_changed: false,
    })
}

/// A recovery path either proves and completes the exact interrupted activation
/// or fails closed; it never recreates manifests, targets, or durable state.
pub fn recover_sealed_fixture_update(root_path: &Path) -> Result<()> {
    fixture_root(root_path)?;
    let intent: SealedActivationIntent = read_json(
        &root_path.join("activation.intent"),
        4096,
        "activation_intent_invalid",
    )?;
    if intent.rollback {
        finish_rollback(root_path, &intent)
    } else {
        finish_activation(root_path, &intent)
    }
}

pub fn rollback_sealed_fixture_update(root_path: &Path, release: &str) -> Result<()> {
    fixture_root(root_path)?;
    safe_segment(release)?;
    let state = load_updater_state(root_path)?;
    need(state.pending.is_none(), "pending_update_exists")?;
    let active = state.active.clone().ok_or(Error("active_bundle_missing"))?;
    need(active.release != release, "rollback_target_already_active")?;
    let version = root_path.join("versions").join(release);
    let target_bytes = read_regular(&version.join("sealed-update.json"), MAX_FILE_BYTES)?.0;
    let target: SealedUpdateTarget =
        serde_json::from_slice(&target_bytes).map_err(|_| Error("rollback_target_invalid"))?;
    validate_sealed_target(&target)?;
    need(
        target.manifest.release == release
            && target.manifest.layout.bundle_root == format!("versions/{release}"),
        "rollback_target_invalid",
    )?;
    let durable = load_durable_state(root_path)?;
    require_durable_state(&durable, &target.durable, &target.compatibility)?;
    let intent = SealedActivationIntent {
        release: release.into(),
        manifest_sha256: manifest_digest(&target.manifest)?,
        target_sha256: sha(&target_bytes),
        rollback: true,
    };
    write_activation_intent(root_path, &intent)?;
    finish_rollback(root_path, &intent)
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct OwnedInstallation {
    schema: String,
    release: String,
    manifest_sha256: String,
    target_sha256: String,
    m14_attestation_sha256: String,
    nonremovable_domains: Vec<String>,
    resources: Vec<OwnedResource>,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct UninstallIntent {
    schema: String,
    release: String,
    manifest_sha256: String,
    target_sha256: String,
    m14_attestation_sha256: String,
    nonremovable_domains: Vec<String>,
    resources: Vec<OwnedResource>,
    next: usize,
}
fn ownership_path(root_path: &Path) -> PathBuf {
    root_path.join("state/owned-installation.json")
}
fn uninstall_intent_path(root_path: &Path) -> PathBuf {
    root_path.join("state/uninstall.intent")
}
fn protected_retention_path(path: &str) -> bool {
    path == "active"
        || path.starts_with("state/")
        || path.starts_with("trust/")
        || path.starts_with("evidence/")
        || path == FIXTURE_MARKER
}
fn installation_from_pending(pending: &PendingUpdate) -> OwnedInstallation {
    let resources = pending
        .target
        .manifest
        .files
        .iter()
        .map(|file| OwnedResource {
            path: format!("versions/{}/payload/{}", pending.release, file.path),
            mode: file.mode,
            sha256: file.sha256.clone(),
            retain: false,
        })
        .collect();
    OwnedInstallation {
        schema: "climax.m15-owned-installation/2".into(),
        release: pending.release.clone(),
        manifest_sha256: pending.manifest_sha256.clone(),
        target_sha256: pending.target_sha256.clone(),
        m14_attestation_sha256: pending.target.durable.m14_attestation_sha256.clone(),
        nonremovable_domains: pending.target.durable.nonremovable_domains.clone(),
        resources,
    }
}
fn persist_ownership(root_path: &Path, pending: &PendingUpdate) -> Result<()> {
    let state = root_path.join("state");
    fs::create_dir_all(&state).map_err(|_| Error("fixture_stage_create_failed"))?;
    let ownership = installation_from_pending(pending);
    let path = ownership_path(root_path);
    if path.exists() {
        replace_json(&path, &ownership, "ownership_manifest_invalid")
    } else {
        write_json_new(&path, &ownership, "ownership_manifest_invalid")
    }
}
fn validate_owned_installation(installation: &OwnedInstallation) -> Result<()> {
    need(
        installation.schema == "climax.m15-owned-installation/2",
        "ownership_manifest_invalid",
    )?;
    safe_segment(&installation.release)?;
    sha256_hex(&installation.manifest_sha256, "ownership_manifest_invalid")?;
    sha256_hex(&installation.target_sha256, "ownership_manifest_invalid")?;
    sha256_hex(
        &installation.m14_attestation_sha256,
        "ownership_manifest_invalid",
    )?;
    validate_nonremovable_domains(
        &installation.nonremovable_domains,
        "ownership_manifest_invalid",
    )?;
    need(
        !installation.resources.is_empty(),
        "ownership_manifest_invalid",
    )?;
    let mut paths = BTreeSet::new();
    for resource in &installation.resources {
        safe_relative(&resource.path)?;
        need(
            paths.insert(resource.path.clone()),
            "ownership_manifest_invalid",
        )?;
        need(
            !resource.retain
                && !protected_retention_path(&resource.path)
                && resource
                    .path
                    .starts_with(&format!("versions/{}/payload/", installation.release)),
            "ownership_retention_violation",
        )?;
        sha256_hex(&resource.sha256, "ownership_manifest_invalid")?;
    }
    Ok(())
}
fn load_owned_installation(root_path: &Path) -> Result<OwnedInstallation> {
    let installation: OwnedInstallation = read_json(
        &ownership_path(root_path),
        MAX_FILE_BYTES,
        "ownership_manifest_invalid",
    )?;
    validate_owned_installation(&installation)?;
    Ok(installation)
}
fn require_uninstall_durable(state: &DurableState, ownership: &OwnedInstallation) -> Result<()> {
    validate_durable_state(state)?;
    need(
        inventory_sha256(&state.m14_attestation)? == ownership.m14_attestation_sha256,
        "accepted_m14_evidence_mismatch",
    )?;
    need(
        state.nonremovable_domains == ownership.nonremovable_domains,
        "durable_retention_domain_mismatch",
    )
}
fn recover_uninstall_intent(
    root_path: &Path,
    mut intent: UninstallIntent,
) -> Result<UninstallReport> {
    need(
        intent.schema == "climax.m15-uninstall-intent/2",
        "uninstall_intent_invalid",
    )?;
    safe_segment(&intent.release)?;
    sha256_hex(&intent.manifest_sha256, "uninstall_intent_invalid")?;
    sha256_hex(&intent.target_sha256, "uninstall_intent_invalid")?;
    sha256_hex(&intent.m14_attestation_sha256, "uninstall_intent_invalid")?;
    validate_nonremovable_domains(&intent.nonremovable_domains, "uninstall_intent_invalid")?;
    let ownership = load_owned_installation(root_path)?;
    need(
        ownership.release == intent.release
            && ownership.manifest_sha256 == intent.manifest_sha256
            && ownership.target_sha256 == intent.target_sha256
            && ownership.m14_attestation_sha256 == intent.m14_attestation_sha256
            && ownership.nonremovable_domains == intent.nonremovable_domains
            && ownership.resources == intent.resources,
        "uninstall_intent_invalid",
    )?;
    need(
        intent.next <= intent.resources.len(),
        "uninstall_intent_invalid",
    )?;
    let mut removed = Vec::new();
    while intent.next < intent.resources.len() {
        let resource = &intent.resources[intent.next];
        let path = child(root_path, &resource.path)?;
        if path.exists() {
            let (bytes, mode) = read_regular(&path, MAX_FILE_BYTES)?;
            need(
                mode == resource.mode && sha(&bytes) == resource.sha256,
                "owned_resource_identity_changed",
            )?;
            fs::remove_file(&path).map_err(|_| Error("owned_resource_remove_failed"))?;
        }
        removed.push(resource.path.clone());
        intent.next += 1;
        replace_json(
            &uninstall_intent_path(root_path),
            &intent,
            "uninstall_intent_invalid",
        )?;
    }
    fs::remove_file(uninstall_intent_path(root_path))
        .map_err(|_| Error("fixture_cleanup_failed"))?;
    Ok(UninstallReport {
        removed,
        retained: REQUIRED_NONREMOVABLE_DOMAINS
            .iter()
            .map(|domain| (*domain).to_owned())
            .collect(),
    })
}

/// Removes only the durable activation-bound resource manifest after retirement.
/// State, trust, receipts, audits, owner fences, tombstones, and active bundles
/// are hard retention domains and never caller-selectable deletion targets.
pub fn uninstall_retired_fixture_update(root_path: &Path) -> Result<UninstallReport> {
    fixture_root(root_path)?;
    let state = load_updater_state(root_path)?;
    need(state.active.is_none(), "active_bundle_retention_required")?;
    let durable = load_durable_state(root_path)?;
    need(
        !durable.unresolved_operations,
        "unresolved_operation_retention_required",
    )?;
    let ownership = load_owned_installation(root_path)?;
    require_uninstall_durable(&durable, &ownership)?;
    if uninstall_intent_path(root_path).exists() {
        let intent: UninstallIntent = read_json(
            &uninstall_intent_path(root_path),
            MAX_FILE_BYTES,
            "uninstall_intent_invalid",
        )?;
        return recover_uninstall_intent(root_path, intent);
    }
    let intent = UninstallIntent {
        schema: "climax.m15-uninstall-intent/2".into(),
        release: ownership.release,
        manifest_sha256: ownership.manifest_sha256,
        target_sha256: ownership.target_sha256,
        m14_attestation_sha256: ownership.m14_attestation_sha256,
        nonremovable_domains: ownership.nonremovable_domains,
        resources: ownership.resources,
        next: 0,
    };
    write_json_new(
        &uninstall_intent_path(root_path),
        &intent,
        "uninstall_intent_invalid",
    )?;
    recover_uninstall_intent(root_path, intent)
}

/// Completes a recorded fixture-only uninstall or fails closed. It never creates
/// a new removal plan and therefore cannot substitute a caller-selected list.
pub fn recover_uninstall_fixture_update(root_path: &Path) -> Result<UninstallReport> {
    fixture_root(root_path)?;
    let state = load_updater_state(root_path)?;
    need(state.active.is_none(), "active_bundle_retention_required")?;
    let durable = load_durable_state(root_path)?;
    need(
        !durable.unresolved_operations,
        "unresolved_operation_retention_required",
    )?;
    let ownership = load_owned_installation(root_path)?;
    require_uninstall_durable(&durable, &ownership)?;
    let intent: UninstallIntent = read_json(
        &uninstall_intent_path(root_path),
        MAX_FILE_BYTES,
        "uninstall_intent_invalid",
    )?;
    recover_uninstall_intent(root_path, intent)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp {
        path: PathBuf,
    }
    impl Temp {
        fn new(label: &str) -> Self {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "climax-m15-{label}-{}-{nanos}-{id}",
                std::process::id()
            ));
            prepare_fixture_root(&path).unwrap();
            Self { path }
        }
        fn write(&self, relative: &str, bytes: &[u8], mode: u32) {
            let path = self.path.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            write_new(&path, bytes, mode).unwrap();
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
    fn provenance() -> Provenance {
        Provenance {
            source_revision: "fixture-revision".into(),
            cargo_lock_sha256: "a".repeat(64),
            dependency_graph_sha256: "b".repeat(64),
            artifact_payload_sha256: String::new(),
        }
    }
    fn bundle(root: &Temp, release: &str) -> BundleManifest {
        if !root.path.join("payload/runtime/node/bin/node").exists() {
            root.write(
                "payload/runtime/node/bin/node",
                b"synthetic-node-24.20.0",
                0o755,
            );
        }
        if !root.path.join("payload/bin/climax-broker").exists() {
            root.write("payload/bin/climax-broker", b"synthetic-broker", 0o755);
        }
        let node = NodeRuntime {
            version: "24.20.0".into(),
            executable: "runtime/node/bin/node".into(),
            executable_sha256: sha(b"synthetic-node-24.20.0"),
            origin: "synthetic_fixture".into(),
        };
        build_bundle(
            &root.path.join("payload"),
            &BundleInput {
                release: release.into(),
                platform: "linux".into(),
                profile: "climax-linux-host-user-v1".into(),
                platform_status: "fixture_only".into(),
                fixture_only: true,
                node,
                files: vec![
                    PackageFile {
                        path: "bin/climax-broker".into(),
                        mode: 0o755,
                        role: "broker".into(),
                    },
                    PackageFile {
                        path: "runtime/node/bin/node".into(),
                        mode: 0o755,
                        role: "private_node".into(),
                    },
                ],
                provenance: provenance(),
            },
        )
        .unwrap()
    }
    fn compatible() -> BinaryCompatibility {
        BinaryCompatibility {
            minimum_schema_version: 14,
            maximum_schema_version: 14,
            supports_owner_claim_high_water: 8,
            supports_trust_metadata_version: 8,
            supports_effect_sequence: 8,
        }
    }
    fn floor() -> DurableFloor {
        DurableFloor {
            schema_version: 14,
            owner_claim_high_water: 5,
            trust_metadata_version: 5,
            effect_sequence: 5,
        }
    }

    #[test]
    fn bundle_manifest_is_deterministic_and_private_node_is_mandatory() {
        let temp = Temp::new("bundle");
        let first = bundle(&temp, "r1");
        let second = bundle(&temp, "r1");
        assert_eq!(
            manifest_bytes(&first).unwrap(),
            manifest_bytes(&second).unwrap()
        );
        assert_eq!(
            first
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>(),
            vec!["bin/climax-broker", "runtime/node/bin/node"]
        );
        temp.write("payload/etc/unexpected", b"mutable", 0o600);
        let unexpected = BundleInput {
            release: "unexpected".into(),
            platform: "linux".into(),
            profile: "climax-linux-host-user-v1".into(),
            platform_status: "fixture_only".into(),
            fixture_only: true,
            node: first.node.clone(),
            files: first
                .files
                .iter()
                .map(|file| PackageFile {
                    path: file.path.clone(),
                    mode: file.mode,
                    role: file.role.clone(),
                })
                .collect(),
            provenance: provenance(),
        };
        assert_eq!(
            build_bundle(&temp.path.join("payload"), &unexpected).unwrap_err(),
            Error("package_tree_mismatch")
        );
        fs::remove_file(temp.path.join("payload/etc/unexpected")).unwrap();
        fs::remove_file(temp.path.join("payload/runtime/node/bin/node")).unwrap();
        let input = BundleInput {
            release: "r2".into(),
            platform: "linux".into(),
            profile: "climax-linux-host-user-v1".into(),
            platform_status: "fixture_only".into(),
            fixture_only: true,
            node: NodeRuntime {
                version: "24.20.0".into(),
                executable: "runtime/node/bin/node".into(),
                executable_sha256: "0".repeat(64),
                origin: "synthetic_fixture".into(),
            },
            files: vec![PackageFile {
                path: "runtime/node/bin/node".into(),
                mode: 0o755,
                role: "private_node".into(),
            }],
            provenance: provenance(),
        };
        assert_eq!(
            build_bundle(&temp.path.join("payload"), &input).unwrap_err(),
            Error("package_tree_mismatch")
        );
    }

    #[test]
    fn q10_q11_and_synthetic_runtime_cannot_be_promoted() {
        let temp = Temp::new("policy");
        let mut input = BundleInput {
            release: "r1".into(),
            platform: "linux".into(),
            profile: "climax-linux-restricted-oci-v1".into(),
            platform_status: "fixture_only".into(),
            fixture_only: true,
            node: NodeRuntime {
                version: "24.20.0".into(),
                executable: "runtime/node/bin/node".into(),
                executable_sha256: "0".repeat(64),
                origin: "synthetic_fixture".into(),
            },
            files: vec![PackageFile {
                path: "runtime/node/bin/node".into(),
                mode: 0o755,
                role: "private_node".into(),
            }],
            provenance: provenance(),
        };
        assert_eq!(
            build_bundle(&temp.path, &input).unwrap_err(),
            Error("q10_crun_1_29_1_not_shippable")
        );
        input.platform = "macos".into();
        input.profile = "climax-macos-native-host-user-v1".into();
        input.platform_status = "unsupported".into();
        assert_eq!(
            build_bundle(&temp.path, &input).unwrap_err(),
            Error("q11_macos_unqualified")
        );
        input.platform_status = "unqualified_disabled".into();
        input.fixture_only = false;
        assert_eq!(
            build_bundle(&temp.path, &input).unwrap_err(),
            Error("synthetic_node_not_activatable")
        );
        input.platform = "linux".into();
        input.profile = "climax-linux-host-user-v1".into();
        input.node.origin = "verified_toolchain".into();
        assert!(validate_bundle_input(&input).is_ok());
    }

    #[test]
    fn fixture_activation_checks_compatibility_and_preserves_durable_floor() {
        let temp = Temp::new("activate");
        let manifest = bundle(&temp, "r1");
        let before = floor();
        stage_fixture_bundle(&temp.path, &manifest).unwrap();
        let receipt =
            activate_fixture_bundle(&temp.path, &manifest, &before, &compatible()).unwrap();
        assert!(temp.path.join("versions/r1/manifest.json").is_file());
        assert_eq!(fs::read(temp.path.join("active")).unwrap(), b"r1");
        assert!(!temp.path.join("activation.intent").exists());
        assert!(!receipt.state_changed);
        assert_eq!(before, floor());
        let manifest = bundle(&temp, "r2");
        stage_fixture_bundle(&temp.path, &manifest).unwrap();
        let staged = temp.path.join("staging/r2");
        let version = temp.path.join("versions/r2");
        let intent = ActivationIntent {
            release: "r2".into(),
            manifest_sha256: sha(&fs::read(staged.join("manifest.json")).unwrap()),
        };
        write_new(
            &temp.path.join("activation.intent"),
            &serde_json::to_vec(&intent).unwrap(),
            0o600,
        )
        .unwrap();
        fs::rename(staged, version).unwrap();
        recover_fixture_activation(&temp.path).unwrap();
        assert_eq!(fs::read(temp.path.join("active")).unwrap(), b"r2");
        assert!(!temp.path.join("activation.intent").exists());
        let bad = BinaryCompatibility {
            supports_owner_claim_high_water: 4,
            ..compatible()
        };
        assert_eq!(
            require_compatible_binary(&before, &bad).unwrap_err(),
            Error("owner_claim_rollback_incompatible")
        );
    }

    #[test]
    fn uninstall_is_exact_and_retains_state() {
        let temp = Temp::new("uninstall");
        temp.write("versions/r1/bin/broker", b"broker", 0o755);
        temp.write("state/evidence", b"retain", 0o600);
        let resources = vec![
            OwnedResource {
                path: "versions/r1/bin/broker".into(),
                mode: 0o755,
                sha256: sha(b"broker"),
                retain: false,
            },
            OwnedResource {
                path: "state/evidence".into(),
                mode: 0o600,
                sha256: sha(b"retain"),
                retain: true,
            },
        ];
        let report = uninstall_fixture(&temp.path, &resources).unwrap();
        assert_eq!(report.removed, vec!["versions/r1/bin/broker"]);
        assert_eq!(report.retained, vec!["state/evidence"]);
        assert!(!temp.path.join("versions/r1/bin/broker").exists());
        assert_eq!(
            fs::read(temp.path.join("state/evidence")).unwrap(),
            b"retain"
        );
        assert_eq!(
            uninstall_fixture(
                &temp.path,
                &[OwnedResource {
                    path: "../outside".into(),
                    mode: 0o600,
                    sha256: "0".repeat(64),
                    retain: false
                }]
            )
            .unwrap_err(),
            Error("unsafe_package_path")
        );
    }

    fn copy_fixture(temp: &Temp, destination: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let root = temp.path.join(destination);
        for (relative, bytes) in files {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            write_new(&path, bytes, 0o600).unwrap();
        }
        root
    }
    const REFERENCE: &[(&str, &[u8])] = &[
        (
            "metadata/1.root.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/1.root.json"),
        ),
        (
            "metadata/role1.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/role1.json"),
        ),
        (
            "metadata/role2.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/role2.json"),
        ),
        (
            "metadata/root.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/root.json"),
        ),
        (
            "metadata/snapshot.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/snapshot.json"),
        ),
        (
            "metadata/targets.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/targets.json"),
        ),
        (
            "metadata/timestamp.json",
            include_bytes!("../tests/fixtures/tuf-reference/metadata/timestamp.json"),
        ),
        (
            "targets/file1.txt",
            include_bytes!("../tests/fixtures/tuf-reference/targets/file1.txt"),
        ),
        (
            "targets/file2.txt",
            include_bytes!("../tests/fixtures/tuf-reference/targets/file2.txt"),
        ),
        (
            "targets/file3.txt",
            include_bytes!("../tests/fixtures/tuf-reference/targets/file3.txt"),
        ),
    ];
    const ROTATED: &[(&str, &[u8])] = &[
        (
            "1.root.json",
            include_bytes!("../tests/fixtures/tuf-rotated/1.root.json"),
        ),
        (
            "2.root.json",
            include_bytes!("../tests/fixtures/tuf-rotated/2.root.json"),
        ),
        (
            "1.snapshot.json",
            include_bytes!("../tests/fixtures/tuf-rotated/1.snapshot.json"),
        ),
        (
            "1.targets.json",
            include_bytes!("../tests/fixtures/tuf-rotated/1.targets.json"),
        ),
        (
            "timestamp.json",
            include_bytes!("../tests/fixtures/tuf-rotated/timestamp.json"),
        ),
    ];
    const EXPIRED: &[(&str, &[u8])] = &[
        (
            "metadata/1.root.json",
            include_bytes!("../tests/fixtures/tuf-expired/metadata/1.root.json"),
        ),
        (
            "metadata/1589485578.snapshot.json",
            include_bytes!("../tests/fixtures/tuf-expired/metadata/1589485578.snapshot.json"),
        ),
        (
            "metadata/1589485578.targets.json",
            include_bytes!("../tests/fixtures/tuf-expired/metadata/1589485578.targets.json"),
        ),
        (
            "metadata/timestamp.json",
            include_bytes!("../tests/fixtures/tuf-expired/metadata/timestamp.json"),
        ),
    ];

    #[tokio::test]
    async fn tough_verifies_filesystem_metadata_rotation_and_expiry() {
        let temp = Temp::new("tuf");
        let reference = copy_fixture(&temp, "reference", REFERENCE);
        fs::create_dir_all(reference.join("datastore")).unwrap();
        let first = verify_tuf_repository(
            &reference.join("metadata/1.root.json"),
            &reference.join("metadata"),
            &reference.join("targets"),
            &reference.join("datastore"),
        )
        .await
        .unwrap();
        assert!(first.root >= 1 && first.timestamp >= 1);
        fs::create_dir_all(reference.join("target-datastore")).unwrap();
        fs::create_dir_all(reference.join("node-datastore")).unwrap();
        let target = verify_tuf_target(
            &reference.join("metadata/1.root.json"),
            &reference.join("metadata"),
            &reference.join("targets"),
            &reference.join("target-datastore"),
            "file1.txt",
        )
        .await
        .unwrap();
        assert_eq!(
            target,
            include_bytes!("../tests/fixtures/tuf-reference/targets/file1.txt")
        );
        assert_eq!(
            verify_tuf_node_runtime(
                &reference.join("metadata/1.root.json"),
                &reference.join("metadata"),
                &reference.join("targets"),
                &reference.join("node-datastore"),
                "file1.txt",
            )
            .await
            .unwrap_err(),
            Error("node_layout_invalid")
        );
        let tampered_target = copy_fixture(&temp, "tampered-target", REFERENCE);
        let target_path = tampered_target.join("targets/file1.txt");
        fs::write(&target_path, b"substituted").unwrap();
        fs::create_dir_all(tampered_target.join("datastore")).unwrap();
        assert_eq!(
            verify_tuf_target(
                &tampered_target.join("metadata/1.root.json"),
                &tampered_target.join("metadata"),
                &tampered_target.join("targets"),
                &tampered_target.join("datastore"),
                "file1.txt",
            )
            .await
            .unwrap_err(),
            Error("tuf_target_verification_failed")
        );
        persist_fixture_trust_floor(&temp.path, &first).unwrap();
        let regressive = TrustFloor {
            root: first.root,
            timestamp: first.timestamp.saturating_sub(1),
            snapshot: first.snapshot,
            targets: first.targets,
        };
        assert_eq!(
            advance_trust_floor(&first, &regressive).unwrap_err(),
            Error("tuf_metadata_rollback")
        );
        assert_eq!(
            advance_trust_floor(&first, &first).unwrap_err(),
            Error("tuf_metadata_freeze")
        );
        let tampered = copy_fixture(&temp, "tampered", REFERENCE);
        fs::create_dir_all(tampered.join("datastore")).unwrap();
        let timestamp = tampered.join("metadata/timestamp.json");
        let mut bytes = fs::read(&timestamp).unwrap();
        let index = bytes.iter().rposition(|byte| *byte == b'0').unwrap();
        bytes[index] = b'1';
        fs::write(&timestamp, bytes).unwrap();
        assert_eq!(
            verify_tuf_repository(
                &tampered.join("metadata/1.root.json"),
                &tampered.join("metadata"),
                &tampered.join("targets"),
                &tampered.join("datastore")
            )
            .await
            .unwrap_err(),
            Error("tuf_verification_failed")
        );
        let rotated = copy_fixture(&temp, "rotated", ROTATED);
        fs::create_dir_all(rotated.join("targets")).unwrap();
        fs::create_dir_all(rotated.join("datastore")).unwrap();
        let rotated_floor = verify_tuf_repository(
            &rotated.join("1.root.json"),
            &rotated,
            &rotated.join("targets"),
            &rotated.join("datastore"),
        )
        .await
        .unwrap();
        assert_eq!(rotated_floor.root, 2);
        advance_trust_floor(&first, &rotated_floor).unwrap();
        persist_fixture_trust_floor(&temp.path, &rotated_floor).unwrap();
        let persisted: TrustFloor =
            serde_json::from_slice(&fs::read(temp.path.join("trust/floor.json")).unwrap()).unwrap();
        assert_eq!(persisted, rotated_floor);
        let expired = copy_fixture(&temp, "expired", EXPIRED);
        fs::create_dir_all(expired.join("targets")).unwrap();
        fs::create_dir_all(expired.join("datastore")).unwrap();
        assert_eq!(
            verify_tuf_repository(
                &expired.join("metadata/1.root.json"),
                &expired.join("metadata"),
                &expired.join("targets"),
                &expired.join("datastore")
            )
            .await
            .unwrap_err(),
            Error("tuf_verification_failed")
        );
    }

    #[test]
    fn sbom_is_artifact_bound_and_rejects_omission_substitution_and_license_gaps() {
        let target = sealed_target();
        validate_sealed_target(&target).unwrap();
        for field in [
            "rust",
            "npm",
            "build_outputs",
            "native_build_outputs",
            "native_build_sources",
            "payload_files",
        ] {
            let mut omitted = target.clone();
            omitted.artifact_sbom.inventory[field]
                .as_array_mut()
                .unwrap()
                .pop();
            // Even a producer recomputing all public hashes cannot change the
            // independently compiled complete expected inventory.
            omitted.artifact_sbom.inventory_sha256 =
                inventory_sha256(&omitted.artifact_sbom.inventory).unwrap();
            assert_eq!(
                validate_sealed_target(&omitted).unwrap_err(),
                Error("sealed_inventory_omission_or_substitution")
            );
        }
        for field in ["private_node", "native_toolchain", "license_coverage"] {
            let mut omitted = target.clone();
            omitted
                .artifact_sbom
                .inventory
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert_eq!(
                validate_sealed_target(&omitted).unwrap_err(),
                Error("sealed_inventory_omission_or_substitution")
            );
        }
        let mut substituted = target.clone();
        substituted.artifact_sbom.inventory["npm"][0]["payload_sha256"] =
            serde_json::json!("0".repeat(64));
        assert_eq!(
            validate_sealed_target(&substituted).unwrap_err(),
            Error("sealed_inventory_omission_or_substitution")
        );
    }

    fn sealed_input_root() -> PathBuf {
        PathBuf::from(
            std::env::var_os("CLIMAX_M15_SEALED_ROOT")
                .expect("run the confined M14 producer and m15-seal-fixture.py first"),
        )
    }
    fn sealed_target_bytes() -> Vec<u8> {
        fs::read(sealed_input_root().join("targets/sealed-update.json")).unwrap()
    }
    fn sealed_target() -> SealedUpdateTarget {
        serde_json::from_slice(&sealed_target_bytes()).unwrap()
    }
    fn qualified_bundle(temp: &Temp) -> BundleManifest {
        qualified_bundle_from(temp, &sealed_input_root())
    }
    fn qualified_bundle_from(temp: &Temp, input: &Path) -> BundleManifest {
        let target: SealedUpdateTarget =
            serde_json::from_slice(&fs::read(input.join("targets/sealed-update.json")).unwrap())
                .unwrap();
        for file in &target.manifest.files {
            temp.write(
                &format!("payload/{}", file.path),
                &fs::read(input.join("payload").join(&file.path)).unwrap(),
                file.mode,
            );
        }
        target.manifest
    }
    fn durable_state() -> DurableState {
        durable_state_from(&sealed_input_root())
    }
    fn durable_state_from(input: &Path) -> DurableState {
        let witness: Value =
            serde_json::from_slice(&fs::read(input.join("m14-witness.json")).unwrap()).unwrap();
        climax_broker::migration::validate_updater_durable_attestation(&witness).unwrap();
        let effect_sequence = witness["bundle"]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|op| op["t2_sequence"].as_u64().unwrap())
            .max()
            .unwrap_or(0);
        let owner_claim_high_water =
            witness["import_result"]["recovery_floor"]["owner_claim_high_water"]
                .as_u64()
                .unwrap();
        let unresolved_operations = witness["bundle"]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["classification"] != "terminal");
        DurableState {
            schema: "climax.m15-m14-durable-state/2".into(),
            floor: DurableFloor {
                schema_version: 14,
                owner_claim_high_water,
                trust_metadata_version: 5,
                effect_sequence,
            },
            m14_attestation: witness,
            nonremovable_domains: REQUIRED_NONREMOVABLE_DOMAINS
                .iter()
                .map(|d| (*d).to_owned())
                .collect(),
            unresolved_operations,
        }
    }
    fn write_durable(temp: &Temp) {
        write_durable_from(temp, &sealed_input_root());
    }
    fn write_durable_from(temp: &Temp, input: &Path) {
        let path = temp.path.join("state/m14-durable-state.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_json_new(&path, &durable_state_from(input), "durable_state_invalid").unwrap();
    }
    fn sealed_repository(temp: &Temp, label: &str) -> PathBuf {
        sealed_repository_from(temp, label, &sealed_input_root())
    }
    fn sealed_repository_from(temp: &Temp, label: &str, input: &Path) -> PathBuf {
        let dest = temp.path.join(label);
        for dir in ["metadata", "targets"] {
            fs::create_dir_all(dest.join(dir)).unwrap();
            for entry in fs::read_dir(input.join(dir)).unwrap() {
                let entry = entry.unwrap();
                fs::copy(entry.path(), dest.join(dir).join(entry.file_name())).unwrap();
            }
        }
        dest
    }

    #[test]
    fn old_updater_local_partial_target_and_witness_are_rejected() {
        let legacy: Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/tuf-sealed-update/targets/sealed-update.json"
        ))
        .unwrap();
        assert!(serde_json::from_value::<SealedUpdateTarget>(legacy).is_err());
        let witness = serde_json::json!({
            "schema":"climax.m15-m14-durable-attestation/1",
            "bundle":{"schema":"climax.m14-bundle/1","secrets_included":false,
                "claims":[{"kind":"foreign_tombstone","runnable":false,"owner":{},"retry":{}}]},
            "import_result":{},"verification":{},"restore_verification":{}
        });
        assert!(climax_broker::migration::validate_updater_durable_attestation(&witness).is_err());
    }

    #[tokio::test]
    async fn sealed_update_path_binds_tuf_floor_payload_and_activation_recovery() {
        let temp = Temp::new("sealed-update");
        let expected = qualified_bundle(&temp);
        write_durable(&temp);
        let repository = sealed_repository(&temp, "sealed");
        let target: SealedUpdateTarget = serde_json::from_slice(
            &fs::read(repository.join("targets/sealed-update.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(target.manifest, expected);

        verify_and_stage_fixture_update(
            &temp.path,
            &repository.join("metadata/1.root.json"),
            &repository.join("metadata"),
            &repository.join("targets"),
            "sealed-update.json",
            &temp.path.join("payload"),
        )
        .await
        .unwrap();
        let pending = load_updater_state(&temp.path).unwrap().pending.unwrap();
        let staged = staged_directory(&temp.path, &pending.target).unwrap();
        let intent = SealedActivationIntent {
            release: pending.release.clone(),
            manifest_sha256: pending.manifest_sha256.clone(),
            target_sha256: pending.target_sha256.clone(),
            rollback: false,
        };
        write_activation_intent(&temp.path, &intent).unwrap();
        fs::create_dir_all(temp.path.join("versions")).unwrap();
        fs::rename(&staged, temp.path.join("versions/sealed-r1")).unwrap();
        recover_sealed_fixture_update(&temp.path).unwrap();
        let state = load_updater_state(&temp.path).unwrap();
        assert_eq!(state.active.unwrap().release, "sealed-r1");
        assert!(state.pending.is_none());
        assert_eq!(fs::read(temp.path.join("active")).unwrap(), b"sealed-r1");
        assert!(temp.path.join("state/owned-installation.json").is_file());
        assert_eq!(
            verify_and_stage_fixture_update(
                &temp.path,
                &repository.join("metadata/1.root.json"),
                &repository.join("metadata"),
                &repository.join("targets"),
                "sealed-update.json",
                &temp.path.join("payload"),
            )
            .await
            .unwrap_err(),
            Error("tuf_metadata_freeze")
        );
    }

    #[tokio::test]
    async fn sealed_update_rejects_old_root_replay_and_target_substitution() {
        let temp = Temp::new("sealed-replay");
        qualified_bundle(&temp);
        write_durable(&temp);
        let repository = sealed_repository(&temp, "sealed");
        let prior = PersistentUpdaterState {
            schema: "climax.m15-updater-state/1".into(),
            trust: TrustFloor {
                root: 2,
                timestamp: 2,
                snapshot: 2,
                targets: 2,
            },
            root_sha256: "0".repeat(64),
            metadata_chain_sha256: "1".repeat(64),
            trusted_root: fs::read(repository.join("metadata/1.root.json")).unwrap(),
            pending: None,
            active: None,
        };
        persist_updater_state(&temp.path, &prior).unwrap();
        assert_eq!(
            verify_and_stage_fixture_update(
                &temp.path,
                &repository.join("metadata/1.root.json"),
                &repository.join("metadata"),
                &repository.join("targets"),
                "sealed-update.json",
                &temp.path.join("payload"),
            )
            .await
            .unwrap_err(),
            Error("tuf_metadata_rollback")
        );
        let clean = Temp::new("sealed-substitution");
        qualified_bundle(&clean);
        write_durable(&clean);
        let tampered = sealed_repository(&clean, "tampered");
        fs::write(
            tampered.join(format!(
                "targets/{}.sealed-update.json",
                sha(&sealed_target_bytes())
            )),
            b"substituted",
        )
        .unwrap();
        assert_eq!(
            verify_and_stage_fixture_update(
                &clean.path,
                &tampered.join("metadata/1.root.json"),
                &tampered.join("metadata"),
                &tampered.join("targets"),
                "sealed-update.json",
                &clean.path.join("payload"),
            )
            .await
            .unwrap_err(),
            Error("tuf_target_verification_failed")
        );
    }

    #[test]
    fn serialized_sealed_manifest_enforces_q10_q11_node_and_durable_fences() {
        let target = sealed_target();

        let mut q10 = target.clone();
        q10.manifest.profile = "climax-linux-restricted-oci-v1".into();
        assert_eq!(
            validate_sealed_target(&q10).unwrap_err(),
            Error("q10_crun_1_29_1_not_shippable")
        );
        let mut q11 = target.clone();
        q11.manifest.platform = "macos".into();
        q11.manifest.profile = "climax-macos-native-host-user-v1".into();
        q11.manifest.platform_status = "supported".into();
        assert_eq!(
            validate_sealed_target(&q11).unwrap_err(),
            Error("q11_macos_unqualified")
        );
        let mut node = target.clone();
        node.manifest.node.executable_sha256 = "0".repeat(64);
        assert_eq!(
            validate_sealed_target(&node).unwrap_err(),
            Error("node_identity_mismatch")
        );
        let mut durable = target.clone();
        durable.durable.m14_attestation_sha256 = "0".repeat(64);
        let current = durable_state();
        assert_eq!(
            require_durable_state(&current, &durable.durable, &durable.compatibility).unwrap_err(),
            Error("accepted_m14_evidence_mismatch")
        );
        let mut substituted_artifact = target.clone();
        substituted_artifact.artifact_sbom.inventory["npm"][0]["payload_sha256"] =
            serde_json::json!("0".repeat(64));
        assert_eq!(
            validate_sealed_target(&substituted_artifact).unwrap_err(),
            Error("sealed_inventory_omission_or_substitution")
        );
        for section in [
            "bundle",
            "import_result",
            "verification",
            "restore_verification",
        ] {
            let mut incomplete_m14 = durable_state();
            incomplete_m14
                .m14_attestation
                .as_object_mut()
                .unwrap()
                .remove(section);
            assert_eq!(
                require_durable_state(&incomplete_m14, &target.durable, &target.compatibility)
                    .unwrap_err(),
                Error("durable_state_invalid"),
                "accepted missing M14 {section}",
            );
        }
        let mut forged_m14 = durable_state();
        forged_m14.m14_attestation["bundle"]["claims"][0]["runnable"] = serde_json::json!(true);
        assert_eq!(
            require_durable_state(&forged_m14, &target.durable, &target.compatibility).unwrap_err(),
            Error("durable_state_invalid")
        );
        let mut trust_rewound = durable_state();
        trust_rewound.floor.trust_metadata_version = 9;
        assert_eq!(
            require_durable_state(&trust_rewound, &target.durable, &target.compatibility)
                .unwrap_err(),
            Error("trust_rollback_incompatible")
        );
        let mut effect_rewound = durable_state();
        effect_rewound.floor.effect_sequence = 65;
        assert_eq!(
            require_durable_state(&effect_rewound, &target.durable, &target.compatibility)
                .unwrap_err(),
            Error("effect_history_rollback_incompatible")
        );
    }

    #[tokio::test]
    async fn activation_revalidates_staged_payload_and_retains_active_bundle() {
        let temp = Temp::new("sealed-adversarial");
        qualified_bundle(&temp);
        write_durable(&temp);
        let repository = sealed_repository(&temp, "sealed");
        verify_and_stage_fixture_update(
            &temp.path,
            &repository.join("metadata/1.root.json"),
            &repository.join("metadata"),
            &repository.join("targets"),
            "sealed-update.json",
            &temp.path.join("payload"),
        )
        .await
        .unwrap();
        let pending = load_updater_state(&temp.path).unwrap().pending.unwrap();
        let staged = staged_directory(&temp.path, &pending.target).unwrap();
        fs::write(
            staged.join("payload/runtime/node/bin/node"),
            b"substituted-node",
        )
        .unwrap();
        assert_eq!(
            activate_sealed_fixture_update(&temp.path).unwrap_err(),
            Error("sealed_payload_substitution")
        );

        fs::remove_dir_all(staged).unwrap();
        let temp = Temp::new("sealed-active-retention");
        qualified_bundle(&temp);
        write_durable(&temp);
        let repository = sealed_repository(&temp, "sealed");
        verify_and_stage_fixture_update(
            &temp.path,
            &repository.join("metadata/1.root.json"),
            &repository.join("metadata"),
            &repository.join("targets"),
            "sealed-update.json",
            &temp.path.join("payload"),
        )
        .await
        .unwrap();
        activate_sealed_fixture_update(&temp.path).unwrap();
        assert_eq!(
            uninstall_retired_fixture_update(&temp.path).unwrap_err(),
            Error("active_bundle_retention_required")
        );
        let mut retired = load_updater_state(&temp.path).unwrap();
        retired.active = None;
        persist_updater_state(&temp.path, &retired).unwrap();
        fs::remove_file(temp.path.join("active")).unwrap();
        assert!(
            load_durable_state(&temp.path)
                .unwrap()
                .unresolved_operations
        );
        assert_eq!(
            uninstall_retired_fixture_update(&temp.path).unwrap_err(),
            Error("unresolved_operation_retention_required")
        );
        assert_eq!(
            recover_uninstall_fixture_update(&temp.path).unwrap_err(),
            Error("unresolved_operation_retention_required")
        );
    }

    #[tokio::test]
    async fn rollback_and_uninstall_recovery_preserve_durable_domains() {
        let temp = Temp::new("sealed-recovery");
        let completed = sealed_input_root().with_file_name("sealed-completed");
        qualified_bundle_from(&temp, &completed);
        write_durable_from(&temp, &completed);
        assert!(
            !load_durable_state(&temp.path)
                .unwrap()
                .unresolved_operations
        );
        let repository = sealed_repository_from(&temp, "sealed", &completed);
        verify_and_stage_fixture_update(
            &temp.path,
            &repository.join("metadata/1.root.json"),
            &repository.join("metadata"),
            &repository.join("targets"),
            "sealed-update.json",
            &temp.path.join("payload"),
        )
        .await
        .unwrap();
        activate_sealed_fixture_update(&temp.path).unwrap();

        let mut state = load_updater_state(&temp.path).unwrap();
        state.active = Some(ActiveUpdate {
            release: "newer-binary".into(),
            manifest_sha256: "3".repeat(64),
            target_sha256: "4".repeat(64),
        });
        persist_updater_state(&temp.path, &state).unwrap();
        replace_atomic(&temp.path.join("active"), b"newer-binary").unwrap();
        let target_bytes =
            fs::read(temp.path.join("versions/sealed-r1/sealed-update.json")).unwrap();
        let target: SealedUpdateTarget = serde_json::from_slice(&target_bytes).unwrap();
        let intent = SealedActivationIntent {
            release: "sealed-r1".into(),
            manifest_sha256: manifest_digest(&target.manifest).unwrap(),
            target_sha256: sha(&target_bytes),
            rollback: true,
        };
        write_activation_intent(&temp.path, &intent).unwrap();
        recover_sealed_fixture_update(&temp.path).unwrap();
        assert_eq!(fs::read(temp.path.join("active")).unwrap(), b"sealed-r1");

        let mut retired = load_updater_state(&temp.path).unwrap();
        retired.active = None;
        persist_updater_state(&temp.path, &retired).unwrap();
        fs::remove_file(temp.path.join("active")).unwrap();
        let ownership = load_owned_installation(&temp.path).unwrap();
        let first = ownership.resources.first().unwrap().clone();
        fs::remove_file(temp.path.join(&first.path)).unwrap();
        let intent = UninstallIntent {
            schema: "climax.m15-uninstall-intent/2".into(),
            release: ownership.release.clone(),
            manifest_sha256: ownership.manifest_sha256.clone(),
            target_sha256: ownership.target_sha256.clone(),
            m14_attestation_sha256: ownership.m14_attestation_sha256.clone(),
            nonremovable_domains: ownership.nonremovable_domains.clone(),
            resources: ownership.resources,
            next: 0,
        };
        write_json_new(
            &uninstall_intent_path(&temp.path),
            &intent,
            "uninstall_intent_invalid",
        )
        .unwrap();
        let report = recover_uninstall_fixture_update(&temp.path).unwrap();
        assert!(!report.removed.is_empty());
        assert!(temp.path.join("state/m14-durable-state.json").is_file());
        assert!(temp.path.join("trust/updater-state.json").is_file());
        assert!(temp.path.join("state/owned-installation.json").is_file());
    }
}
