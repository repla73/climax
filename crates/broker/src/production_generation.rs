//! One protected admission generation, independent of the execution database.
use crate::sqlite::PendingWrite;
use climax_contracts::canonical::{canonical, hex, raw_digest};
use climax_ipc::{Result, err, keys, need, production as disk, text, uint};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs::{self, File}, io::{Read, Write}, os::fd::AsRawFd, path::{Path, PathBuf}};

const NAME: &str = "execution-admission.json";
const MARKERS: &str = "execution-reservations.json";
const SCHEMA: &str = "climax.execution-admission/1";
const DAY: u64 = 86_400_000;
// The committed marker map uses the 128-member canonical wire format.
const LIMIT: usize = 128;

fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, PartialEq, Eq)]
struct Head {
    schema: String,
    host: Value,
    generation: String,
    opened_ms: u64,
}

pub(super) struct Generation {
    path: PathBuf,
    head: Head,
    markers: BTreeMap<String, String>,
    limit: usize,
    elapsed_since_rotation: std::time::Instant,
}

impl Generation {
    pub(super) fn initialize(parent: &Path, host: &Value) -> Result<()> {
        let path = parent.join(NAME);
        if Self::existing(&path, host)?.is_some() { return Ok(()); }
        let head=Self::fresh(host.clone(), now_ms()?)?;
        Self::publish(&path, &Self::head_value(&head))
    }

    pub(super) fn start(parent: &Path, host: &Value) -> Result<Self> {
        let path = parent.join(NAME);
        let old = Self::existing(&path, host)?.ok_or("admission_generation_missing")?;
        // Restart never reopens a generation with possibly spent reservations.
        let mut owner=Self { path, head:old, markers:BTreeMap::new(), limit:LIMIT,
                             elapsed_since_rotation:std::time::Instant::now() };
        owner.select(&Self::fresh(host.clone(),now_ms()?)?)?;
        Ok(owner)
    }

    fn existing(path: &Path, host: &Value) -> Result<Option<Head>> {
        if let Err(error) = fs::symlink_metadata(path) {
            if error.kind() == std::io::ErrorKind::NotFound { return Ok(None); }
            return Err(err(error));
        }
        let value = disk::load(path)?;
        keys(&value, &["schema", "host", "generation", "opened_ms"])?;
        let head = Head {
            schema: text(&value["schema"])?.into(),
            host: value["host"].clone(),
            generation: text(&value["generation"])?.into(),
            opened_ms: uint(&value["opened_ms"])?,
        };
        need(head.schema == SCHEMA && head.host == *host && valid_digest(&head.generation),
             "admission_generation_integrity")?;
        Ok(Some(head))
    }

    fn fresh(host: Value, opened_ms: u64) -> Result<Head> {
        let mut random = [0_u8; 32];
        File::open("/dev/urandom").map_err(err)?.read_exact(&mut random).map_err(err)?;
        Ok(Head { schema: SCHEMA.into(), host, generation: hex(&random), opened_ms })
    }

    fn head_value(head: &Head) -> Value {
        json!({"schema":head.schema,"host":head.host,"generation":head.generation,"opened_ms":head.opened_ms})
    }

    fn publish(path: &Path, value: &Value) -> Result<()> {
        use rustix::fs::{AtFlags, Mode, OFlags, CWD};
        use std::os::unix::fs::MetadataExt;
        let parent = path.parent().ok_or("admission_generation_custody")?;
        climax_ipc::private_root(parent)?;
        let directory = File::open(parent).map_err(err)?;
        let name = path.file_name().ok_or("admission_generation_custody")?;
        let pending = if name == NAME { ".execution-admission.pending" } else {
            need(name == MARKERS,"admission_generation_custody")?;
            ".execution-reservations.pending"
        };
        // Only the native owner can leave this unpublished successor. Once
        // publication fails that owner closes and the next start rotates.
        match fs::symlink_metadata(parent.join(pending)) {
            Ok(meta) => {
                need(meta.is_file() && meta.uid() == rustix::process::geteuid().as_raw()
                     && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600,
                     "admission_generation_custody")?;
                rustix::fs::unlinkat(&directory, pending, AtFlags::empty()).map_err(err)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(err(error)),
        }
        let mut file = File::from(rustix::fs::openat(&directory, ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC, Mode::from_raw_mode(0o600)).map_err(err)?);
        file.write_all(&canonical(value)?).map_err(err)?;
        file.sync_all().map_err(err)?;
        let fd = format!("/proc/self/fd/{}", file.as_raw_fd());
        rustix::fs::linkat(CWD, fd, &directory, pending, AtFlags::SYMLINK_FOLLOW).map_err(err)?;
        rustix::fs::renameat(&directory, pending, &directory, name).map_err(err)?;
        directory.sync_all().map_err(err)
    }

    fn expired(&self, now: u64) -> bool {
        self.elapsed_since_rotation.elapsed() >= std::time::Duration::from_millis(DAY)
            || now.checked_sub(self.head.opened_ms).is_none_or(|age| age >= DAY)
    }

    fn marker_path(&self) -> PathBuf { self.path.with_file_name(MARKERS) }

    fn marker_value(head: &Head, markers:&BTreeMap<String,String>) -> Value {
        json!({"schema":"climax.execution-reservations/1","generation":head.generation,"markers":markers})
    }

    fn select(&mut self, head: &Head) -> Result<()> {
        let empty=BTreeMap::new();
        Self::publish(&self.path,&Self::head_value(head))?;
        Self::publish(&self.marker_path(),&Self::marker_value(head,&empty))?;
        self.head=head.clone();
        self.markers=empty;
        self.elapsed_since_rotation=std::time::Instant::now();
        Ok(())
    }

    fn check_head(&self) -> Result<()> {
        need(Self::existing(&self.path,&self.head.host)?.as_ref()==Some(&self.head),
             "admission_generation_integrity")
    }

    fn markers_intact(&self) -> bool {
        disk::load(&self.marker_path()).is_ok_and(|value|value==Self::marker_value(&self.head,&self.markers))
    }

    fn roll(&mut self, now: u64) -> Result<()> {
        self.check_head()?;
        if self.markers.len() >= self.limit || self.expired(now) || !self.markers_intact() {
            self.select(&Self::fresh(self.head.host.clone(), now)?)?;
        }
        Ok(())
    }

    pub(super) fn current(&mut self) -> Result<&str> {
        self.roll(now_ms()?)?;
        Ok(&self.head.generation)
    }

    fn check(&mut self, key: &str, slot: &str, request: &str, now: u64) -> Result<()> {
        self.roll(now)?;
        self.check_selected(key, slot, request)
    }

    fn check_selected(&self, key: &str, slot: &str, request: &str) -> Result<()> {
        let qualified = key.strip_prefix("g-").and_then(|rest| rest.split_once('.'));
        need(qualified.is_some_and(|(generation, nonce)| generation == self.head.generation
             && !nonce.is_empty()), "history_unavailable")?;
        if let Some(previous) = self.markers.get(slot) {
            return Err(if previous == request { "history_unavailable" } else { "retry_conflict" }.into());
        }
        Ok(())
    }

    pub(super) fn require_unspent(&self, retry: &Value, raw: &[u8]) -> Result<()> {
        self.check_head()?;
        need(!self.expired(now_ms()?) && self.markers.len() < self.limit && self.markers_intact(),
             "history_unavailable")?;
        let slot = climax_contracts::migration::slot(retry)?;
        let key = text(&retry["key"])?;
        self.check_selected(key, &slot, &raw_digest(hex(raw).as_bytes()))
    }

    pub(super) fn prepare_claim(&mut self, write: &PendingWrite<'_>) -> Result<Option<(String, String)>> {
        let mut fresh = write.next.claims().iter().filter(|(slot, claim)|
            !write.parent.claims().contains_key(*slot) && claim.value()["kind"] == "local_owner");
        let Some((slot, claim)) = fresh.next() else { return Ok(None); };
        need(fresh.next().is_none(), "admission_generation_integrity")?;
        let value = claim.value();
        let key = value["retry"]["key"].as_str().ok_or("schema_invalid")?;
        let body = value["original_request_hex"].as_str().ok_or("schema_invalid")?;
        let digest = raw_digest(body.as_bytes());
        self.check(key, slot, &digest, now_ms()?)?;
        Ok(Some((slot.clone(), digest)))
    }

    pub(super) fn reserve(&mut self, (slot, digest): (String, String)) -> Result<()> {
        self.check_head()?;
        need(self.markers_intact(),"history_unavailable")?;
        let mut markers = self.markers.clone();
        need(markers.insert(slot,digest).is_none() && markers.len() <= self.limit,
             "admission_generation_integrity")?;
        Self::publish(&self.marker_path(),&Self::marker_value(&self.head,&markers))?;
        self.markers=markers;
        Ok(())
    }
}

fn now_ms() -> Result<u64> {
    u64::try_from(climax_ipc::now_ms()?).map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let parent = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("disposable native root"));
            fs::create_dir_all(&parent).unwrap();
            let token = Generation::fresh(json!({}), 0).unwrap().generation;
            let path = parent.join(format!("admission-{token}"));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); }
    }

    #[test]
    fn production_markers_rotate_before_129_without_restart() {
        let fixture = Fixture::new();
        let host = json!({"ref":"broker-fixture"});
        Generation::initialize(&fixture.0, &host).unwrap();
        let mut guard = Generation::start(&fixture.0, &host).unwrap();
        let first = guard.current().unwrap().to_owned();
        let request = "b".repeat(64);
        for index in 1..=128 {
            assert_eq!(guard.current().unwrap(), first.as_str());
            let key = format!("g-{first}.request-{index}");
            let slot = format!("{index:064x}");
            guard.check(&key, &slot, &request, guard.head.opened_ms).unwrap();
            guard.reserve((slot, request.clone())).unwrap();
        }
        let second = guard.current().unwrap().to_owned();
        assert_ne!(second, first);
        let slot = format!("{:064x}", 129);
        let now = guard.head.opened_ms;
        assert_eq!(
            guard.check(&format!("g-{first}.unused"), &slot, &request, now),
            Err("history_unavailable".into())
        );
        guard.check(&format!("g-{second}.fresh"), &slot, &request, now).unwrap();
        guard.reserve((slot, request)).unwrap();
        assert!(guard.markers_intact());
    }

    #[test]
    fn generation_bounds_reservations_and_refuses_an_old_store_restore() {
        let fixture = Fixture::new();
        let host = json!({"ref":"broker-fixture"});
        assert!(Generation::start(&fixture.0, &host).is_err());
        Generation::initialize(&fixture.0, &host).unwrap();
        let mut guard = Generation::start(&fixture.0, &host).unwrap();
        guard.limit = 2;
        let original = format!("g-{}.original", guard.current().unwrap());
        let slot = "a".repeat(64);
        let request = "b".repeat(64);
        let now = guard.head.opened_ms;
        assert_eq!(guard.check("original", &slot, &request, now), Err("history_unavailable".into()));
        guard.check(&original, &slot, &request, now).unwrap();
        guard.reserve((slot.clone(), request.clone())).unwrap();
        assert_eq!(guard.check(&original, &slot, &request, now), Err("history_unavailable".into()));
        assert_eq!(guard.check(&original, &slot, &"c".repeat(64), now), Err("retry_conflict".into()));

        let before_rotation = fs::read(&guard.path).unwrap();
        guard.reserve(("d".repeat(64), request.clone())).unwrap();
        assert_eq!(guard.check(&original, &slot, &request, now), Err("history_unavailable".into()));
        for index in 0..3 {
            let current = format!("g-{}.request-{index}", guard.current().unwrap());
            guard.check(&current, &slot, &request, guard.head.opened_ms).unwrap();
            guard.reserve((slot.clone(), request.clone())).unwrap();
            guard.reserve(("d".repeat(64), request.clone())).unwrap();
            guard.roll(guard.head.opened_ms).unwrap();
            assert!(guard.markers.is_empty());
        }
        let previous = guard.head.generation.clone();
        fs::remove_file(guard.marker_path()).unwrap();
        assert_ne!(guard.current().unwrap(),previous);
        let previous = guard.head.generation.clone();
        guard.roll(guard.head.opened_ms + DAY).unwrap();
        assert_ne!(previous, guard.head.generation);
        let previous = guard.head.generation.clone();
        guard.roll(guard.head.opened_ms - 1).unwrap();
        assert_ne!(previous, guard.head.generation);
        fs::write(&guard.path, before_rotation).unwrap();
        let mut restarted = Generation::start(&fixture.0, &host).unwrap();
        assert_eq!(restarted.check(&original, &slot, &request, restarted.head.opened_ms),
                   Err("history_unavailable".into()));
        assert!(restarted.markers.is_empty());
    }
}
