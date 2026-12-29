//! Fixture-only authentication and immutable Linux attachments. No wire Booleans.
use crate::{Result, need};
use rustix::{
    fd::AsFd,
    fs::{MemfdFlags, SealFlags},
};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Write, os::unix::fs::FileExt};

pub const MAX_BYTES: usize = 1_048_576;
/// RFC 2104 HMAC-SHA-256 with fixed 32-byte synthetic keys. Not a production key API.
pub(crate) fn mac(key: &[u8; 32], domain: &[u8], raw: &[u8]) -> [u8; 32] {
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for i in 0..32 {
        inner[i] ^= key[i];
        outer[i] ^= key[i];
    }
    let mut h = Sha256::new();
    h.update(inner);
    h.update(domain);
    h.update(raw);
    let mut o = Sha256::new();
    o.update(outer);
    o.update(h.finalize());
    o.finalize().into()
}
pub(crate) fn authentic(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |n, (x, y)| n | (x ^ y)) == 0
}
/// Only the fixture broker constructs signed messages. No signing key in requests.
pub struct FixtureBroker {
    key: [u8; 32],
}
impl FixtureBroker {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }
    pub fn seal_native(&self, original: &[u8]) -> Result<SealedAuthorization> {
        climax_contracts::native::Record::decode(original, "helper-authorization", true)?;
        Ok(SealedAuthorization {
            file: sealed(original)?,
            tag: mac(
                &self.key,
                b"climax.native.helper-authorization/2\0",
                original,
            ),
        })
    }
    pub fn seal(&self, original: &[u8]) -> Result<SealedAuthorization> {
        let tag = mac(&self.key, b"Climax/M09/fixture-broker/1\0", original);
        Ok(SealedAuthorization {
            file: sealed(original)?,
            tag,
        })
    }
}
/// A transferred immutable descriptor plus detached authentication over original bytes.
/// The receiver always verifies both seals and MAC. Import does not authenticate.
pub struct SealedAuthorization {
    file: File,
    tag: [u8; 32],
}
impl SealedAuthorization {
    pub fn import(file: File, tag: [u8; 32]) -> Self {
        Self { file, tag }
    }
    pub fn file(&self) -> &File {
        &self.file
    }
    pub fn tag(&self) -> [u8; 32] {
        self.tag
    }
    pub(crate) fn verify(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        let raw = read_sealed(&self.file)?;
        need(
            authentic(
                &self.tag,
                &mac(
                    key,
                    if climax_contracts::canonical::parse(&raw)?["schema"]
                        == "climax.helper-authorization/2"
                    {
                        b"climax.native.helper-authorization/2\0"
                    } else {
                        b"Climax/M09/fixture-broker/1\0"
                    },
                    &raw,
                ),
            ),
            "peer_denied",
        )?;
        Ok(raw)
    }
}
pub struct ProtectedHandle {
    pub role: String,
    pub file: File,
}
impl ProtectedHandle {
    pub fn fixture(role: &str, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            role: role.into(),
            file: sealed(bytes)?,
        })
    }
}
pub fn sealed(bytes: &[u8]) -> Result<File> {
    need(bytes.len() <= MAX_BYTES, "bounds_exceeded")?;
    let fd = rustix::fs::memfd_create(
        c"climax-m09-fixture",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?;
    let mut f = File::from(fd);
    f.write_all(bytes)?;
    rustix::fs::fcntl_add_seals(
        &f,
        SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE,
    )?;
    Ok(f)
}
pub(crate) fn read_sealed(f: &File) -> Result<Vec<u8>> {
    let seals = rustix::fs::fcntl_get_seals(f.as_fd())?;
    need(
        seals.contains(SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE),
        "unprotected_handle",
    )?;
    let m = f.metadata()?;
    need(
        m.is_file() && m.len() <= MAX_BYTES as u64,
        "bounds_exceeded",
    )?;
    let mut raw = vec![0; m.len() as usize];
    f.read_exact_at(&mut raw, 0)?;
    Ok(raw)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc4231_vectors_and_separate_domains() {
        let mut key = [0u8; 32];
        key[..20].fill(0x0b);
        assert_eq!(
            climax_contracts::canonical::hex(&mac(&key, b"", b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        assert_eq!(
            climax_contracts::canonical::hex(&mac(&key, b"", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_ne!(
            mac(&key, b"broker\0", b"same"),
            mac(&key, b"helper\0", b"same")
        );
    }
}
