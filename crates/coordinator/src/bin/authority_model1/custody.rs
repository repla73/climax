use super::*;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub(super) socket: String,
    pub(super) host: String,
    pub(super) channel_fingerprint: String,
    pub(super) certificate_chain: Vec<String>,
    pub(super) private_key: String,
    pub(super) roots: Vec<String>,
}
pub(crate) fn private(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| "protected_path")?;
    require(
        !m.file_type().is_symlink()
            && m.uid() == rustix::process::getuid().as_raw()
            && m.mode() & 0o077 == 0
            && path.is_absolute()
            && fs::canonicalize(path).map_err(|_| "protected_path")? == path,
        "protected_path",
    )
}
pub(crate) fn endpoint_peer(socket: &OwnedSocket, stream: &UnixStream, expected_uid: u32) -> Result<()> {
    socket.check().map_err(|_| "protected_socket")?;
    require(rustix::net::sockopt::socket_peercred(stream).map_err(|_| "authentication")?.uid.as_raw()
        == expected_uid, "authentication")
}


/// Pins both protected identity and bytes. An in-place credential replacement
/// and an inode swap containing identical bytes both invalidate this session.
#[derive(Clone)]
pub(super) struct FilePin {
    pub(super) path: String,
    device: u64,
    inode: u64,
    digest: String,
}
impl FilePin {
    pub(super) fn read(path: &str) -> Result<(Self, Vec<u8>)> {
        let path_ref = Path::new(path);
        private(path_ref)?;
        let before = fs::symlink_metadata(path_ref).map_err(|_| "protected_path")?;
        require(before.is_file() && before.nlink() == 1 && before.len() <= 65536, "protected_path")?;
        let raw = fs::read(path_ref).map_err(|_| "protected_path")?;
        private(path_ref)?;
        let after = fs::symlink_metadata(path_ref).map_err(|_| "protected_path")?;
        require(raw.len() <= 65536 && before.dev() == after.dev() && before.ino() == after.ino()
            && before.len() == after.len() && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec() && after.nlink() == 1, "protected_path")?;
        Ok((Self { path: path.into(), device: after.dev(), inode: after.ino(),
            digest: climax_host_channel::hash(&raw) }, raw))
    }
    pub(super) fn check(&self) -> Result<()> {
        let (actual, _) = Self::read(&self.path)?;
        require(self.device == actual.device && self.inode == actual.inode
            && self.digest == actual.digest, "credential_changed")
    }
}
#[derive(Clone)]
pub(super) struct SessionCustody {
    listener: Arc<OwnedSocket>,
    peer: Arc<UnixStream>,
    uid: u32,
    files: Arc<Vec<FilePin>>,
}
impl SessionCustody {
    pub(super) fn new(config: &Config, config_pin: FilePin, listener: Arc<OwnedSocket>, stream: &UnixStream)
        -> Result<(Self, Credentials)>
    {
        let uid = rustix::process::getuid().as_raw();
        endpoint_peer(&listener, stream, uid)?;
        config_pin.check()?;
        let mut files = vec![config_pin];
        let mut certs = |paths: &[String]| -> Result<Vec<CertificateDer<'static>>> {
            require(!paths.is_empty() && paths.len() <= 8, "authentication")?;
            paths.iter().map(|path| {
                let (pin, raw) = FilePin::read(path)?;
                files.push(pin);
                Ok(CertificateDer::from(raw))
            }).collect()
        };
        let chain = certs(&config.certificate_chain)?;
        let roots = certs(&config.roots)?;
        let (pin, raw) = FilePin::read(&config.private_key)?;
        files.push(pin);
        let credentials = Credentials { chain, roots,
            key: PrivateKeyDer::try_from(raw).map_err(|_| "authentication")? };
        let custody = Self { listener, peer: Arc::new(stream.try_clone().map_err(|_| "transport")?),
            uid, files: Arc::new(files) };
        custody.check()?;
        Ok((custody, credentials))
    }
    pub(super) fn check(&self) -> Result<()> {
        endpoint_peer(&self.listener, &self.peer, self.uid)?;
        for file in self.files.iter() { file.check()?; }
        Ok(())
    }
}
