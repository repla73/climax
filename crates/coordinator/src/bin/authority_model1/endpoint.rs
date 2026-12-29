pub(super) struct Endpoint {
    config: Config,
    config_pin: FilePin,
    listener: Arc<OwnedSocket>,
    ready: tokio::net::UnixListener,
    disabled: bool,
    session: Option<Session>,
    // Sticky process-local opt-in. Closing a v2 stream must not disarm finite
    // online security-expiry work or reset the canonical process highwater.
    idle_v2_used: bool,
    #[cfg(test)]
    last_diagnostic: Option<diagnostic::Diagnostic>,
}
impl Endpoint {
    pub(super) fn open(path: &str) -> Result<Self> {
        let (config_pin, raw) = FilePin::read(path)?;
        let config: Config = serde_json::from_slice(&raw).map_err(|_| "schema_invalid")?;
        require(!config.host.is_empty() && config.channel_fingerprint.len() == 64, "schema_invalid")?;
        let socket = Path::new(&config.socket);
        private(socket.parent().ok_or("protected_path")?)?;
        require(socket.is_absolute(), "protected_path")?;
        let listener = Arc::new(OwnedSocket::bind(socket, 0o600).map_err(|_| "protected_socket")?);
        let ready = tokio::net::UnixListener::from_std(listener.listener.try_clone().map_err(|_| "transport")?)
            .map_err(|_| "transport")?;
        Ok(Self { config, config_pin, listener, ready, disabled: false, session: None, idle_v2_used: false,
            #[cfg(test)] last_diagnostic: None })
    }

    pub(super) fn idle_expiry_enabled(&self) -> bool { self.idle_v2_used }

    pub(super) fn custody_paths(&self) -> Vec<std::path::PathBuf> {
        self.listener.custody_paths().into_iter().chain(
            std::iter::once(std::path::PathBuf::from(&self.config_pin.path))
                .chain(self.config.certificate_chain.iter().map(std::path::PathBuf::from))
                .chain(self.config.roots.iter().map(std::path::PathBuf::from))
                .chain(std::iter::once(std::path::PathBuf::from(&self.config.private_key)))).collect()
    }

    /// One cancellation-safe owner wake: listener, mailbox or terminal task.
    /// The persistent transport task survives maintenance and other lane wakes.
    pub(super) async fn next(&mut self) -> Result<Event> {
        if self.disabled { return std::future::pending().await; }
        if let Some(session) = &mut self.session {
            let terminal = tokio::select! {
                request = session.receiver.recv() => {
                    if let Some(request) = request { return Ok(Event::Request(request)); }
                    // A closed mailbox must not become a permanently ready spin.
                    (&mut session.task).await
                },
                result = &mut session.task => result,
            };
            if let Some(record) = session.progress.terminal(&terminal) {
                record.emit();
                #[cfg(test)] { self.last_diagnostic = Some(record); }
            }
            self.session = None;
            return Ok(Event::Transport);
        }
        let (stream, _) = match self.ready.accept().await {
            Ok(accepted) => accepted,
            Err(_) => { self.disabled = true; return Err("transport"); },
        };
        let stream = stream.into_std().map_err(|_| "transport")?;
        let (custody, credentials) = SessionCustody::new(
            &self.config, self.config_pin.clone(), self.listener.clone(), &stream)?;
        let (sender, receiver) = mpsc::channel(MAILBOX_CAPACITY);
        let (stop, stopped) = oneshot::channel();
        let fingerprint = self.config.channel_fingerprint.clone();
        let transport_custody = custody.clone();
        let progress = Arc::new(diagnostic::Progress::new());
        let transport_progress = progress.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stopped => Ok(()),
                result = session::serve_observed(stream, credentials, &fingerprint, transport_custody, sender, transport_progress) => result,
            }
        });
        self.session = Some(Session { receiver, stop: Some(stop), task, custody, progress });
        Ok(Event::Transport)
    }

    fn dispatch_request(&mut self, core: &mut ControlAuthority, request: Request) {
        let Request { peer, custody, operation, reply, progress } = request;
        if reply.is_closed() { return; }
        let activates_idle = matches!(&operation, Operation::Publication { protocol_version: 2 | 3, .. });
        let result = custody.check().and_then(|_| {
            let time = now(0)?;
            if activates_idle {
                core.validate_host_peer(&peer, &self.config.host)?;
                self.idle_v2_used = true;
            }
            progress.dispatched();
            dispatch(core, &self.config.host, &peer, operation, time)
        });
        let _ = reply.send(result);
    }

    /// One item per owner turn is within the original four-item budget. The
    /// owner returns through its signal/expiry/sweep gates before the next item;
    /// no transport await or cloned Authority exists in this synchronous call.
    pub(super) fn apply(&mut self, core: &mut ControlAuthority, event: Event) {
        if let Event::Request(request) = event { self.dispatch_request(core, request); }
    }

    /// Event invalidation and the absolute owner sweep cover idle session
    /// credentials too. Invalid session pins close only that session; changed
    /// endpoint/config custody disables its transport but never disarms expiry.
    pub(super) async fn check(&mut self) {
        if self.disabled { return; }
        if self.listener.check().is_err() || self.config_pin.check().is_err() {
            self.disabled = true;
            self.stop().await;
        } else if self.session.as_ref().is_some_and(|s| s.custody.check().is_err()) {
            self.stop().await;
        }
    }

    pub(super) async fn stop(&mut self) {
        let Some(mut session) = self.session.take() else { return; };
        if let Some(stop) = session.stop.take() { let _ = stop.send(()); }
        let terminal = match tokio::time::timeout(OWNER_DEADLINE, &mut session.task).await {
            Ok(result) => result,
            Err(_) => { session.task.abort(); session.task.await },
        };
        if let Some(record) = session.progress.terminal(&terminal) {
            record.emit();
            #[cfg(test)] { self.last_diagnostic = Some(record); }
        }
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        // Normal serving shutdown joins first. This fallback never enters or
        // blocks a runtime; runtime teardown drops any aborted transport future.
        if let Some(session) = &mut self.session { session.task.abort(); }
    }
}
pub(super) enum Event { Request(Request), Transport }

