//! Packaged adapter over the enrolled mTLS channel. Transport tasks never borrow
//! the canonical Authority; the main owner services their bounded mailbox.
use super::*;
use climax_host_channel::{
    idle,
    online::Message,
    transport::{AuthenticatedPeer, CertificateDer, Channel, Credentials, PrivateKeyDer},
};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
mod custody;
mod diagnostic;
mod dispatch;
mod session;
use custody::{Config, FilePin, SessionCustody};
pub(crate) use custody::{private, endpoint_peer};
use dispatch::{Operation, Reply, dispatch};
use session::{Request, Session};

const MAILBOX_CAPACITY: usize = 4;
#[cfg(test)]
const OWNER_BUDGET: usize = 4;
const OWNER_DEADLINE: Duration = Duration::from_secs(5);

include!("endpoint.rs");

#[cfg(test)]
fn drain_owner<T>(receiver: &mut mpsc::Receiver<T>, mut service: impl FnMut(T)) {
    for _ in 0..OWNER_BUDGET {
        let Ok(request) = receiver.try_recv() else { break; };
        service(request);
    }
}

#[cfg(test)]
mod tests;
