// SPDX-License-Identifier: FSL-1.1-MIT
// Copyright (c) 2026 Cua AI, Inc.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::Arc;

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// For a systemd-managed connector, feed the watchdog from the relay worker.
/// Activity on the local server alone cannot keep a dead relay worker alive.
pub(crate) fn start(shutdown: CancellationToken) -> Option<Arc<Notify>> {
    let interval = std::env::var("WATCHDOG_USEC").ok()?.parse::<u64>().ok()?;
    if interval == 0 {
        return None;
    }
    if let Some(pid) = std::env::var_os("WATCHDOG_PID") {
        if pid.to_str()?.parse::<u32>().ok()? != std::process::id() {
            return None;
        }
    }

    let address = std::env::var_os("NOTIFY_SOCKET")?;
    let target = match address.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(address),
    };
    let connect = || -> std::io::Result<_> {
        let socket = UnixDatagram::unbound()?;
        socket.connect_addr(&target?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    match connect() {
        Ok(socket) => Some(feed(socket, shutdown)),
        Err(error) => {
            tracing::warn!(%error, "cannot connect to the systemd watchdog socket");
            None
        }
    }
}

fn feed(socket: UnixDatagram, shutdown: CancellationToken) -> Arc<Notify> {
    let progress = Arc::new(Notify::new());
    let events = progress.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = events.notified() => {
                    if let Err(error) = socket.send(b"WATCHDOG=1") {
                        tracing::warn!(%error, "could not notify the systemd watchdog");
                    }
                }
            }
        }
    });
    progress
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn systemd_is_notified_only_when_the_relay_worker_makes_progress() {
        let (socket, peer) = UnixDatagram::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
        let shutdown = CancellationToken::new();
        let progress = feed(socket, shutdown.clone());
        let mut bytes = [0; 32];

        tokio::task::yield_now().await;
        assert!(peer.try_recv(&mut bytes).unwrap_err().kind() == std::io::ErrorKind::WouldBlock);
        progress.notify_one();
        let received = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..received], b"WATCHDOG=1");

        shutdown.cancel();
        progress.notify_one();
        tokio::task::yield_now().await;
        assert!(peer.try_recv(&mut bytes).unwrap_err().kind() == std::io::ErrorKind::WouldBlock);
    }
}
