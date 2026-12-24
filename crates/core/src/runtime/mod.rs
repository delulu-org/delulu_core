//! Host-neutral runtime: build the core, bind it, serve it.
//!
//! Delulu Core is a library. This module is the piece a *host* calls in order to
//! run it: it wires the object graph, binds a loopback listener, and reports
//! what it bound.
//!
//! It deliberately performs no process-global work — no dotenv loading, no
//! tracing subscriber, no STDOUT handshake, no signal handling, and no
//! `std::process::exit`. Those belong to the host, which is what allows the same
//! core to run either as a spawned sidecar (desktop) or fully in-process inside
//! another application (mobile).

mod bootstrap;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use crate::config::{AppMode, Config};
use crate::error::Result;
use crate::server::build_app_router;

/// Everything a host needs in order to talk to the core it just started.
#[derive(Debug, Clone)]
pub struct ReadyInfo {
    /// The address actually bound — never a requested-but-unavailable port.
    pub addr: SocketAddr,
    /// The mode this core was built for.
    pub mode: AppMode,
    /// The bearer token clients must present, if the host configured one.
    pub token: Option<String>,
}

/// A bound core that is ready to serve.
pub struct Core {
    listener: TcpListener,
    router: Router,
    ready: ReadyInfo,
    torrent_engine: Arc<crate::torrent::TorrentEngine>,
}

impl Core {
    /// Wire the object graph and bind the listener.
    ///
    /// Nothing is served until [`Core::serve`] is awaited, so a host may inspect
    /// [`Core::ready`] (port, token) before exposing the port to anyone.
    pub async fn bind(config: Arc<Config>) -> Result<Self> {
        if config.auth_token.is_none() {
            tracing::warn!(
                "config.auth_token is unset: every authenticated request will be rejected"
            );
        }

        let state = bootstrap::build_state(config.clone()).await?;
        let torrent_engine = state.torrent_engine.clone();
        let (listener, addr) = config.bind_listener().await?;

        let ready = ReadyInfo {
            addr,
            mode: AppMode::current(),
            token: config.auth_token.clone(),
        };

        Ok(Self {
            listener,
            router: build_app_router(state),
            ready,
            torrent_engine,
        })
    }

    /// What this core bound to, and what clients need in order to reach it.
    pub fn ready(&self) -> &ReadyInfo {
        &self.ready
    }

    /// Serve HTTP + WebSocket traffic until `shutdown` resolves.
    pub async fn serve(self, shutdown: impl Future<Output = ()> + Send + 'static) -> Result<()> {
        axum::serve(self.listener, self.router)
            .with_graceful_shutdown(shutdown)
            .await?;
        self.torrent_engine.shutdown().await;
        Ok(())
    }
}
