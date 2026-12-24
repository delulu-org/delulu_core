//! Runtime configuration, operational modes, and security controls.
//!
//! Hosts own every source of configuration (environment variables, CLI flags,
//! key stores). The core only ever sees a fully-populated [`Config`] — it never
//! reads the environment, which is what allows it to run embedded inside another
//! process that has an environment of its own.

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;

use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;
use crate::security::{CredentialStore, InMemoryCredentialStore, InMemoryKeyStore, KeyStore};

/// Port the desktop sidecar prefers. A busy port falls back within
/// [`PORT_SCAN_SPAN`] neighbours.
pub const DEFAULT_PORT: u16 = 27650;

/// How many consecutive ports the listener may try before giving up.
pub const PORT_SCAN_SPAN: u16 = 100;

/// Loopback is the security model: the core never listens on a routable address.
pub const LOOPBACK_HOST: &str = "127.0.0.1";

/// Minimum length of a caller-supplied bearer token.
pub const MIN_AUTH_TOKEN_LEN: usize = 32;

/// Compile-time injected Supabase project endpoint (if provided during build).
pub fn compiled_supabase_url() -> Option<&'static str> {
    option_env!("DELULU_COMPILED_SUPABASE_URL")
}

/// Compile-time injected Supabase public anon key (if provided during build).
pub fn compiled_supabase_anon_key() -> Option<&'static str> {
    option_env!("DELULU_COMPILED_SUPABASE_ANON_KEY")
}


/// The role Delulu Core was built to play.
///
/// This is a **build-time** property, not runtime configuration: a build either
/// serves profiles from this machine, or — later — talks to a hosted backend.
/// It is reported in the ready handshake so a host can recognise what it started.
///
/// Every build is [`AppMode::Local`] today. A hosted/VPS build will add a
/// `Hosted` variant selected by a `mode-hosted` cargo feature, and is expected to
/// be the *only* thing in the core that branches on mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    /// Profiles stored on this machine, served over loopback.
    Local,
}

impl AppMode {
    /// The mode this build was compiled for.
    pub const fn current() -> Self {
        AppMode::Local
    }

    /// Wire representation, as emitted in the ready handshake.
    pub const fn as_str(&self) -> &'static str {
        match self {
            AppMode::Local => "local",
        }
    }
}

/// How the core's listener should choose a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindSpec {
    /// Try `port`, then `port + 1 ..= port + span - 1`.
    ///
    /// A busy preferred port is survivable, which is what a desktop sidecar
    /// needs; the port that was actually bound is reported back through
    /// [`ServerEndpoint`].
    Preferred { port: u16, span: u16 },
    /// Let the OS pick a free port. Used by tests and in-process hosts.
    Ephemeral,
}

impl Default for BindSpec {
    fn default() -> Self {
        Self::Preferred {
            port: DEFAULT_PORT,
            span: PORT_SCAN_SPAN,
        }
    }
}

/// Where this core instance is reachable.
///
/// The bound port is only known once the listener is up, so this is a shared,
/// late-initialised handle: the runtime fills it in during bind, and both the
/// Host-header guard and the playback-URL builder read it back.
#[derive(Debug, Clone)]
pub struct ServerEndpoint {
    /// Host-supplied override. `Some("relative")` means "emit relative links".
    public_base_url: Option<String>,
    /// Used until the listener reports the real port.
    preferred_port: u16,
    bound_port: Arc<AtomicU16>,
}

impl ServerEndpoint {
    pub fn new(public_base_url: Option<String>, preferred_port: u16) -> Self {
        let public_base_url = public_base_url.and_then(|url| {
            let trimmed = url.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });

        Self {
            public_base_url,
            preferred_port,
            bound_port: Arc::new(AtomicU16::new(preferred_port)),
        }
    }

    /// Record the port the listener actually bound to.
    pub fn set_bound_port(&self, port: u16) {
        self.bound_port.store(port, Ordering::SeqCst);
    }

    /// The port the listener actually bound to (the preferred one before bind).
    pub fn bound_port(&self) -> u16 {
        let port = self.bound_port.load(Ordering::SeqCst);
        if port == 0 {
            self.preferred_port
        } else {
            port
        }
    }

    /// Base URL for absolute playback links.
    ///
    /// An empty string means the client should resolve links against the core it
    /// is already talking to.
    pub fn base_url(&self) -> String {
        if let Some(public) = &self.public_base_url {
            if public.eq_ignore_ascii_case("relative") {
                return String::new();
            }
            return public.trim_end_matches('/').to_string();
        }
        format!("http://{}:{}", LOOPBACK_HOST, self.bound_port())
    }
}

impl Default for ServerEndpoint {
    fn default() -> Self {
        Self::new(None, DEFAULT_PORT)
    }
}

/// What the host that started this core can actually do.
///
/// The core cannot discover this for itself, and it must not guess: whether a
/// local (native process) addon can run is a property of the host, not of the
/// addon. The desktop service spawns addons as its own children, so it can run
/// them; a mobile host cannot (iOS forbids child processes outright, and
/// Android 10+ blocks executing binaries from writable storage).
///
/// A capability that is off does not downgrade the core into reporting errors —
/// the core simply does not have that addon type. See [`crate::addons::HiddenLocalAddons`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCapabilities {
    /// Whether local (native process) addons can be installed and run.
    pub local_addons: bool,
}

impl HostCapabilities {
    /// Everything the core can orchestrate today: the desktop service.
    pub const ALL: Self = Self {
        local_addons: true,
    };

    /// A host that can spawn nothing, so only HTTP addons exist for it.
    pub const HTTP_ADDONS_ONLY: Self = Self {
        local_addons: false,
    };
}

impl Default for HostCapabilities {
    fn default() -> Self {
        Self::ALL
    }
}

/// The trust root for **local** addons.
///
/// Local addons ship a native binary the host executes, so a manifest is signed
/// and verified before anything is downloaded. HTTP addons are not signed at all
/// (there is no artifact to sign) and are never verified - see
/// [`crate::addons::http::manifest`] - so nothing here applies to them. This
/// type existing under an "addon" name that HTTP could reach for is exactly the
/// loophole the split into `http`/`local` modules closes; it is named for what
/// it governs.
///
/// The one field is an override seam that exists so a test can install a
/// manifest it signed itself, and it is honoured **only in a debug build**: a
/// release build always verifies against the key `build.rs` compiled into it.
/// [`LocalAddonTrust::default`] is therefore the safe posture, and a release
/// build cannot be talked out of it.
///
/// It lives here, rather than being read from the process environment, because
/// the core must not look up anything: the host declares what this core trusts,
/// and it has to do so deliberately. Where the host gets the value — a flag, a
/// file, its own environment — is the host's business, and the debug-only gate
/// above is what stops an ambient value from moving the trust root in a binary
/// that was actually shipped.
#[derive(Debug, Clone, Default)]
pub struct LocalAddonTrust {
    /// Replaces the compiled-in official Ed25519 public key.
    pub official_pubkey: Option<String>,
}

impl LocalAddonTrust {
    /// The key to verify local manifests against, or `None` to use the
    /// compiled-in one.
    ///
    /// Always `None` in a release build.
    pub fn official_pubkey_override(&self) -> Option<&str> {
        if !cfg!(debug_assertions) {
            return None;
        }
        self.official_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty())
    }
}

/// Strongly-typed application configuration supplied by the host at boot.
#[derive(Debug, Clone)]
pub struct Config {
    pub bind: BindSpec,
    /// The bearer token every client must present.
    ///
    /// There is no "open" configuration: a core without a token rejects every
    /// request, so a host that forgets to set one fails loudly instead of
    /// silently exposing an unauthenticated server.
    pub auth_token: Option<String>,
    /// True when `auth_token` was generated for the host and must therefore be
    /// handed back in the ready handshake.
    pub token_auto_generated: bool,
    pub allowed_origins: Vec<String>,
    pub data_dir: PathBuf,
    /// What this host can run. Shapes which addon types exist at all.
    pub capabilities: HostCapabilities,
    /// Where the master key comes from.
    ///
    /// The core cannot discover this on its own: only the host knows what its
    /// platform offers, so it must supply a store.
    pub keystore: Arc<dyn KeyStore>,
    /// Where persistent cloud session credentials come from (OS Keyring / Credential Manager).
    pub credential_store: Arc<dyn CredentialStore>,
    /// What this core may reach, and how much it may pull down.
    ///
    /// See [`crate::net::outbound`] for where it is enforced.
    pub outbound: OutboundPolicy,
    /// The local addon trust root, as this host declares it.
    /// HTTP addons are never verified, so nothing here applies to them.
    pub local_addon_trust: LocalAddonTrust,
    pub endpoint: ServerEndpoint,
    /// Supabase project URL for cloud accounts (`None` = cloud auth unavailable).
    pub supabase_url: Option<String>,
    /// Supabase **anon/public** key. Safe to embed — RLS is the security boundary.
    pub supabase_anon_key: Option<String>,
}

impl Config {
    /// Standard Tauri v2 webview and dev-server origins.
    pub fn default_origins() -> Vec<String> {
        vec![
            "http://tauri.localhost".to_string(),
            "https://tauri.localhost".to_string(),
            "tauri://localhost".to_string(),
            "http://localhost:1420".to_string(),
            "http://127.0.0.1:1420".to_string(),
        ]
    }

    /// A deterministic bearer token for test fixtures.
    ///
    /// Production mints a random token per boot; tests need a value they can
    /// put in an `Authorization` header, so they share this one.
    pub const TEST_AUTH_TOKEN: &'static str = "delulu_test_token_0123456789abcdefghijklmnop";

    /// Configuration for tests.
    ///
    /// Throwaway data directory plus the shared [`Config::TEST_AUTH_TOKEN`], so
    /// that building a state and calling an authenticated route needs no extra
    /// wiring. Tests exercising the reject path set `auth_token` to `None`.
    ///
    /// Outbound is [`OutboundPolicy::PERMISSIVE`]: the suites' upstreams are mock
    /// servers on loopback that the test started itself, and the core reaches
    /// them only if the fixture says so. The **restrictive** default — the one
    /// production runs — is not weakened by this; it is pinned by its own unit
    /// tests in [`crate::net::outbound`] and over a real socket in
    /// `crates/core/tests/transport_guard_tests.rs`.
    pub fn for_tests() -> Self {
        Self {
            bind: BindSpec::default(),
            auth_token: Some(Self::TEST_AUTH_TOKEN.to_string()),
            token_auto_generated: false,
            allowed_origins: Self::default_origins(),
            data_dir: PathBuf::from("delulu_data"),
            capabilities: HostCapabilities::ALL,
            keystore: Arc::new(InMemoryKeyStore::new()),
            credential_store: Arc::new(InMemoryCredentialStore::new()),
            outbound: OutboundPolicy::PERMISSIVE,
            local_addon_trust: LocalAddonTrust::default(),
            endpoint: ServerEndpoint::default(),
            supabase_url: None,
            supabase_anon_key: None,
        }
    }

    /// Generates a cryptographically random 32-character alphanumeric token.
    ///
    /// # Subprotocol Compatibility Invariant
    /// The generated token uses only alphanumeric characters (`[a-zA-Z0-9]`), ensuring it is
    /// compliant with RFC 6455 / RFC 7230 token grammar when sent over `Sec-WebSocket-Protocol`
    /// as `bearer.<token>`. Never use characters outside this set (e.g. `+`, `/`, `=`) without
    /// adjusting WebSocket subprotocol handling.
    pub fn generate_secure_token() -> String {
        const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut rng = rand::thread_rng();
        let token: String = (0..MIN_AUTH_TOKEN_LEN)
            .map(|_| {
                let idx = rng.gen_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect();
        debug_assert!(
            token.chars().all(|c| c.is_ascii_alphanumeric()),
            "Bearer token must be alphanumeric for Sec-WebSocket-Protocol safety"
        );
        token
    }

    /// Validate bearer token in constant time.
    ///
    /// Fails closed: a core with no configured token authenticates nobody.
    pub fn verify_token(&self, token: &str) -> bool {
        let Some(expected) = &self.auth_token else {
            return false;
        };
        if token.len() != expected.len() {
            return false;
        }
        token.as_bytes().ct_eq(expected.as_bytes()).into()
    }

    /// Check if a web Origin is present in the allowlist.
    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        let trimmed = origin.trim_end_matches('/');
        self.allowed_origins
            .iter()
            .any(|allowed| allowed.trim_end_matches('/') == trimmed)
    }

    /// Bind the loopback listener, following [`BindSpec`] for port selection.
    pub async fn bind_listener(&self) -> Result<(tokio::net::TcpListener, SocketAddr)> {
        let preferred_port = match self.bind {
            BindSpec::Ephemeral => 0,
            BindSpec::Preferred { port, .. } => port,
        };

        let candidates: Vec<u16> = match self.bind {
            BindSpec::Ephemeral => vec![0],
            BindSpec::Preferred { port: 0, .. } => vec![0],
            BindSpec::Preferred { port, span } => (0..span.max(1))
                .map(|offset| port.saturating_add(offset))
                .collect(),
        };

        let mut last_error: Option<std::io::Error> = None;

        for (index, port) in candidates.iter().enumerate() {
            let addr = Self::loopback_addr(*port)?;
            match tokio::net::TcpListener::bind(addr).await {
                Ok(listener) => {
                    let bound_addr = listener.local_addr()?;
                    self.endpoint.set_bound_port(bound_addr.port());
                    if index > 0 {
                        tracing::info!(
                            "Primary port {} busy, bound fallback port {}",
                            preferred_port,
                            bound_addr.port()
                        );
                    }
                    return Ok((listener, bound_addr));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    last_error = Some(e);
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }

        Err(AppError::Internal(format!(
            "Failed to find an open port starting from {preferred_port}: {}",
            last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no candidates".to_string())
        )))
    }

    fn loopback_addr(port: u16) -> Result<SocketAddr> {
        format!("{}:{}", LOOPBACK_HOST, port)
            .parse()
            .map_err(|e| AppError::Validation(format!("Invalid bind address on port {port}: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_current_mode_is_local() {
        assert_eq!(AppMode::current(), AppMode::Local);
        assert_eq!(AppMode::current().as_str(), "local");
    }

    #[test]
    fn test_verify_token_fails_closed_without_a_configured_token() {
        let mut config = Config::for_tests();
        assert!(config.verify_token(Config::TEST_AUTH_TOKEN));

        config.auth_token = None;
        assert!(!config.verify_token(""));
        assert!(!config.verify_token(Config::TEST_AUTH_TOKEN));
        assert!(!config.verify_token("anything at all"));
    }

    #[test]
    fn test_generated_secure_token_is_alphanumeric() {
        let token = Config::generate_secure_token();
        assert_eq!(token.len(), MIN_AUTH_TOKEN_LEN);
        assert!(token.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    /// The trust chain defaults to "verify with what was compiled in". A test that
    /// wants an override asks for it explicitly.
    #[test]
    fn test_local_addon_trust_default_verifies_with_the_pinned_key() {
        let trust = LocalAddonTrust::default();
        assert!(trust.official_pubkey_override().is_none());
    }

    /// A blank or whitespace-only key is not an override; it would otherwise
    /// silently disarm verification by failing inside the verifier.
    #[test]
    fn test_local_addon_trust_ignores_a_blank_pubkey_override() {
        let trust = LocalAddonTrust {
            official_pubkey: Some("   ".to_string()),
        };
        assert_eq!(trust.official_pubkey_override(), None);
    }

    #[test]
    fn test_local_addon_trust_honours_overrides_in_a_debug_build() {
        let trust = LocalAddonTrust {
            official_pubkey: Some("  aabb  ".to_string()),
        };
        // Tests run debug builds, and the accessor is gated on `debug_assertions`.
        assert_eq!(trust.official_pubkey_override(), Some("aabb"));
    }

    #[test]
    fn test_endpoint_derives_base_url_from_bound_port() {
        let endpoint = ServerEndpoint::new(None, DEFAULT_PORT);
        assert_eq!(
            endpoint.base_url(),
            format!("http://{}:{}", LOOPBACK_HOST, DEFAULT_PORT)
        );

        // After a port collision is resolved, links must follow the real port.
        endpoint.set_bound_port(DEFAULT_PORT + 3);
        assert_eq!(
            endpoint.base_url(),
            format!("http://{}:{}", LOOPBACK_HOST, DEFAULT_PORT + 3)
        );
    }

    #[test]
    fn test_endpoint_honours_public_base_url_override() {
        let endpoint = ServerEndpoint::new(Some("https://delulu.example.com/".to_string()), 1);
        assert_eq!(endpoint.base_url(), "https://delulu.example.com");

        let relative = ServerEndpoint::new(Some("relative".to_string()), 1);
        assert_eq!(relative.base_url(), "");
    }

    #[test]
    fn test_endpoint_shares_bound_port_across_clones() {
        let endpoint = ServerEndpoint::default();
        let clone = endpoint.clone();
        clone.set_bound_port(12345);
        assert_eq!(endpoint.bound_port(), 12345);
    }

    /// Regression: playback links used to be built from `DELULU_HOST:DELULU_PORT`,
    /// so after a port collision they pointed at a dead port. They must instead
    /// follow the port the listener actually bound.
    #[tokio::test]
    async fn test_bind_listener_publishes_fallback_port_to_the_endpoint() {
        const BUSY: u16 = 28912;
        let blocker = tokio::net::TcpListener::bind((LOOPBACK_HOST, BUSY))
            .await
            .expect("occupy the preferred port");

        let mut config = Config::for_tests();
        config.bind = BindSpec::Preferred { port: BUSY, span: 5 };

        let (listener, addr) = config.bind_listener().await.expect("fallback bind");
        assert!(addr.port() > BUSY, "expected a fallback port, got {}", addr.port());
        assert_eq!(config.endpoint.bound_port(), addr.port());
        assert_eq!(
            config.endpoint.base_url(),
            format!("http://{}:{}", LOOPBACK_HOST, addr.port())
        );

        drop(listener);
        drop(blocker);
    }

    #[tokio::test]
    async fn test_bind_listener_ephemeral_uses_os_selected_port() {
        let mut config = Config::for_tests();
        config.bind = BindSpec::Ephemeral;

        let (listener, addr) = config.bind_listener().await.expect("ephemeral bind");
        assert_ne!(addr.port(), 0);
        assert_eq!(config.endpoint.bound_port(), addr.port());
        drop(listener);
    }
}
