//! Cloud (Supabase-backed) account authentication.
//!
//! This module is the core's entire cloud-auth surface. Nothing here is
//! Supabase-aware outside this module and its handlers:
//!
//! - [`pkce`] — RFC 7636 PKCE verifier/challenge + CSRF `state`.
//! - [`supabase`] — the GoTrue client (sign-in, sign-up, refresh, sign-out).
//! - [`session`] — the [`SupabaseSession`] model and token-response parsing.
//!
//! The shell never imports any of this. It asks the core to *begin* a sign-in,
//! opens the returned URL, and polls the resulting session.

pub mod pkce;
pub mod session;
pub mod store;
pub mod supabase;

pub use pkce::{generate_state, PkceChallenge};
pub use session::{parse_persisted_cloud_session, PersistedCloudSession, SupabaseSession};
pub use store::{CloudAuthStore, PkceAttempt};
pub use supabase::SupabaseClient;
