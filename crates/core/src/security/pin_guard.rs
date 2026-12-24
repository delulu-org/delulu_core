//! In-memory brute-force guard for profile PINs.
//!
//! Local mode runs a single process whose lifetime *is* the session, so the
//! attempt counter does not need to survive a restart. We track consecutive
//! failures per profile and lock that profile for a fixed window once the
//! threshold is crossed. Locking is per-profile: one profile's lockout never
//! affects another's.

use std::collections::HashMap;
use std::sync::Mutex;

/// Consecutive failures allowed before a profile is locked.
pub const MAX_ATTEMPTS: u32 = 10;

/// How long a profile stays locked once [`MAX_ATTEMPTS`] is reached.
pub const LOCKOUT_SECS: u64 = 30 * 60;

#[derive(Debug, Clone, Copy, Default)]
struct AttemptState {
    /// Consecutive failures since the last success.
    failures: u32,
    /// Unix timestamp until which verification is refused (0 = not locked).
    locked_until: i64,
}

/// Tracks consecutive failed PIN attempts per profile and enforces a lockout.
#[derive(Debug, Default)]
pub struct PinGuard {
    inner: Mutex<HashMap<String, AttemptState>>,
}

impl PinGuard {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Seconds remaining on an active lockout, or `None` when unlocked.
    ///
    /// An expired lockout is cleared here so the next window starts fresh.
    pub fn lockout_remaining(&self, profile_id: &str) -> Option<u64> {
        let now = now_secs();
        let mut map = self.inner.lock().unwrap();
        match map.get_mut(profile_id) {
            Some(state) if state.locked_until > now => Some((state.locked_until - now) as u64),
            Some(state) if state.locked_until != 0 => {
                map.remove(profile_id);
                None
            }
            _ => None,
        }
    }

    /// Record one failed attempt.
    ///
    /// Returns the lockout duration in seconds when this attempt trips the
    /// lockout, otherwise `None`.
    pub fn record_failure(&self, profile_id: &str) -> Option<u64> {
        let now = now_secs();
        let mut map = self.inner.lock().unwrap();
        let state = map.entry(profile_id.to_string()).or_default();
        state.failures += 1;
        if state.failures >= MAX_ATTEMPTS {
            state.locked_until = now + LOCKOUT_SECS as i64;
            state.failures = 0;
            return Some(LOCKOUT_SECS);
        }
        None
    }

    /// Clear the failure counter after a successful attempt.
    pub fn record_success(&self, profile_id: &str) {
        self.inner.lock().unwrap().remove(profile_id);
    }
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}
