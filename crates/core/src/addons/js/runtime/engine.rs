//! Core QuickJS Engine Initializer and Execution Environment.
//!
//! Enforces:
//! - Strict Memory Cap: 48 MB
//! - Stack Size Cap: 512 KB
//! - Zero native OS/IO access (no `std` or `os` modules loaded)
//! - Clean, isolated context per execution session

use rquickjs::{AsyncContext, AsyncRuntime};

use crate::addons::js::runtime::bridges::register_all_bridges;
use crate::addons::js::runtime::polyfills::generate_polyfill_bootstrap;
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// 48 MB heap limit per JS execution session.
pub const JS_MEMORY_LIMIT: usize = 48 * 1024 * 1024;

/// 512 KB stack size limit to prevent stack overflow exploits.
pub const JS_MAX_STACK_SIZE: usize = 512 * 1024;

/// Sandboxed JavaScript Engine for executing Delulu JS Addons.
pub struct JsEngine {
    runtime: AsyncRuntime,
    deadline: Arc<AtomicU64>,
}

impl JsEngine {
    /// Creates a new sandboxed QuickJS engine with strict memory, stack bounds,
    /// and a CPU watchdog interrupt handler.
    pub async fn new() -> Result<Self> {
        let runtime = AsyncRuntime::new().map_err(|e| {
            AppError::Internal(format!("Failed to initialize QuickJS runtime: {e}"))
        })?;

        runtime.set_memory_limit(JS_MEMORY_LIMIT).await;
        runtime.set_max_stack_size(JS_MAX_STACK_SIZE).await;

        let deadline = Arc::new(AtomicU64::new(0));
        let deadline_clone = deadline.clone();
        runtime
            .set_interrupt_handler(Some(Box::new(move || {
                let dl = deadline_clone.load(Ordering::Relaxed);
                if dl > 0 {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    if now > dl {
                        return true; // Halt runaway CPU loops
                    }
                }
                false
            })))
            .await;

        Ok(Self { runtime, deadline })
    }

    /// Sets a CPU watchdog deadline after which QuickJS will be interrupted.
    pub fn set_deadline_after(&self, duration: Duration) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.deadline
            .store(now + duration.as_millis() as u64, Ordering::Relaxed);
    }

    /// Clears the CPU watchdog deadline.
    pub fn clear_deadline(&self) {
        self.deadline.store(0, Ordering::Relaxed);
    }

    /// Initializes a fresh, fully isolated JS context populated with native
    /// bridges and scraping toolbelt polyfills.
    pub async fn create_context(
        &self,
        policy: OutboundPolicy,
        addon_id: &str,
    ) -> Result<AsyncContext> {
        let context = AsyncContext::full(&self.runtime).await.map_err(|e| {
            AppError::Internal(format!(
                "Failed to create QuickJS context for '{addon_id}': {e}"
            ))
        })?;

        let id = addon_id.to_string();
        context
            .async_with(async |ctx| {
                // 1. Register native host bridges (console, fetch, dom, crypto, url, timer)
                register_all_bridges(&ctx, policy, &id).map_err(|e| {
                    AppError::Internal(format!("Failed to register native bridges: {e}"))
                })?;

                // 2. Inject polyfill bootstrap
                let bootstrap = generate_polyfill_bootstrap();
                ctx.eval::<(), _>(bootstrap).map_err(|e| {
                    AppError::Internal(format!("Failed to inject polyfill bootstrap: {e}"))
                })?;

                // 3. Initialize CommonJS module environment
                ctx.eval::<(), _>(
                    r#"
                    var module = { exports: {} };
                    var exports = module.exports;
                    "#,
                )
                .map_err(|e| {
                    AppError::Internal(format!("Failed to initialize module exports: {e}"))
                })?;

                Ok::<(), AppError>(())
            })
            .await?;

        Ok(context)
    }
}
