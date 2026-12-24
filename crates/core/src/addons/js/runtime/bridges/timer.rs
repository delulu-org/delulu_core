//! Async timer / sleep bridge for QuickJS runtime.
//!
//! QuickJS has no built-in event loop or timers. This module exposes `__plugin_sleep(ms)`
//! to JavaScript as an asynchronous function backed by Tokio. Polyfills in `polyfills/`
//! build `setTimeout`, `setInterval`, `clearTimeout`, and `clearInterval` on top of this.

use rquickjs::{function::Async, Ctx, Function, Result};
use std::time::Duration;

const MAX_TIMER_DELAY_MS: u64 = 60_000;

async fn native_sleep(ms: f64) -> Result<()> {
    let delay_ms = if ms.is_nan() || ms < 0.0 {
        0
    } else {
        (ms as u64).min(MAX_TIMER_DELAY_MS)
    };
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    Ok(())
}

/// Registers `__plugin_sleep` on the global scope of the JS context.
pub fn register_timer<'js>(ctx: &Ctx<'js>) -> Result<()> {
    let global = ctx.globals();
    let sleep_fn = Function::new(ctx.clone(), Async(native_sleep))?;
    global.set("__plugin_sleep", sleep_fn)?;
    Ok(())
}
