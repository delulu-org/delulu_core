//! Sandboxed QuickJS Execution Runtime for Delulu Addons.
//!
//! Provides execution isolation, native host bridges (fetch, cheerio DOM,
//! crypto, timers, logging), and DAD contract dispatching for JavaScript addons.

pub mod bridges;
pub mod dispatcher;
pub mod engine;
pub mod polyfills;

pub use dispatcher::{
    execute_meta, execute_streams, execute_streams_with_timeout, execute_subtitles,
    META_WATCHDOG_TIMEOUT, STREAMS_WATCHDOG_TIMEOUT, SUBTITLES_WATCHDOG_TIMEOUT,
};
pub use engine::JsEngine;
