//! Console logging bridge for sandboxed JavaScript addons.
//!
//! Exposes `console.log`, `console.info`, `console.warn`, `console.error`, and `console.debug`
//! inside the JavaScript environment, routing all outputs into Delulu's structured `tracing` system.

use rquickjs::{prelude::*, Ctx, Object, Result};

/// Registers the `console` object on the global scope of the JS context.
pub fn register_console<'js>(ctx: &Ctx<'js>, addon_id: &str) -> Result<()> {
    let global = ctx.globals();
    let console = Object::new(ctx.clone())?;

    let id_log = addon_id.to_string();
    let id_log_shim = id_log.clone();
    console.set(
        "log",
        Func::from(move |msg: String| {
            tracing::info!(target: "addon::js", "[{id_log}] {msg}");
        }),
    )?;
    global.set(
        "__native_console_log",
        Func::from(move |msg: String| {
            tracing::info!(target: "addon::js", "[{id_log_shim}] {msg}");
        }),
    )?;

    let id_info = addon_id.to_string();
    let id_info_shim = id_info.clone();
    console.set(
        "info",
        Func::from(move |msg: String| {
            tracing::info!(target: "addon::js", "[{id_info}] {msg}");
        }),
    )?;
    global.set(
        "__native_console_info",
        Func::from(move |msg: String| {
            tracing::info!(target: "addon::js", "[{id_info_shim}] {msg}");
        }),
    )?;

    let id_warn = addon_id.to_string();
    let id_warn_shim = id_warn.clone();
    console.set(
        "warn",
        Func::from(move |msg: String| {
            tracing::warn!(target: "addon::js", "[{id_warn}] {msg}");
        }),
    )?;
    global.set(
        "__native_console_warn",
        Func::from(move |msg: String| {
            tracing::warn!(target: "addon::js", "[{id_warn_shim}] {msg}");
        }),
    )?;

    let id_error = addon_id.to_string();
    let id_error_shim = id_error.clone();
    console.set(
        "error",
        Func::from(move |msg: String| {
            tracing::error!(target: "addon::js", "[{id_error}] {msg}");
        }),
    )?;
    global.set(
        "__native_console_error",
        Func::from(move |msg: String| {
            tracing::error!(target: "addon::js", "[{id_error_shim}] {msg}");
        }),
    )?;

    let id_debug = addon_id.to_string();
    let id_debug_shim = id_debug.clone();
    console.set(
        "debug",
        Func::from(move |msg: String| {
            tracing::debug!(target: "addon::js", "[{id_debug}] {msg}");
        }),
    )?;
    global.set(
        "__native_console_debug",
        Func::from(move |msg: String| {
            tracing::debug!(target: "addon::js", "[{id_debug_shim}] {msg}");
        }),
    )?;

    global.set("console", console)?;
    Ok(())
}
