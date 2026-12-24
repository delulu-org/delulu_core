//! URL parsing bridge for sandboxed JavaScript addons.
//!
//! Exposes `__parse_url` using Rust's standard `url::Url` crate to power
//! JavaScript's `URL` and `URLSearchParams` polyfills.

use reqwest::Url;
use rquickjs::{prelude::*, Ctx, Result};
use serde_json::json;

/// Registers `__parse_url` on the global scope of the JS context.
pub fn register_url<'js>(ctx: &Ctx<'js>) -> Result<()> {
    let global = ctx.globals();

    global.set(
        "__parse_url",
        Func::from(|url_str: String| -> String {
            match Url::parse(&url_str) {
                Ok(parsed) => {
                    let port_str = parsed.port().map(|p| p.to_string()).unwrap_or_default();
                    let host_str = parsed.host_str().unwrap_or_default();
                    let host_with_port = if !port_str.is_empty() {
                        format!("{host_str}:{port_str}")
                    } else {
                        host_str.to_string()
                    };

                    json!({
                        "protocol": format!("{}:", parsed.scheme()),
                        "host": host_with_port,
                        "hostname": host_str,
                        "port": port_str,
                        "pathname": parsed.path(),
                        "search": parsed.query().map(|q| format!("?{q}")).unwrap_or_default(),
                        "hash": parsed.fragment().map(|f| format!("#{f}")).unwrap_or_default(),
                    })
                    .to_string()
                }
                Err(_) => json!({
                    "protocol": "",
                    "host": "",
                    "hostname": "",
                    "port": "",
                    "pathname": "/",
                    "search": "",
                    "hash": "",
                })
                .to_string(),
            }
        }),
    )?;

    Ok(())
}
