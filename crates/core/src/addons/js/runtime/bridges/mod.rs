//! Native host bridges registered inside the sandboxed QuickJS context.

pub mod console;
pub mod crypto;
pub mod dom;
pub mod fetch;
pub mod timer;
pub mod url;

use crate::net::OutboundPolicy;
use rquickjs::{Ctx, Result};

/// Registers all native host bridges into the JavaScript context.
pub fn register_all_bridges<'js>(
    ctx: &Ctx<'js>,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<()> {
    console::register_console(ctx, addon_id)?;
    timer::register_timer(ctx)?;
    url::register_url(ctx)?;
    dom::register_dom(ctx)?;
    crypto::register_crypto(ctx)?;
    fetch::register_fetch(ctx, policy)?;
    Ok(())
}
