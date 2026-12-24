use dad_local_core::{validate_health_pong, HealthPong};
use serde_json::Value;
use std::time::Duration;

use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

/// Health-checks HTTP web addons.
///
/// It carries the outbound policy rather than an HTTP client: every request goes
/// through [`crate::net::safe_get_or_post`], which builds its own client pinned
/// to a validated destination IP.
pub struct HttpAddonClient {
    policy: OutboundPolicy,
}

impl HttpAddonClient {
    pub fn new(policy: OutboundPolicy) -> Self {
        Self { policy }
    }

    /// Health check for HTTP web addons.
    /// Attempts /health first. If not found, attempts /manifest.json fallback.
    pub async fn health_check(&self, base_url: &str) -> Result<HealthPong> {
        let base_url = base_url.trim_end_matches('/');

        let health_url = format!("{base_url}/health");
        let resp_result = crate::net::safe_get_or_post(
            reqwest::Method::GET,
            &health_url,
            None,
            None,
            Some(Duration::from_secs(5)),
            self.policy,
        )
        .await;

        if let Ok(resp) = resp_result {
            if resp.status().is_success() {
                if let Ok(res) = resp.json::<Value>().await {
                    let val = validate_health_pong(&res);
                    if val.valid {
                        if let Ok(pong) = serde_json::from_value::<HealthPong>(res) {
                            return Ok(pong);
                        }
                    }
                }
            }
        }

        // Fallback: Ping /manifest.json
        let manifest_url = format!("{}/manifest.json", base_url);
        let resp = crate::net::safe_get_or_post(
            reqwest::Method::GET,
            &manifest_url,
            None,
            None,
            Some(Duration::from_secs(5)),
            self.policy,
        )
        .await?
        .error_for_status()
        .map_err(AppError::Http)?
        .json::<Value>()
        .await
        .map_err(AppError::Http)?;

        let addon_id = resp
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::Verification("Manifest missing id".to_string()))?
            .to_string();

        let name = resp
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&addon_id)
            .to_string();

        let version = resp
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("1.0.0")
            .to_string();

        Ok(HealthPong {
            ok: true,
            addon_id,
            name,
            version,
        })
    }
}
