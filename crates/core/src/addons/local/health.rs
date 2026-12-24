use dad_local_core::{validate_health_pong, HealthPong};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

use crate::addons::local::manifest::WIRE_PROTOCOL_VERSION;
use crate::addons::local::process::AddonProcessRunner;
use crate::error::{AppError, Result};

pub struct LocalAddonHealth;

impl LocalAddonHealth {
    /// Send standard DAD local health ping probe to a native addon binary.
    ///
    /// Contract Enforcement:
    /// 1. Executes runtime anti-tamper SHA-256 check before spawning process.
    /// 2. Sends JSON-RPC 2.0 "healthCheck" request line over stdio.
    /// 3. Validates the 4-field HealthPong response contract via dad-local-core:
    ///    - ok: true
    ///    - addon_id: String
    ///    - name: String
    ///    - version: String
    pub async fn ping(
        binary_path: &Path,
        expected_sha256: &str,
        addon_id: &str,
    ) -> Result<HealthPong> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "protocol_version": WIRE_PROTOCOL_VERSION,
            "method": "healthCheck",
            "params": {}
        });

        let res_val = AddonProcessRunner::execute(
            binary_path,
            expected_sha256,
            addon_id,
            &payload,
            Duration::from_secs(5),
        )
        .await?;

        let validation = validate_health_pong(&res_val);
        if !validation.valid {
            return Err(AppError::AddonExecution {
                addon_id: addon_id.to_string(),
                message: format!(
                    "Health response violated dad-local-core contract: {}",
                    validation.errors.join("; ")
                ),
            });
        }

        serde_json::from_value(res_val).map_err(AppError::from)
    }
}
