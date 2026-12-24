use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::addons::local::trust::LocalAddonVerifier;
use crate::error::{AppError, Result};

pub struct AddonProcessRunner;

impl AddonProcessRunner {
    /// Execute a JSON-RPC 2.0 command over stdio against an installed native addon binary.
    ///
    /// Anti-Tamper Guard:
    /// Before spawning the executable, this function computes the SHA-256 hash of the binary
    /// directly from disk and validates it against `expected_sha256`. If the hash does not match,
    /// execution is refused immediately to prevent compromised or tampered binaries from executing.
    pub async fn execute(
        binary_path: &Path,
        expected_sha256: &str,
        addon_id: &str,
        request_payload: &Value,
        timeout_duration: Duration,
    ) -> Result<Value> {
        if !binary_path.exists() {
            return Err(AppError::AddonNotFound(format!(
                "Addon executable not found at {}",
                binary_path.display()
            )));
        }

        // ── Pre-flight Anti-Tamper Integrity Check ──
        let actual_sha = LocalAddonVerifier::calculate_file_sha256_async(binary_path).await?;
        if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
            return Err(AppError::TamperedBinary {
                addon_id: addon_id.to_string(),
                expected: expected_sha256.to_string(),
                actual: actual_sha,
            });
        }

        let mut cmd = Command::new(binary_path);
        cmd.arg("rpc");

        if let Some(parent) = binary_path.parent() {
            cmd.current_dir(parent);
        }

        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn()?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::Internal("Failed to acquire child stdin pipe".to_string()))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("Failed to acquire child stdout pipe".to_string()))?;

        // ── Drain STDERR asynchronously to prevent OS pipe buffer deadlocks ──
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!("[addon_stderr] {}", line);
                }
            });
        }

        let req_bytes = serde_json::to_vec(request_payload)?;

        // Send request JSON line
        tokio::spawn(async move {
            let _ = stdin.write_all(&req_bytes).await;
            let _ = stdin.write_all(b"\n").await;
            let _ = stdin.flush().await;
        });

        let mut reader = BufReader::new(stdout).lines();

        let read_future = async {
            while let Ok(Some(line)) = reader.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(err) = parsed.get("error") {
                        let err_msg = err
                            .get("error_message")
                            .or_else(|| err.get("message"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Unknown RPC error");
                        return Err(AppError::AddonExecution {
                            addon_id: addon_id.to_string(),
                            message: err_msg.to_string(),
                        });
                    }

                    if let Some(result) = parsed.get("result") {
                        return Ok(result.clone());
                    }
                }
            }
            Err(AppError::AddonExecution {
                addon_id: addon_id.to_string(),
                message: "No valid JSON-RPC 2.0 response received from addon stdout".to_string(),
            })
        };

        let result = match tokio::time::timeout(timeout_duration, read_future).await {
            Ok(res) => res,
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(AppError::AddonExecution {
                    addon_id: addon_id.to_string(),
                    message: format!("Execution timed out after {:?}", timeout_duration),
                });
            }
        };

        let _ = child.kill().await;
        let _ = child.wait().await;

        result
    }
}
