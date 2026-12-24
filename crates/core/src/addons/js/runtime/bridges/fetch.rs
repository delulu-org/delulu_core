//! Outbound guarded HTTP fetch bridge for sandboxed JavaScript addons.
//!
//! Intercepts `__native_fetch` calls from JavaScript, strictly subjecting all
//! requests to Delulu's [`OutboundPolicy`], blocking SSRF, loopback access (unless
//! permissive test mode), and DNS rebinding attacks.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rquickjs::{function::Async, Ctx, Function, Result};
use serde_json::json;
use std::collections::HashMap;

use crate::net::{validate_url, OutboundPolicy};

const MAX_FETCH_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MB maximum response size for scraping
const MAX_REDIRECTS: usize = 10;
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";

async fn execute_native_fetch(
    url_str: String,
    method_str: String,
    headers_json: String,
    body_kind: String,
    body_data: String,
    follow_redirects: bool,
    policy: OutboundPolicy,
) -> String {
    match do_fetch(
        &url_str,
        &method_str,
        &headers_json,
        &body_kind,
        &body_data,
        follow_redirects,
        policy,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => json!({
            "ok": false,
            "status": 0,
            "statusText": err.to_string(),
            "url": url_str,
            "body": "",
            "bodyBase64": "",
            "headers": {}
        })
        .to_string(),
    }
}

async fn do_fetch(
    url_str: &str,
    method_str: &str,
    headers_json: &str,
    body_kind: &str,
    body_data: &str,
    follow_redirects: bool,
    policy: OutboundPolicy,
) -> crate::error::Result<String> {
    let mut current_url = url_str.to_string();
    let mut current_method = method_str.to_uppercase();
    let mut current_body_kind = body_kind.to_string();
    let mut current_body_data = body_data.to_string();
    let mut redirects_followed = 0;

    let user_headers: HashMap<String, String> =
        serde_json::from_str(headers_json).unwrap_or_default();

    loop {
        // 1. Guard URL against SSRF and resolve safe IP on EVERY HOP
        let validated = validate_url(&current_url, false, policy).await?;

        // 2. Build HTTP client pinned to validated IP with no auto-redirects
        let socket_addr = std::net::SocketAddr::new(validated.resolved_ip, validated.port);
        let client = reqwest::Client::builder()
            .resolve(&validated.host, socket_addr)
            .redirect(reqwest::redirect::Policy::none())
            .gzip(true)
            .brotli(true)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| {
                crate::error::AppError::Internal(format!("Failed to build HTTP client: {e}"))
            })?;

        // 3. Prepare headers
        let mut header_map = HeaderMap::new();
        let mut has_ua = false;
        for (k, v) in &user_headers {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                header_map.insert(h_name, h_val);
            }
        }
        if !has_ua {
            header_map.insert(
                reqwest::header::USER_AGENT,
                HeaderValue::from_static(DEFAULT_USER_AGENT),
            );
        }

        // 4. Prepare request builder
        let method = match current_method.as_str() {
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE,
            "HEAD" => reqwest::Method::HEAD,
            "PATCH" => reqwest::Method::PATCH,
            _ => reqwest::Method::GET,
        };

        let mut req_builder = client
            .request(method, validated.url.as_str())
            .headers(header_map);

        if current_body_kind == "text" && !current_body_data.is_empty() {
            req_builder = req_builder.body(current_body_data.clone());
        } else if current_body_kind == "base64" && !current_body_data.is_empty() {
            if let Ok(bytes) = BASE64.decode(&current_body_data) {
                req_builder = req_builder.body(bytes);
            }
        }

        // 5. Send request
        let resp = req_builder
            .send()
            .await
            .map_err(crate::error::AppError::Http)?;
        let status = resp.status().as_u16();

        // 6. Handle redirects
        if (301..=308).contains(&status) && matches!(status, 301 | 302 | 303 | 307 | 308) {
            if !follow_redirects {
                // redirect: 'manual' -> Stop immediately and return the 3xx response!
                return format_response(resp, current_url).await;
            }

            if redirects_followed >= MAX_REDIRECTS {
                return Err(crate::error::AppError::Validation(format!(
                    "Too many redirects (exceeded limit of {MAX_REDIRECTS})"
                )));
            }

            if let Some(loc_val) = resp.headers().get(reqwest::header::LOCATION) {
                if let Ok(loc_str) = loc_val.to_str() {
                    let base = url::Url::parse(&current_url).map_err(|e| {
                        crate::error::AppError::Validation(format!(
                            "Invalid URL during redirect: {e}"
                        ))
                    })?;
                    let next_url = base.join(loc_str).map_err(|e| {
                        crate::error::AppError::Validation(format!(
                            "Invalid redirect location '{loc_str}': {e}"
                        ))
                    })?;

                    // Standard HTTP redirect method handling:
                    // 301/302/303 from POST/PUT/PATCH converts to GET with empty body
                    if matches!(status, 301 | 302 | 303)
                        && current_method != "GET"
                        && current_method != "HEAD"
                    {
                        current_method = "GET".to_string();
                        current_body_kind = "none".to_string();
                        current_body_data = String::new();
                    }

                    current_url = next_url.to_string();
                    redirects_followed += 1;
                    continue;
                }
            }
        }

        return format_response(resp, current_url).await;
    }
}

async fn format_response(
    mut resp: reqwest::Response,
    final_url: String,
) -> crate::error::Result<String> {
    let status = resp.status().as_u16();
    let status_text = resp.status().canonical_reason().unwrap_or("").to_string();

    let mut resp_headers = HashMap::new();
    let mut charset_name: Option<String> = None;
    for (name, value) in resp.headers() {
        if let Ok(val_str) = value.to_str() {
            let lower_name = name.as_str().to_lowercase();
            if lower_name == "content-type" {
                if let Some(pos) = val_str.to_lowercase().find("charset=") {
                    let cs = val_str[pos + 8..]
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !cs.is_empty() {
                        charset_name = Some(cs.to_string());
                    }
                }
            }
            resp_headers.insert(lower_name, val_str.to_string());
        }
    }

    // Check Content-Length upfront
    if let Some(content_length) = resp.content_length() {
        if content_length as usize > MAX_FETCH_RESPONSE_BYTES {
            return Err(crate::error::AppError::Validation(format!(
                "Fetch response content length ({content_length} bytes) exceeds maximum limit of {MAX_FETCH_RESPONSE_BYTES} bytes"
            )));
        }
    }

    // Stream chunks with memory cap protection
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(crate::error::AppError::Http)? {
        if bytes.len() + chunk.len() > MAX_FETCH_RESPONSE_BYTES {
            return Err(crate::error::AppError::Validation(format!(
                "Fetch response body exceeded maximum limit of {MAX_FETCH_RESPONSE_BYTES} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }

    // Decode body text with charset support (encoding_rs)
    let body_text = if let Some(cs) = charset_name.as_deref() {
        if let Some(encoding) = encoding_rs::Encoding::for_label(cs.as_bytes()) {
            let (decoded, _, _) = encoding.decode(&bytes);
            decoded.into_owned()
        } else {
            String::from_utf8_lossy(&bytes).to_string()
        }
    } else {
        String::from_utf8_lossy(&bytes).to_string()
    };

    let body_b64 = BASE64.encode(&bytes);

    let result = json!({
        "ok": (200..=299).contains(&status),
        "status": status,
        "statusText": status_text,
        "url": final_url,
        "body": body_text,
        "bodyBase64": body_b64,
        "headers": resp_headers,
    });

    Ok(result.to_string())
}

/// Registers `__native_fetch` on the global scope of the JS context.
pub fn register_fetch<'js>(ctx: &Ctx<'js>, policy: OutboundPolicy) -> Result<()> {
    let global = ctx.globals();
    let fetch_fn = Function::new(
        ctx.clone(),
        Async(
            move |url: String,
                  method: String,
                  headers_json: String,
                  body_kind: String,
                  body: String,
                  follow_redirects: bool| {
                async move {
                    let res = execute_native_fetch(
                        url,
                        method,
                        headers_json,
                        body_kind,
                        body,
                        follow_redirects,
                        policy,
                    )
                    .await;
                    Ok::<String, rquickjs::Error>(res)
                }
            },
        ),
    )?;

    global.set("__native_fetch", fetch_fn)?;
    Ok(())
}
