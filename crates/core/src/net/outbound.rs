//! Outbound HTTP request guard, SSRF prevention, and DNS rebinding mitigations.

use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::HeaderMap;
use reqwest::{Client, ClientBuilder, Response, StatusCode, Url};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::error::{AppError, Result};

pub const MAX_ADDON_BINARY_BYTES: usize = 200 * 1024 * 1024; // 200 MB
pub const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MB
pub const MAX_META_BATCH_IDS: usize = 5; // Home Hero displays at most 5 titles.

// Sizing and timeout knobs for this module's own requests. Not part of the
// policy a host sets: `OutboundPolicy` carries the one limit a host chooses, and
// the rest are properties of the guard's implementation.
const MAX_MANIFEST_BYTES: usize = 256 * 1024; // 256 KB
pub(crate) const MAX_PLAYLIST_BYTES: usize = 2 * 1024 * 1024; // 2 MB
const DEFAULT_OUTBOUND_TIMEOUT_SECS: u64 = 30; // 30s timeout on non-streaming routes
const MAX_REDIRECT_HOPS: usize = 3;

/// Which outbound destinations this core may reach, and how much it may pull down.
///
/// This is host policy, so it travels in [`crate::config::Config`] rather than
/// being looked up: an embedded core shares its process environment with its
/// host, which makes the environment useless as a place to keep a permission.
///
/// [`Default`] is the posture the core ships with — the internet, but not the
/// machine the core happens to be running on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundPolicy {
    /// Whether private, loopback, link-local, CGNAT and cloud-metadata
    /// destinations may be contacted.
    pub allow_private: bool,
    /// Ceiling on a downloaded addon binary.
    pub max_addon_binary_bytes: usize,
}

impl OutboundPolicy {
    /// Reach anything, loopback included.
    ///
    /// For a test whose upstream is a server it started itself on this machine.
    /// Not a production posture, and not reachable from environment parsing.
    pub const PERMISSIVE: Self = Self {
        allow_private: true,
        max_addon_binary_bytes: MAX_ADDON_BINARY_BYTES,
    };
}

impl Default for OutboundPolicy {
    fn default() -> Self {
        Self {
            allow_private: false,
            max_addon_binary_bytes: MAX_ADDON_BINARY_BYTES,
        }
    }
}

/// Result of successful URL validation and DNS resolution.
#[derive(Debug, Clone)]
pub struct ValidatedUrl {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub resolved_ip: IpAddr,
}

/// Validates whether an IP address belongs to loopback, private, link-local,
/// CGNAT, multicast, unspecified, broadcast, or cloud-metadata ranges.
pub(crate) fn is_restricted_ip(ip: IpAddr) -> bool {
    let effective_ip = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // Check for IPv4-mapped IPv6 (::ffff:x.x.x.x) or IPv4-compatible (::x.x.x.x)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && (seg[5] == 0xffff || seg[5] == 0)
            {
                IpAddr::V4(Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                ))
            } else {
                IpAddr::V6(v6)
            }
        }
    };

    match effective_ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // 0.0.0.0/8 (Unspecified)
            if octets[0] == 0 {
                return true;
            }
            // 127.0.0.0/8 (Loopback)
            if v4.is_loopback() {
                return true;
            }
            // 255.255.255.255 (Broadcast)
            if v4.is_broadcast() {
                return true;
            }
            // 169.254.0.0/16 (Link-local, includes 169.254.169.254 cloud metadata)
            if v4.is_link_local() || (octets[0] == 169 && octets[1] == 254) {
                return true;
            }
            // 10.0.0.0/8 (Private RFC 1918)
            if octets[0] == 10 {
                return true;
            }
            // 172.16.0.0/12 (Private RFC 1918)
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // 192.168.0.0/16 (Private RFC 1918)
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // 100.64.0.0/10 (CGNAT RFC 6598: 100.64.0.0 - 100.127.255.255)
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return true;
            }
            // 224.0.0.0/4 (Multicast)
            if v4.is_multicast() {
                return true;
            }
            // 240.0.0.0/4 (Reserved / Future use)
            if octets[0] >= 240 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // :: (Unspecified)
            if v6.is_unspecified() {
                return true;
            }
            // ::1 (Loopback)
            if v6.is_loopback() {
                return true;
            }
            // ff00::/8 (Multicast)
            if v6.is_multicast() {
                return true;
            }
            // fc00::/7 (Unique local RFC 4193)
            if (seg[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // fe80::/10 (Link-local unicast RFC 4291)
            if (seg[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            false
        }
    }
}

/// Synchronously validates a URL and performs DNS resolution to verify destination IP addresses.
fn validate_url_sync(
    url: &Url,
    require_https: bool,
    policy: OutboundPolicy,
) -> Result<ValidatedUrl> {
    // 1. Scheme check: only http and https allowed
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(AppError::Validation(
            "Only http:// and https:// URLs are supported.".to_string(),
        ));
    }

    if require_https && scheme != "https" && !policy.allow_private {
        return Err(AppError::Validation("HTTPS is required for this URL.".to_string()));
    }

    // 2. Userinfo check: no credentials allowed in URL
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::Validation(
            "URLs containing embedded credentials are not allowed.".to_string(),
        ));
    }

    // 3. Host presence check
    let host_str = url.host_str().ok_or_else(|| {
        AppError::Validation("URL does not contain a valid host.".to_string())
    })?;

    let port = url
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });

    let allow_private = policy.allow_private;

    // 4. IP resolution and filtering
    let resolved_ip = if let Ok(ip) = host_str.parse::<IpAddr>() {
        if !allow_private && is_restricted_ip(ip) {
            tracing::warn!("[Outbound] Blocked restricted IP '{ip}'");
            return Err(AppError::Validation(
                "Blocked unsafe or private network URL.".to_string(),
            ));
        }
        ip
    } else {
        use std::net::ToSocketAddrs;
        let addrs = (host_str, port).to_socket_addrs().map_err(|e| {
            tracing::warn!("[Outbound] DNS resolution failed for '{host_str}': {e}");
            AppError::Validation(format!(
                "Could not reach '{host_str}' — check the URL spelling or your internet connection."
            ))
        })?;

        let mut first_valid_ip = None;
        for addr in addrs {
            let ip = addr.ip();
            if !allow_private && is_restricted_ip(ip) {
                tracing::warn!("[Outbound] Blocked resolved private IP '{ip}' for host '{host_str}'");
                return Err(AppError::Validation(
                    "Blocked unsafe or private network URL.".to_string(),
                ));
            }
            if first_valid_ip.is_none() {
                first_valid_ip = Some(ip);
            }
        }

        first_valid_ip.ok_or_else(|| {
            AppError::Validation(format!(
                "Could not reach '{host_str}' — domain returned no IP addresses."
            ))
        })?
    };

    Ok(ValidatedUrl {
        url: url.clone(),
        host: host_str.to_string(),
        port,
        resolved_ip,
    })
}

/// Asynchronously validates a URL string against outbound security rules and resolves host IP.
pub async fn validate_url(
    url_str: &str,
    require_https: bool,
    policy: OutboundPolicy,
) -> Result<ValidatedUrl> {
    let parsed = Url::parse(url_str).map_err(|e| {
        tracing::warn!("[Outbound] Invalid URL '{url_str}': {e}");
        AppError::Validation("Invalid URL — please enter a valid http:// or https:// address.".to_string())
    })?;

    tokio::task::spawn_blocking(move || validate_url_sync(&parsed, require_https, policy))
        .await
        .map_err(|e| AppError::Internal(format!("Outbound validation task panicked: {e}")))?
}

/// Validate whether an addon-supplied media or subtitle URL is safe for UI/player consumption:
/// Must parse as a valid URL with http or https scheme, valid host, and no embedded credentials.
pub fn is_valid_media_url(url_str: &str) -> bool {
    match Url::parse(url_str.trim()) {
        Ok(u) => {
            let scheme = u.scheme();
            (scheme == "http" || scheme == "https")
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
        }
        Err(_) => false,
    }
}

/// Builds a Reqwest `ClientBuilder` with custom redirect policy (max 3 hops, re-validating each hop)
/// and default timeouts.
fn create_safe_client_builder(
    dns_pin: Option<(&str, SocketAddr)>,
    policy: OutboundPolicy,
) -> ClientBuilder {
    create_safe_client_builder_with_https(dns_pin, false, policy)
}

/// Builds a Reqwest `ClientBuilder` with custom redirect policy enforcing HTTPS when required.
fn create_safe_client_builder_with_https(
    dns_pin: Option<(&str, SocketAddr)>,
    require_https: bool,
    policy: OutboundPolicy,
) -> ClientBuilder {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECT_HOPS {
            return attempt.error(format!(
                "Too many redirects (maximum {MAX_REDIRECT_HOPS} allowed)"
            ));
        }
        let next_url = attempt.url();
        if require_https && next_url.scheme() != "https" {
            return attempt.error(
                "Forbidden redirect downgrade from HTTPS to HTTP for credential-bearing request"
            );
        }
        // Re-check target URL on every redirect hop inside block_in_place to avoid blocking async runtime
        if let Err(e) =
            tokio::task::block_in_place(|| validate_url_sync(next_url, require_https, policy))
        {
            return attempt.error(format!(
                "Redirect target blocked by outbound security policy: {e}"
            ));
        }
        attempt.follow()
    });

    let mut builder = Client::builder()
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(DEFAULT_OUTBOUND_TIMEOUT_SECS));

    if let Some((host, addr)) = dns_pin {
        builder = builder.resolve(host, addr);
    }

    builder
}

/// Helper to build a safe client pinned to a validated destination IP to defeat DNS rebinding.
fn build_safe_client_for_target(
    validated: &ValidatedUrl,
    policy: OutboundPolicy,
) -> Result<Client> {
    build_safe_client_for_target_with_https(validated, false, policy)
}

/// Helper to build a safe client pinned to a validated destination IP enforcing HTTPS when required.
fn build_safe_client_for_target_with_https(
    validated: &ValidatedUrl,
    require_https: bool,
    policy: OutboundPolicy,
) -> Result<Client> {
    let socket_addr = SocketAddr::new(validated.resolved_ip, validated.port);
    let dns_pin = if validated.host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some((validated.host.as_str(), socket_addr))
    };
    create_safe_client_builder_with_https(dns_pin, require_https, policy)
        .build()
        .map_err(|e| AppError::Internal(format!("Failed to build safe HTTP client: {e}")))
}

/// Safely fetches manifest text from a URL with strict HTTPS requirement and 256 KB max size.
pub async fn safe_fetch_manifest(manifest_url: &str, policy: OutboundPolicy) -> Result<String> {
    let parsed = Url::parse(manifest_url).map_err(|e| {
        tracing::warn!("[Outbound] Invalid manifest URL '{manifest_url}': {e}");
        AppError::Validation("Invalid URL — please enter a valid http:// or https:// address.".to_string())
    })?;
    if parsed.scheme() != "https" && !policy.allow_private {
        return Err(AppError::Validation("HTTPS is required for this URL.".to_string()));
    }

    let validated = validate_url(manifest_url, true, policy).await?;
    let client = build_safe_client_for_target(&validated, policy)?;

    let resp = client
        .get(validated.url.as_str())
        .send()
        .await
        .map_err(AppError::Http)?
        .error_for_status()
        .map_err(AppError::Http)?;

    // Streaming body read with strict byte limit
    let mut stream = resp.bytes_stream();
    let mut body_bytes = Vec::new();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(AppError::Http)?;
        if body_bytes.len() + chunk.len() > MAX_MANIFEST_BYTES {
            return Err(AppError::Validation(
                "Manifest exceeds maximum allowed size.".to_string(),
            ));
        }
        body_bytes.extend_from_slice(&chunk);
    }

    String::from_utf8(body_bytes).map_err(|e| {
        tracing::warn!("[Outbound] Manifest is not valid UTF-8: {e}");
        AppError::Validation("Manifest payload is not valid UTF-8.".to_string())
    })
}

/// Safely downloads an addon binary with strict HTTPS requirement and the policy's max size.
pub async fn safe_download_binary(download_url: &str, policy: OutboundPolicy) -> Result<Vec<u8>> {
    let validated = validate_url(download_url, true, policy).await?;
    let max_bytes = policy.max_addon_binary_bytes;

    let socket_addr = SocketAddr::new(validated.resolved_ip, validated.port);
    let dns_pin = if validated.host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some((validated.host.as_str(), socket_addr))
    };
    let client = create_safe_client_builder(dns_pin, policy)
        .timeout(Duration::from_secs(180)) // Allow longer timeout for large binary download
        .build()
        .map_err(|e| AppError::Internal(format!("Failed to build safe HTTP client: {e}")))?;

    let resp = client
        .get(validated.url.as_str())
        .send()
        .await
        .map_err(AppError::Http)?
        .error_for_status()
        .map_err(AppError::Http)?;

    let mut stream = resp.bytes_stream();
    let mut binary_bytes = Vec::new();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(AppError::Http)?;
        if binary_bytes.len() + chunk.len() > max_bytes {
            return Err(AppError::Validation(
                "Addon binary exceeds maximum allowed download size.".to_string(),
            ));
        }
        binary_bytes.extend_from_slice(&chunk);
    }

    Ok(binary_bytes)
}

/// Fast synchronous URL & IP-literal validation without blocking on hostname DNS.
/// Hostnames are validated at connect time by `SsrfSafeDnsResolver` inside the pooled client.
fn validate_url_fast(
    url_str: &str,
    require_https: bool,
    policy: OutboundPolicy,
) -> Result<Url> {
    let url = Url::parse(url_str).map_err(|e| {
        tracing::warn!("[Outbound] Invalid URL '{url_str}': {e}");
        AppError::Validation(
            "Invalid URL — please enter a valid http:// or https:// address.".to_string(),
        )
    })?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(AppError::Validation(
            "Only http:// and https:// URLs are allowed.".to_string(),
        ));
    }
    if require_https && scheme != "https" && !policy.allow_private {
        return Err(AppError::Validation("HTTPS is required for this URL.".to_string()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::Validation(
            "URLs containing embedded credentials are not allowed.".to_string(),
        ));
    }
    let host_str = url
        .host_str()
        .ok_or_else(|| AppError::Validation("URL does not contain a valid host.".to_string()))?;
    if let Ok(ip) = host_str.parse::<IpAddr>() {
        if !policy.allow_private && is_restricted_ip(ip) {
            tracing::warn!("[Outbound] Blocked restricted IP '{ip}'");
            return Err(AppError::Validation(
                "Blocked unsafe or private network URL.".to_string(),
            ));
        }
    }
    Ok(url)
}

struct SsrfSafeDnsResolver {
    allow_private: bool,
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
                let iter = (host.as_str(), 0).to_socket_addrs()?;
                let mut valid = Vec::new();
                for addr in iter {
                    if !allow_private && is_restricted_ip(addr.ip()) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("Blocked unsafe or private IP '{}' for '{host}'", addr.ip()),
                        ));
                    }
                    valid.push(addr);
                }
                if valid.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("No IP addresses resolved for '{host}'"),
                    ));
                }
                Ok(valid)
            })
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

fn build_pooled_stream_client(policy: OutboundPolicy) -> Client {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECT_HOPS {
            return attempt.error("Too many redirects on media stream");
        }
        if let Err(e) = validate_url_fast(attempt.url().as_str(), false, policy) {
            return attempt.error(format!("Stream redirect blocked: {e}"));
        }
        attempt.follow()
    });

    Client::builder()
        .redirect(redirect_policy)
        .dns_resolver(Arc::new(SsrfSafeDnsResolver {
            allow_private: policy.allow_private,
        }))
        .pool_idle_timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .build()
        .expect("Failed to build pooled streaming HTTP client")
}

fn pooled_stream_client(policy: OutboundPolicy) -> &'static Client {
    static DEFAULT_CLIENT: OnceLock<Client> = OnceLock::new();
    static PERMISSIVE_CLIENT: OnceLock<Client> = OnceLock::new();
    if policy.allow_private {
        PERMISSIVE_CLIENT.get_or_init(|| build_pooled_stream_client(policy))
    } else {
        DEFAULT_CLIENT.get_or_init(|| build_pooled_stream_client(policy))
    }
}

/// Safely fetches an HLS playlist or text content with 2 MB max size.
pub async fn safe_fetch_playlist(
    url: &str,
    headers: Option<&HeaderMap>,
    policy: OutboundPolicy,
) -> Result<(StatusCode, HeaderMap, String)> {
    let validated_url = validate_url_fast(url, false, policy)?;
    let client = pooled_stream_client(policy);

    let mut req_builder = client.get(validated_url.as_str());
    if let Some(hdrs) = headers {
        req_builder = req_builder.headers(hdrs.clone());
    }

    let resp = req_builder.send().await.map_err(AppError::Http)?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();

    let mut stream = resp.bytes_stream();
    let mut body_bytes = Vec::new();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(AppError::Http)?;
        if body_bytes.len() + chunk.len() > MAX_PLAYLIST_BYTES {
            return Err(AppError::Validation(
                "Playlist response exceeds maximum allowed size.".to_string(),
            ));
        }
        body_bytes.extend_from_slice(&chunk);
    }

    let text = String::from_utf8(body_bytes).map_err(|e| {
        tracing::warn!("[Outbound] Playlist is not valid UTF-8: {e}");
        AppError::Validation("Playlist payload is not valid UTF-8.".to_string())
    })?;

    Ok((status, resp_headers, text))
}

/// Safely connects to an upstream media stream or segment URL, enforcing SSRF rules and DNS pinning.
pub async fn safe_stream_upstream(
    url: &str,
    headers: &HeaderMap,
    range: Option<&str>,
    policy: OutboundPolicy,
) -> Result<Response> {
    let validated_url = validate_url_fast(url, false, policy)?;
    let client = pooled_stream_client(policy);

    let mut req = client.get(validated_url.as_str()).headers(headers.clone());
    if let Some(r) = range {
        req = req.header(reqwest::header::RANGE, r);
    }

    req.send().await.map_err(AppError::Http)
}

/// Safely performs an HTTP request (GET, POST, etc.) with URL validation, IP restrictions,
/// DNS pinning, redirect re-validation, and request body size limits.
pub async fn safe_get_or_post(
    method: reqwest::Method,
    url: &str,
    headers: Option<HeaderMap>,
    body: Option<serde_json::Value>,
    timeout: Option<Duration>,
    policy: OutboundPolicy,
) -> Result<Response> {
    let has_key = headers.as_ref().is_some_and(|h| {
        h.contains_key(reqwest::header::AUTHORIZATION)
            || h.contains_key("x-api-key")
            || h.contains_key("api-key")
    });

    let allow_private = policy.allow_private;
    let require_https = has_key && !allow_private;

    let validated = validate_url(url, require_https, policy).await?;
    let client = build_safe_client_for_target_with_https(&validated, require_https, policy)?;

    let mut req_builder = client.request(method, validated.url.as_str());
    if let Some(h) = headers {
        req_builder = req_builder.headers(h);
    }
    if let Some(t) = timeout {
        req_builder = req_builder.timeout(t);
    }
    if let Some(b) = body {
        let serialized = serde_json::to_vec(&b).map_err(AppError::Serialization)?;
        if serialized.len() > MAX_REQUEST_BODY_BYTES {
            return Err(AppError::Validation(format!(
                "Request body exceeds maximum allowed size of {} bytes",
                MAX_REQUEST_BODY_BYTES
            )));
        }
        req_builder = req_builder
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serialized);
    }

    req_builder.send().await.map_err(AppError::Http)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_restricted_ip_classification() {
        // Loopback
        assert!(is_restricted_ip("127.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("127.10.20.30".parse().unwrap()));
        assert!(is_restricted_ip("::1".parse().unwrap()));

        // Private IPv4
        assert!(is_restricted_ip("10.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("172.16.0.1".parse().unwrap()));
        assert!(is_restricted_ip("172.31.255.255".parse().unwrap()));
        assert!(is_restricted_ip("192.168.1.1".parse().unwrap()));

        // CGNAT
        assert!(is_restricted_ip("100.64.0.1".parse().unwrap()));
        assert!(is_restricted_ip("100.127.255.254".parse().unwrap()));

        // Link-local & cloud metadata
        assert!(is_restricted_ip("169.254.169.254".parse().unwrap()));
        assert!(is_restricted_ip("169.254.1.1".parse().unwrap()));
        assert!(is_restricted_ip("fe80::1".parse().unwrap()));

        // Multicast & Unspecified & Broadcast
        assert!(is_restricted_ip("0.0.0.0".parse().unwrap()));
        assert!(is_restricted_ip("::".parse().unwrap()));
        assert!(is_restricted_ip("224.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("ff02::1".parse().unwrap()));
        assert!(is_restricted_ip("255.255.255.255".parse().unwrap()));

        // IPv4-mapped IPv6
        assert!(is_restricted_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(is_restricted_ip("::ffff:10.1.2.3".parse().unwrap()));
        assert!(is_restricted_ip("::ffff:192.168.0.1".parse().unwrap()));

        // Public IPs should NOT be restricted
        assert!(!is_restricted_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_restricted_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_restricted_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn test_validate_url_schemes_and_userinfo() {
        let policy = OutboundPolicy::default();
        let bad_scheme = Url::parse("ftp://example.com/file.txt").unwrap();
        assert!(validate_url_sync(&bad_scheme, false, policy).is_err());

        let file_scheme = Url::parse("file:///etc/passwd").unwrap();
        assert!(validate_url_sync(&file_scheme, false, policy).is_err());

        let userinfo = Url::parse("https://user:pass@example.com/manifest.json").unwrap();
        assert!(validate_url_sync(&userinfo, true, policy).is_err());

        let http_when_https_required = Url::parse("http://example.com/manifest.json").unwrap();
        assert!(validate_url_sync(&http_when_https_required, true, policy).is_err());
    }

    #[test]
    fn test_validate_url_restricted_ips_and_opt_out() {
        let restricted = OutboundPolicy::default();

        let loopback = Url::parse("http://127.0.0.1:8080/manifest.json").unwrap();
        assert!(validate_url_sync(&loopback, false, restricted).is_err());

        let metadata = Url::parse("http://169.254.169.254/latest/meta-data").unwrap();
        assert!(validate_url_sync(&metadata, false, restricted).is_err());

        let mapped = Url::parse("http://[::ffff:127.0.0.1]/secret").unwrap();
        assert!(validate_url_sync(&mapped, false, restricted).is_err());

        // A policy that reaches loopback allows it.
        let permissive = OutboundPolicy::PERMISSIVE;
        assert!(validate_url_sync(&loopback, false, permissive).is_ok());
        assert!(permissive.allow_private);
        assert_eq!(
            permissive.max_addon_binary_bytes,
            MAX_ADDON_BINARY_BYTES,
            "opting into loopback must not also lift the download ceiling"
        );
    }

    /// The default is the posture the core ships with, and it is the restrictive one:
    /// nothing may reach the machine the core runs on, and the download ceiling is the
    /// compiled-in constant.
    #[test]
    fn test_outbound_policy_default_is_restrictive() {
        let default = OutboundPolicy::default();
        assert!(!default.allow_private);
        assert_eq!(default.max_addon_binary_bytes, MAX_ADDON_BINARY_BYTES);
    }
}
