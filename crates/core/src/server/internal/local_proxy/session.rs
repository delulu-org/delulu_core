use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

/// In-memory stream proxy session metadata tied to the current Core boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamProxySession {
    /// 64-char lowercase hex HMAC-SHA256 token identifying this stream session
    pub token: String,
    /// ID of the addon providing the stream
    pub addon_id: String,
    /// Upstream HTTPS stream URL
    pub stream_url: String,
    /// Headers required by upstream CDN (e.g. Referer, Origin, User-Agent, Cookie)
    pub headers: BTreeMap<String, String>,
    /// Media format hint ("hls", "mp4", etc.)
    pub media_format: Option<String>,
    /// Creation timestamp (Unix epoch seconds)
    pub created_at: i64,
}

/// Precalculates a deterministic 64-char lowercase hex HMAC-SHA256 token based on
/// the instance secret, addon ID, stream URL, and sorted custom headers.
pub fn generate_proxy_token(
    secret: &[u8],
    addon_id: &str,
    stream_url: &str,
    headers: &BTreeMap<String, String>,
) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");
    mac.update(addon_id.as_bytes());
    mac.update(b"|");
    mac.update(stream_url.as_bytes());
    for (k, v) in headers {
        mac.update(b"|");
        mac.update(k.to_ascii_lowercase().as_bytes());
        mac.update(b"=");
        mac.update(v.as_bytes());
    }
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_proxy_token_is_64_chars_and_deterministic() {
        let secret = [0x42u8; 32];
        let mut headers = BTreeMap::new();
        headers.insert("Referer".to_string(), "https://upstream.net/".to_string());
        headers.insert("Origin".to_string(), "https://upstream.net".to_string());

        let token1 = generate_proxy_token(
            &secret,
            "dev.fearless.streamer",
            "https://upstream.net/video.mp4",
            &headers,
        );
        let token2 = generate_proxy_token(
            &secret,
            "dev.fearless.streamer",
            "https://upstream.net/video.mp4",
            &headers,
        );

        assert_eq!(token1.len(), 64);
        assert_eq!(token1, token2);

        // Different secret produces different token
        let secret2 = [0x43u8; 32];
        let token3 = generate_proxy_token(
            &secret2,
            "dev.fearless.streamer",
            "https://upstream.net/video.mp4",
            &headers,
        );
        assert_ne!(token1, token3);
        assert_eq!(token1, token2);
        assert!(token1.chars().all(|c| c.is_ascii_hexdigit()));

        // Different URL produces different token
        let token4 = generate_proxy_token(
            &secret,
            "dev.fearless.streamer",
            "https://upstream.net/other.mp4",
            &headers,
        );
        assert_ne!(token1, token4);
    }
}
