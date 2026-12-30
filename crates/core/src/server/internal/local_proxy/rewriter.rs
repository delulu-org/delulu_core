use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use reqwest::Url;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::{AppError, Result};

type HmacSha256 = Hmac<Sha256>;

/// URL-safe base64 encoding without padding.
pub fn encode_b64(url: &str) -> String {
    URL_SAFE_NO_PAD.encode(url.as_bytes())
}

/// URL-safe base64 decoding.
pub fn decode_b64(token: &str) -> Option<String> {
    URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

/// Generates a signed segment token in the format:
/// `{b64url(absolute_url)}.{b64url(HMAC-SHA256(secret, session_token || absolute_url))}`
pub fn sign_segment_url(secret: &[u8], session_token: &str, absolute_url: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");
    mac.update(session_token.as_bytes());
    mac.update(absolute_url.as_bytes());
    let sig_bytes = mac.finalize().into_bytes();

    let url_b64 = URL_SAFE_NO_PAD.encode(absolute_url.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    format!("{}.{}", url_b64, sig_b64)
}

/// Verifies a signed segment token in constant time and returns the decoded absolute URL.
/// Returns an error if the token is malformed, corrupted, tampered with, or forged.
pub fn verify_and_decode_segment_url(
    secret: &[u8],
    session_token: &str,
    seg_token: &str,
) -> Result<String> {
    let parts: Vec<&str> = seg_token.split('.').collect();
    if parts.len() != 2 {
        return Err(AppError::Verification(
            "Malformed segment token: missing signature separator".to_string(),
        ));
    }
    let url_b64 = parts[0];
    let sig_b64 = parts[1];

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|e| AppError::Verification(format!("Invalid signature base64: {e}")))?;

    let url_bytes = URL_SAFE_NO_PAD
        .decode(url_b64.as_bytes())
        .map_err(|e| AppError::Verification(format!("Invalid segment URL base64: {e}")))?;

    let absolute_url = String::from_utf8(url_bytes)
        .map_err(|e| AppError::Verification(format!("Segment URL is not UTF-8: {e}")))?;

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key size");
    mac.update(session_token.as_bytes());
    mac.update(absolute_url.as_bytes());
    let expected_sig = mac.finalize().into_bytes();

    if sig_bytes.ct_eq(&expected_sig[..]).unwrap_u8() != 1 {
        return Err(AppError::Verification(
            "Segment URL HMAC signature verification failed".to_string(),
        ));
    }

    Ok(absolute_url)
}

fn resolve_url_with_base(parsed_base: Option<&Url>, base: &str, relative: &str) -> String {
    if relative.starts_with("http://") || relative.starts_with("https://") {
        return relative.to_string();
    }
    if let Some(base_parsed) = parsed_base {
        if let Ok(resolved) = base_parsed.join(relative) {
            return resolved.to_string();
        }
    }
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        relative.trim_start_matches('/')
    )
}

/// Resolves a relative URL against a base URL.
pub fn resolve_url(base: &str, relative: &str) -> String {
    if relative.starts_with("http://") || relative.starts_with("https://") {
        return relative.to_string();
    }
    let parsed = Url::parse(base).ok();
    resolve_url_with_base(parsed.as_ref(), base, relative)
}

/// Rewrite an HLS playlist (.m3u8) so all sub-resources (segments, keys, maps, variant playlists)
/// route through the Delulu Core local proxy endpoint with HMAC-SHA256 signatures.
pub fn rewrite_hls_playlist(
    body: &str,
    base_url: &str,
    token: &str,
    proxy_prefix: &str,
    secret: &[u8],
) -> String {
    let mut out = String::with_capacity(body.len() * 2);
    let prefix = proxy_prefix.trim_end_matches('/');
    let parsed_base = Url::parse(base_url).ok();

    for line in body.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() {
            out.push('\n');
            continue;
        }

        if trimmed.starts_with('#') {
            if !line.contains("URI=\"") {
                out.push_str(line);
                out.push('\n');
                continue;
            }
            // Check for URI="..." in tags like #EXT-X-KEY, #EXT-X-MAP, #EXT-X-MEDIA
            let mut cursor = 0;

            while let Some(start) = line[cursor..].find("URI=\"") {
                let abs_start = cursor + start;
                let attr_val_start = abs_start + 5;
                if let Some(end) = line[attr_val_start..].find('"') {
                    let abs_end = attr_val_start + end;
                    let uri = &line[attr_val_start..abs_end];
                    let abs_uri = resolve_url_with_base(parsed_base.as_ref(), base_url, uri);
                    let seg_token = sign_segment_url(secret, token, &abs_uri);

                    out.push_str(&line[cursor..abs_start]);
                    out.push_str("URI=\"");
                    out.push_str(prefix);
                    out.push_str("/");
                    out.push_str(token);
                    out.push_str("/seg/");
                    out.push_str(&seg_token);
                    out.push('"');
                    cursor = abs_end + 1;
                } else {
                    break;
                }
            }

            out.push_str(&line[cursor..]);
            out.push('\n');
        } else {
            // Segment or child playlist URL line
            let abs = resolve_url_with_base(parsed_base.as_ref(), base_url, trimmed);
            let seg_token = sign_segment_url(secret, token, &abs);
            out.push_str(prefix);
            out.push('/');
            out.push_str(token);
            out.push_str("/seg/");
            out.push_str(&seg_token);
            out.push('\n');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_b64_encode_decode() {
        let original = "https://cdn.example.com/segment_001.ts?auth=token123";
        let encoded = encode_b64(original);
        let decoded = decode_b64(&encoded).expect("valid utf8 decoded");
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_segment_signature_roundtrip_and_constant_time_verification() {
        let secret = [0x77u8; 32];
        let session_token = "sess_1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let segment_url = "https://cdn.example.com/hls/segment_001.ts";

        let signed = sign_segment_url(&secret, session_token, segment_url);
        let verified = verify_and_decode_segment_url(&secret, session_token, &signed).unwrap();
        assert_eq!(verified, segment_url);

        // Tampered signature fails
        let tampered = format!("{}x", signed);
        assert!(verify_and_decode_segment_url(&secret, session_token, &tampered).is_err());

        // Tampered URL fails
        let parts: Vec<&str> = signed.split('.').collect();
        let wrong_url_b64 = encode_b64("https://cdn.example.com/hls/other.ts");
        let forged = format!("{}.{}", wrong_url_b64, parts[1]);
        assert!(verify_and_decode_segment_url(&secret, session_token, &forged).is_err());

        // Wrong session token fails
        assert!(verify_and_decode_segment_url(&secret, "different_session", &signed).is_err());

        // Wrong secret fails
        let wrong_secret = [0x88u8; 32];
        assert!(verify_and_decode_segment_url(&wrong_secret, session_token, &signed).is_err());
    }

    #[test]
    fn test_hls_playlist_rewriting_with_signatures() {
        let secret = [0x99u8; 32];
        let sample_m3u8 = r#"#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:10
#EXT-X-MEDIA-SEQUENCE:0
#EXT-X-KEY:METHOD=AES-128,URI="enc.key"
#EXTINF:10.0,
segment0.ts
#EXTINF:10.0,
https://cdn2.example.com/segment1.ts
#EXT-X-ENDLIST"#;

        let rewritten = rewrite_hls_playlist(
            sample_m3u8,
            "https://cdn.example.com/stream/master.m3u8",
            "mocktoken64charslong1234567890abcdef1234567890abcdef1234567890ab",
            "/api/v1/stream/proxy",
            &secret,
        );

        assert!(rewritten.contains("/api/v1/stream/proxy/mocktoken64charslong1234567890abcdef1234567890abcdef1234567890ab/seg/"));
        assert!(rewritten.contains("URI=\"/api/v1/stream/proxy/mocktoken64charslong1234567890abcdef1234567890abcdef1234567890ab/seg/"));

        // Extract one segment URL and verify it parses and verifies successfully
        for line in rewritten.lines() {
            if line.contains("/seg/") && !line.starts_with('#') {
                let seg_token = line.split("/seg/").nth(1).unwrap();
                let decoded = verify_and_decode_segment_url(
                    &secret,
                    "mocktoken64charslong1234567890abcdef1234567890abcdef1234567890ab",
                    seg_token,
                )
                .expect("valid signature on rewritten segment");
                assert!(decoded.starts_with("https://"));
            }
        }
    }
}
