use std::collections::BTreeMap;

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
    AppleWebKit/537.36 (KHTML, like Gecko) \
    Chrome/124.0.0.0 Safari/537.36";

/// Build browser headers merged with provider-specific custom headers.
///
/// Providers often require specific `Referer`, `Origin`, or authorization headers
/// to allow playback from their CDN. If not specified, standard Chrome browser
/// headers and derived `Referer`/`Origin` are injected automatically.
pub fn build_browser_headers(
    upstream_url: &str,
    custom_headers: Option<&BTreeMap<String, String>>,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("User-Agent".to_string(), DEFAULT_USER_AGENT.to_string()),
        ("Accept".to_string(), "*/*".to_string()),
        ("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()),
        ("DNT".to_string(), "1".to_string()),
        ("Connection".to_string(), "keep-alive".to_string()),
        ("Sec-Fetch-Dest".to_string(), "empty".to_string()),
        ("Sec-Fetch-Mode".to_string(), "cors".to_string()),
        ("Sec-Fetch-Site".to_string(), "cross-site".to_string()),
        (
            "Sec-CH-UA".to_string(),
            r#""Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99""#.to_string(),
        ),
        ("Sec-CH-UA-Mobile".to_string(), "?0".to_string()),
        ("Sec-CH-UA-Platform".to_string(), r#""Windows""#.to_string()),
    ];

    if let Some(custom) = custom_headers {
        for (k, v) in custom {
            if let Some(pos) = headers
                .iter()
                .position(|(hk, _)| hk.eq_ignore_ascii_case(k))
            {
                headers[pos] = (k.clone(), v.clone());
            } else {
                headers.push((k.clone(), v.clone()));
            }
        }
    } else if let Ok(parsed) = reqwest::Url::parse(upstream_url) {
        if let Some(host) = parsed.host_str() {
            let origin = format!("{}://{}", parsed.scheme(), host);
            headers.push(("Referer".to_string(), format!("{}/", origin)));
            headers.push(("Origin".to_string(), origin));
        }
    }

    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_headers_have_user_agent_and_sec_headers() {
        let headers = build_browser_headers("https://cdn.example.com/stream.mp4", None);
        assert!(headers
            .iter()
            .any(|(k, v)| k == "User-Agent" && v.contains("Chrome")));
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Referer" && v == "https://cdn.example.com/"));
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Origin" && v == "https://cdn.example.com"));
    }

    #[test]
    fn test_custom_headers_override_and_append() {
        let mut custom = BTreeMap::new();
        custom.insert(
            "Referer".to_string(),
            "https://super-secret-origin.tv/".to_string(),
        );
        custom.insert("X-Custom-Auth".to_string(), "token123".to_string());

        let headers = build_browser_headers("https://cdn.example.com/stream.mp4", Some(&custom));
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Referer" && v == "https://super-secret-origin.tv/"));
        assert!(headers
            .iter()
            .any(|(k, v)| k == "X-Custom-Auth" && v == "token123"));
    }
}
