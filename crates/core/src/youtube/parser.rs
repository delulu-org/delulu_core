use anyhow::{bail, Result};
use regex::Regex;

/// Extract an 11-character YouTube video ID from various URL formats or a bare ID.
pub fn extract_video_id(url: &str) -> Result<String> {
    let url = url.trim();

    if is_valid_video_id(url) {
        return Ok(url.to_string());
    }

    let parsed = url::Url::parse(url).map_err(|e| anyhow::anyhow!("Invalid URL: {e}"))?;
    let host = parsed.host_str().unwrap_or("");
    let path = parsed.path();

    if host == "youtu.be" {
        let id = path.trim_start_matches('/');
        if is_valid_video_id(id) {
            return Ok(id.to_string());
        }
    }

    if host.contains("youtube.com") || host.contains("youtube-nocookie.com") {
        for (key, value) in parsed.query_pairs() {
            if key == "v" && is_valid_video_id(&value) {
                return Ok(value.to_string());
            }
        }
        for seg in ["embed", "shorts", "live", "clip", "v"] {
            if let Some(id) = extract_path_segment(path, seg) {
                return Ok(id);
            }
        }
    }

    bail!("Could not extract YouTube video ID from: {url}")
}

fn is_valid_video_id(id: &str) -> bool {
    id.len() == 11
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn extract_path_segment(path: &str, segment: &str) -> Option<String> {
    let parts: Vec<&str> = path
        .trim_start_matches('/')
        .trim_end_matches('/')
        .split('/')
        .collect();
    for (i, part) in parts.iter().enumerate() {
        if *part == segment {
            if let Some(id) = parts.get(i + 1) {
                if is_valid_video_id(id) {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

/// Extract `ytInitialPlayerResponse` JSON from YouTube watch page HTML.
pub fn extract_player_response(html: &str) -> Result<serde_json::Value> {
    static RE_1: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"ytInitialPlayerResponse\s*=\s*").expect("valid regex")
    });
    static RE_2: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"var\s+ytInitialPlayerResponse\s*=\s*").expect("valid regex")
    });

    for re in [&*RE_1, &*RE_2] {
        if let Some(m) = re.find(html) {
            if let Some(json_val) = extract_json_object(html, m.end()) {
                return Ok(json_val);
            }
        }
    }
    bail!("Could not find ytInitialPlayerResponse in page HTML")
}

/// Extract `ytcfg` data from YouTube watch page HTML.
pub fn extract_ytcfg(html: &str) -> Option<serde_json::Value> {
    static RE_YTCFG: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"ytcfg\.set\s*\(\s*").expect("valid regex")
    });
    for m in RE_YTCFG.find_iter(html) {
        if let Some(json) = extract_json_object(html, m.end()) {
            return Some(json);
        }
    }
    None
}

fn extract_json_object(s: &str, start: usize) -> Option<serde_json::Value> {
    let bytes = s.as_bytes();
    if start >= bytes.len() || bytes[start] != b'{' {
        return None;
    }

    let mut depth = 0i32;
    let mut in_string = false;
    let mut escape = false;

    for (i, &b) in bytes.iter().enumerate().skip(start) {
        let c = b as char;
        if escape {
            escape = false;
            continue;
        }
        if c == '\\' && in_string {
            escape = true;
            continue;
        }
        if c == '"' {
            in_string = !in_string;
            continue;
        }
        if in_string {
            continue;
        }
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&s[start..=i]).ok();
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_video_id() {
        assert_eq!(
            extract_video_id("https://www.youtube.com/watch?v=dQw4w9WgXcQ").unwrap(),
            "dQw4w9WgXcQ"
        );
        assert_eq!(
            extract_video_id("https://youtu.be/dQw4w9WgXcQ").unwrap(),
            "dQw4w9WgXcQ"
        );
        assert_eq!(extract_video_id("dQw4w9WgXcQ").unwrap(), "dQw4w9WgXcQ");
        assert!(extract_video_id("https://example.com/not-yt").is_err());
    }
}
