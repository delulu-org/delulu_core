use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

fn parse_env_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = trimmed.split_once('=') {
                let k = key.trim().to_string();
                let mut v = value.trim().to_string();
                if (v.starts_with('"') && v.ends_with('"'))
                    || (v.starts_with('\'') && v.ends_with('\''))
                {
                    if v.len() >= 2 {
                        v = v[1..v.len() - 1].to_string();
                    }
                }
                map.insert(k, v);
            }
        }
    }
    map
}

fn main() {
    println!("cargo:rerun-if-env-changed=DELULU_OFFICIAL_PUBKEY");
    println!("cargo:rerun-if-env-changed=DELULU_SUPABASE_URL");
    println!("cargo:rerun-if-env-changed=DELULU_SUPABASE_ANON_KEY");
    println!("cargo:rerun-if-env-changed=SUPABASE_URL");
    println!("cargo:rerun-if-env-changed=SUPABASE_ANON_KEY");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let candidates = [
        manifest_dir.join(".env.local"),
        manifest_dir.join("../../.env.local"),
        manifest_dir.join("../../../.env.local"),
    ];

    let mut file_vars = HashMap::new();
    for candidate in &candidates {
        if candidate.is_file() {
            println!("cargo:rerun-if-changed={}", candidate.display());
            let vars = parse_env_file(candidate);
            for (k, v) in vars {
                file_vars.entry(k).or_insert(v);
            }
        }
    }

    let profile = std::env::var("PROFILE").unwrap_or_default();
    let is_release = profile == "release";

    // ── Official Public Verifying Key ──────────────────────────────────────────
    let key = if is_release {
        std::env::var("DELULU_OFFICIAL_PUBKEY")
            .unwrap_or_default()
            .trim()
            .to_string()
    } else {
        std::env::var("DELULU_OFFICIAL_PUBKEY")
            .ok()
            .or_else(|| file_vars.get("DELULU_OFFICIAL_PUBKEY").cloned())
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    if is_release && key.is_empty() {
        panic!(
            "DELULU_OFFICIAL_PUBKEY must be set in the build environment when compiling release builds of delulu_core!"
        );
    }

    if !key.is_empty() {
        println!("cargo:rustc-env=DELULU_PINNED_PUBKEY={}", key);
    } else {
        println!(
            "cargo:rustc-env=DELULU_PINNED_PUBKEY=0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    // ── Supabase Cloud Configuration (Compile-Time Injection) ───────────────────
    let supabase_url = std::env::var("DELULU_SUPABASE_URL")
        .or_else(|_| std::env::var("SUPABASE_URL"))
        .ok()
        .or_else(|| file_vars.get("DELULU_SUPABASE_URL").cloned())
        .or_else(|| file_vars.get("SUPABASE_URL").cloned());

    let supabase_anon_key = std::env::var("DELULU_SUPABASE_ANON_KEY")
        .or_else(|_| std::env::var("SUPABASE_ANON_KEY"))
        .ok()
        .or_else(|| file_vars.get("DELULU_SUPABASE_ANON_KEY").cloned())
        .or_else(|| file_vars.get("SUPABASE_ANON_KEY").cloned());

    if let Some(url) = supabase_url {
        let trimmed = url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=DELULU_COMPILED_SUPABASE_URL={}", trimmed);
        }
    }

    if let Some(anon_key) = supabase_anon_key {
        let trimmed = anon_key.trim();
        if !trimmed.is_empty() {
            println!(
                "cargo:rustc-env=DELULU_COMPILED_SUPABASE_ANON_KEY={}",
                trimmed
            );
        }
    }
}
