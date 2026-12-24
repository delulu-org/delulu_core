pub mod outbound;

// Re-exported only for names this crate (or its integration tests) actually
// reaches. The rest of `outbound` stays reachable as `net::outbound::…`, which
// keeps the client builders and the redirect/timeout sizing internal: they are
// implementation of the `safe_*` entry points, not knobs a host sets. A host
// configures this layer through `OutboundPolicy` on `Config`.
pub use outbound::{
    is_valid_media_url, safe_download_binary, safe_fetch_manifest, safe_fetch_playlist,
    safe_get_or_post, safe_stream_upstream, validate_url, OutboundPolicy, MAX_ADDON_BINARY_BYTES,
    MAX_META_BATCH_IDS, MAX_REQUEST_BODY_BYTES,
};
