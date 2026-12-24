pub mod handlers;
pub mod headers;
pub mod rewriter;
pub mod session;
pub mod store;
pub mod tunnel;

pub use handlers::{stream_proxy_root_handler, stream_proxy_subpath_handler};
pub use headers::build_browser_headers;
pub use rewriter::{
    decode_b64, encode_b64, rewrite_hls_playlist, sign_segment_url, verify_and_decode_segment_url,
};
pub use session::{generate_proxy_token, StreamProxySession};
pub use store::StreamProxyStore;
pub use tunnel::tunnel_upstream;

/// High-performance local proxy engine.
#[derive(Default, Clone)]
pub struct LocalProxyEngine;
