use anyhow::Result;
use wreq::header::{HeaderMap, HeaderValue};
use wreq_util::Emulation;

pub fn build_client() -> Result<wreq::Client> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "accept",
        HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        ),
    );
    headers.insert(
        "accept-encoding",
        HeaderValue::from_static("gzip, deflate, br"),
    );
    headers.insert(
        "accept-language",
        HeaderValue::from_static("en-US,en;q=0.9"),
    );

    let client = wreq::Client::builder()
        .emulation(Emulation::Safari26)
        .cookie_store(true)
        .redirect(wreq::redirect::Policy::default())
        .no_proxy()
        .default_headers(headers)
        .build()?;

    Ok(client)
}
