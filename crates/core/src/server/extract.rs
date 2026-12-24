//! Typed request extractors that speak the project's error envelope.
//!
//! `axum::Json`, `axum::extract::Path`, `axum::extract::Query` and
//! `axum::extract::ws::WebSocketUpgrade` reject **before** a handler runs, so
//! their rejections never reach an `AppError`-returning handler. Left alone, they
//! answer in axum's own shape: `text/plain`, `400`/`422`/`415`/`413`/`426`
//! depending on the failure. That is a second, undocumented wire contract.
//!
//! These wrappers reuse axum's extraction wholesale — the derives delegate to the
//! real extractor, so no parsing is reimplemented — and only translate the typed
//! rejection into [`AppError`]. Every failure therefore lands in
//! [`AppError::response_parts`](crate::error::AppError::response_parts) and comes
//! back as `{ ok: false, error: { code, message } }`, like every handler error.
//!
//! Except for the WebSocket upgrader (not a tuple struct, so its impl is
//! hand-written around axum's), handler signatures do not change: the wrappers
//! are one-field tuple structs, but they are *ours*, so the rejection type is
//! ours too.

use axum::{
    extract::rejection::{JsonRejection, PathRejection, QueryRejection},
    extract::ws::rejection::WebSocketUpgradeRejection,
    extract::{OptionalFromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::error::AppError;

/// `axum::Json` with the rejection mapped to [`AppError`].
///
/// Also the response half: handlers write `Json(value)` exactly as before.
#[derive(axum::extract::FromRequest)]
#[from_request(via(axum::Json), rejection(AppError))]
pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

/// `Option<Json<T>>` is a first-class extractor in axum ("optional body"), and
/// three handlers use it: the body may be absent on the wire. The derive above
/// only covers the mandatory form, so the optional form delegates here under the
/// same rejection mapping.
impl<S, T> OptionalFromRequest<S> for Json<T>
where
    S: Send + Sync,
    axum::Json<T>: OptionalFromRequest<S>,
    AppError: From<<axum::Json<T> as OptionalFromRequest<S>>::Rejection>,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Self::Rejection> {
        axum::Json::<T>::from_request(req, state)
            .await
            .map(|opt| opt.map(|axum::Json(inner)| Json(inner)))
            .map_err(AppError::from)
    }
}

/// `axum::extract::Path` with the rejection mapped to [`AppError`].
#[derive(axum::extract::FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(AppError))]
pub struct Path<T>(pub T);

/// `axum::extract::Query` with the rejection mapped to [`AppError`].
#[derive(axum::extract::FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(AppError))]
pub struct Query<T>(pub T);

/// `axum::extract::ws::WebSocketUpgrade` with the handshake rejection mapped to
/// [`AppError`].
///
/// A successful upgrade still yields axum's upgrader; only the wire shape of a
/// failed handshake changes. Without this, a plain `GET /api/v1/ws` (no
/// `Upgrade`, no `Connection: upgrade`) answered `text/plain` before the
/// handler's own authentication could run.
///
/// Hand-written rather than derived: axum's upgrader is not a tuple struct, so
/// `#[from_request(via(...))]` cannot construct it. The extraction itself is
/// still axum's.
pub struct WebSocketUpgrade(pub axum::extract::ws::WebSocketUpgrade);

impl<S> axum::extract::FromRequestParts<S> for WebSocketUpgrade
where
    S: Send + Sync,
    axum::extract::ws::WebSocketUpgrade: axum::extract::FromRequestParts<S>,
    AppError: From<
        <axum::extract::ws::WebSocketUpgrade as axum::extract::FromRequestParts<S>>::Rejection,
    >,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        axum::extract::ws::WebSocketUpgrade::from_request_parts(parts, state)
            .await
            .map(WebSocketUpgrade)
            .map_err(AppError::from)
    }
}

impl From<JsonRejection> for AppError {
    fn from(rej: JsonRejection) -> Self {
        match &rej {
            // Wrong or missing `Content-Type`: the body was never ours to parse.
            JsonRejection::MissingJsonContentType(_) => {
                AppError::UnsupportedMediaType(rej.body_text())
            }
            // A body over `DefaultBodyLimit`: retryable with a smaller payload,
            // so it keeps its own status rather than collapsing into a 400.
            JsonRejection::BytesRejection(inner)
                if inner.status() == StatusCode::PAYLOAD_TOO_LARGE =>
            {
                AppError::PayloadTooLarge(rej.body_text())
            }
            // Any other transport failure while reading the body is ours.
            JsonRejection::BytesRejection(_) => AppError::Internal(rej.body_text()),
            // Syntax *or* schema: either way the body never became the DTO. The
            // detail (which field, which line) is the caller's own payload, so it
            // is safe and useful to return.
            _ => AppError::InvalidBody(rej.body_text()),
        }
    }
}

impl From<PathRejection> for AppError {
    fn from(rej: PathRejection) -> Self {
        match &rej {
            // The route is missing a parameter it declared: our bug, not the
            // caller's.
            PathRejection::MissingPathParams(_) => AppError::Internal(rej.body_text()),
            _ => AppError::Validation(rej.body_text()),
        }
    }
}

impl From<QueryRejection> for AppError {
    fn from(rej: QueryRejection) -> Self {
        AppError::Validation(rej.body_text())
    }
}

impl From<WebSocketUpgradeRejection> for AppError {
    fn from(rej: WebSocketUpgradeRejection) -> Self {
        match &rej {
            WebSocketUpgradeRejection::MethodNotGet(_)
            | WebSocketUpgradeRejection::MethodNotConnect(_) => {
                AppError::MethodNotAllowed(rej.body_text())
            }
            // The connection cannot be upgraded at all (e.g. HTTP/1.0). That is a
            // protocol requirement, so it keeps its own status rather than
            // collapsing into a 400.
            WebSocketUpgradeRejection::ConnectionNotUpgradable(_) => {
                AppError::UpgradeRequired(rej.body_text())
            }
            // Malformed handshake headers: the request is invalid as sent.
            _ => AppError::Validation(rej.body_text()),
        }
    }
}
