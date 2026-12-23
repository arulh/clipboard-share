//! The HTTPS server that phones talk to.

use std::{
    net::IpAddr,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use anyhow::Result;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::ServerConfig;
use serde::Deserialize;
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc::UnboundedSender},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    clipboard::Clipboard,
    net,
    notify::Event,
    store::{Device, Store},
};

pub const MAX_TEXT_BYTES: usize = 1024 * 1024;

const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Browsers reconnect without the user noticing, so there's no need to keep idle ones around.
const CONNECTION_LIFETIME: Duration = Duration::from_secs(60);

/// `__Host-` makes browsers insist that the cookie is Secure and bound to this exact host.
const COOKIE: &str = "__Host-clipshare";
/// 400 days is the longest that browsers allow. It's renewed whenever the page is opened.
const COOKIE_MAX_AGE_SECS: u32 = 400 * 24 * 60 * 60;

/// The certificate in use, which can be swapped while the server is running.
pub type SharedTls = Arc<RwLock<Arc<ServerConfig>>>;

pub struct App {
    pub store: Store,
    pub clipboard: Box<dyn Clipboard>,
    pub events: UnboundedSender<Event>,
    pub ca_der: Vec<u8>,
}

pub async fn serve(listener: TcpListener, tls: SharedTls, app: App) {
    let router = router(Arc::new(app));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("Couldn't accept a connection: {e}");
                // Most likely out of file descriptors, so give some time to recover.
                sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        if !is_allowed(peer.ip()) {
            // Dropped before TLS, so an outsider learns nothing about the service.
            eprintln!(
                "Refused a connection from outside the local network: {}",
                peer.ip()
            );
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let config = tls.read().unwrap_or_else(PoisonError::into_inner).clone();
        let router = router.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = timeout(CONNECTION_LIFETIME, handle(stream, config, router)).await;
        });
    }
}

fn is_allowed(peer: IpAddr) -> bool {
    let IpAddr::V4(peer) = peer else { return false };
    match net::lans() {
        Ok(lans) => net::is_local_peer(peer, &lans),
        Err(e) => {
            eprintln!("{e:#}");
            false
        }
    }
}

/// Errors here are routine (a phone rejecting the certificate, going to sleep…), so they
/// aren't logged.
async fn handle(stream: TcpStream, config: Arc<ServerConfig>, router: Router) -> Option<()> {
    let handshake = TlsAcceptor::from(config).accept(stream);
    let stream = timeout(HANDSHAKE_TIMEOUT, handshake).await.ok()?.ok()?;
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router))
        .await
        .ok()
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route(
            "/",
            get(async || asset("text/html; charset=utf-8", include_str!("web/index.html"))),
        )
        .route(
            "/app.js",
            get(async || asset("text/javascript", include_str!("web/app.js"))),
        )
        .route(
            "/style.css",
            get(async || asset("text/css", include_str!("web/style.css"))),
        )
        .route(
            "/icon.svg",
            get(async || asset("image/svg+xml", include_str!("web/icon.svg"))),
        )
        .route("/clipshare-ca.crt", get(ca_certificate))
        .route("/api/me", get(me))
        .route("/api/pair", post(pair))
        .route("/api/clipboard", post(set_clipboard))
        .layer(DefaultBodyLimit::max(MAX_TEXT_BYTES))
        .layer(middleware::from_fn(guard))
        .with_state(app)
}

fn asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, content_type)], body)
}

/// Applies to every request: refuse cross-site writes, and add security headers.
async fn guard(request: Request, next: Next) -> Response {
    let mut response = if request.method() == Method::POST && !is_same_origin(request.headers()) {
        ApiError::Forbidden.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// SameSite cookies ignore the port, so another web server on this PC would count as the same
/// site. Comparing the whole origin closes that gap.
fn is_same_origin(headers: &HeaderMap) -> bool {
    let get = |name| {
        headers
            .get(name)
            .and_then(|v: &HeaderValue| v.to_str().ok())
    };
    match (get(header::ORIGIN), get(header::HOST)) {
        (Some(origin), Some(host)) => origin.strip_prefix("https://") == Some(host),
        _ => false,
    }
}

enum ApiError {
    Unauthorized,
    Forbidden,
    BadCode,
    Empty,
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "This device isn't paired."),
            Self::Forbidden => (StatusCode::FORBIDDEN, "Cross-site request refused."),
            Self::BadCode => (
                StatusCode::FORBIDDEN,
                "That pairing code has expired or was already used.",
            ),
            Self::Empty => (StatusCode::BAD_REQUEST, "There's nothing to send."),
            Self::Internal(e) => {
                eprintln!("Request failed: {e:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong on the PC. Its log has the details.",
                )
            }
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

/// Run file or clipboard access off the async threads.
async fn blocking<T: Send + 'static>(
    app: &Arc<App>,
    work: impl FnOnce(&App) -> Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let app = app.clone();
    let result = tokio::task::spawn_blocking(move || work(&app)).await;
    Ok(result.map_err(anyhow::Error::from)??)
}

/// A request from a paired device. Handlers that take this can't run without a valid token,
/// and it's checked before any of the body is read.
struct Paired {
    device: Device,
    token: String,
}

impl FromRequestParts<Arc<App>> for Paired {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiError> {
        let token = cookie(&parts.headers).ok_or(ApiError::Unauthorized)?;
        let lookup = token.clone();
        let device = blocking(app, move |app| app.store.authenticate(&lookup))
            .await?
            .ok_or(ApiError::Unauthorized)?;
        Ok(Self { device, token })
    }
}

fn cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_owned())
}

fn set_cookie(token: &str) -> [(header::HeaderName, String); 1] {
    [(
        header::SET_COOKIE,
        format!(
            "{COOKIE}={token}; Max-Age={COOKIE_MAX_AGE_SECS}; Path=/; Secure; HttpOnly; SameSite=Strict"
        ),
    )]
}

async fn ca_certificate(State(app): State<Arc<App>>) -> impl IntoResponse {
    // This type is what makes phones offer to install it.
    let content_type = [(header::CONTENT_TYPE, "application/x-x509-ca-cert")];
    (content_type, app.ca_der.clone())
}

async fn me(Paired { device, token }: Paired) -> impl IntoResponse {
    (set_cookie(&token), Json(json!({ "name": device.name })))
}

#[derive(Deserialize)]
struct PairRequest {
    code: String,
    name: String,
}

async fn pair(
    State(app): State<Arc<App>>,
    Json(request): Json<PairRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let (device, token) = blocking(&app, move |app| {
        app.store.redeem(&request.code, &request.name)
    })
    .await?
    .ok_or(ApiError::BadCode)?;
    println!("Paired \"{}\" ({})", device.name, device.id);
    let name = device.name.clone();
    let _ = app.events.send(Event::Paired {
        device: device.name,
    });
    Ok((set_cookie(&token), Json(json!({ "name": name }))))
}

async fn set_clipboard(
    Paired { device, .. }: Paired,
    State(app): State<Arc<App>>,
    text: String,
) -> Result<StatusCode, ApiError> {
    if text.is_empty() {
        return Err(ApiError::Empty);
    }
    let event = Event::Received {
        device: device.name.clone(),
        text: text.clone(),
    };
    println!("Received {} bytes from \"{}\"", text.len(), device.name);
    blocking(&app, move |app| {
        app.clipboard.set(text)?;
        // The text has arrived, so failing to note the time shouldn't look like a failure.
        if let Err(e) = app.store.mark_used(&device.id) {
            eprintln!("{e:#}");
        }
        Ok(())
    })
    .await?;
    let _ = app.events.send(event);
    Ok(StatusCode::NO_CONTENT)
}
