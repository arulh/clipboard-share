//! Drives the real HTTPS server the way a phone would, with a fake clipboard behind it.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
};

use anyhow::Result;
use clipshare::{
    clipboard::Clipboard,
    notify::Event,
    server::{self, App, MAX_TEXT_BYTES},
    store::Store,
    tls::Certificates,
};
use reqwest::{Certificate, Client, RequestBuilder, Response, StatusCode, header};
use tokio::{
    net::TcpListener,
    sync::mpsc::{UnboundedReceiver, unbounded_channel},
};

const HOST: &str = "pc.local";

#[derive(Clone, Default)]
struct FakeClipboard(Arc<Mutex<Option<String>>>);

impl Clipboard for FakeClipboard {
    fn set(&self, text: String) -> Result<()> {
        *self.0.lock().unwrap() = Some(text);
        Ok(())
    }
}

struct Pc {
    dir: tempfile::TempDir,
    addr: SocketAddr,
    /// A second handle on the same files, like the one the command line uses.
    store: Store,
    clipboard: FakeClipboard,
    events: UnboundedReceiver<Event>,
    client: Client,
}

impl Pc {
    async fn start() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let certs = Certificates::open(dir.path()).unwrap();
        certs.refresh(Some(HOST), &[]).unwrap();
        let ca_der = certs.ca_der().unwrap().to_vec();
        let tls = Arc::new(RwLock::new(Arc::new(certs.server_config().unwrap())));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let clipboard = FakeClipboard::default();
        let (sender, events) = unbounded_channel();
        let app = App {
            store: Store::open(dir.path().into()).unwrap(),
            clipboard: Box::new(clipboard.clone()),
            events: sender,
            ca_der: ca_der.clone(),
        };
        tokio::spawn(server::serve(listener, tls, app));

        Self {
            store: Store::open(dir.path().into()).unwrap(),
            client: client(addr, HOST, &ca_der),
            dir,
            addr,
            clipboard,
            events,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://{HOST}:{}{path}", self.addr.port())
    }

    fn post(&self, path: &str) -> RequestBuilder {
        let origin = format!("https://{HOST}:{}", self.addr.port());
        self.client
            .post(self.url(path))
            .header(header::ORIGIN, origin)
    }

    async fn try_pair(&self, code: &str) -> Response {
        self.post("/api/pair")
            .header(header::CONTENT_TYPE, "application/json")
            .body(format!(r#"{{"code":"{code}","name":"Phone"}}"#))
            .send()
            .await
            .unwrap()
    }

    /// Pair a device and return its cookie.
    async fn pair(&self) -> String {
        let response = self.try_pair(&self.store.begin_pairing().unwrap()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        for attribute in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
            assert!(cookie.contains(attribute), "{cookie}");
        }
        cookie.split(';').next().unwrap().to_owned()
    }

    async fn send(&self, cookie: &str, text: impl Into<reqwest::Body>) -> StatusCode {
        self.post("/api/clipboard")
            .header(header::COOKIE, cookie)
            .body(text)
            .send()
            .await
            .unwrap()
            .status()
    }

    fn clipboard(&self) -> Option<String> {
        self.clipboard.0.lock().unwrap().clone()
    }
}

/// A client that trusts only the given CA, and reaches the server under the name `host`.
fn client(addr: SocketAddr, host: &str, ca_der: &[u8]) -> Client {
    Client::builder()
        .tls_certs_only([Certificate::from_der(ca_der).unwrap()])
        .resolve(host, addr)
        .build()
        .unwrap()
}

#[tokio::test]
async fn paired_device_can_send() {
    let mut pc = Pc::start().await;
    let cookie = pc.pair().await;
    let paired = Event::Paired {
        device: "Phone".into(),
    };
    assert_eq!(pc.events.recv().await, Some(paired));

    let text = "héllo\n  wörld 👋\n";
    assert_eq!(pc.send(&cookie, text).await, StatusCode::NO_CONTENT);
    assert_eq!(pc.clipboard().as_deref(), Some(text));
    let received = Event::Received {
        device: "Phone".into(),
        text: text.into(),
    };
    assert_eq!(pc.events.recv().await, Some(received));
    assert!(pc.store.devices().unwrap()[0].last_used.is_some());
}

#[tokio::test]
async fn unpaired_device_is_refused() {
    let mut pc = Pc::start().await;
    pc.pair().await;
    pc.events.recv().await;
    for cookie in ["", "x=y", "__Host-clipshare=", "__Host-clipshare=guess"] {
        assert_eq!(pc.send(cookie, "evil").await, StatusCode::UNAUTHORIZED);
    }
    let me = pc.client.get(pc.url("/api/me")).send().await.unwrap();
    assert_eq!(me.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(pc.clipboard(), None);
    assert!(pc.events.try_recv().is_err());
}

#[tokio::test]
async fn pairing_code_is_required_and_single_use() {
    let pc = Pc::start().await;
    assert_eq!(pc.try_pair("").await.status(), StatusCode::FORBIDDEN);
    let code = pc.store.begin_pairing().unwrap();
    assert_eq!(pc.try_pair("guess").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(pc.try_pair(&code).await.status(), StatusCode::OK);
    assert_eq!(pc.try_pair(&code).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(pc.store.devices().unwrap().len(), 1);
}

#[tokio::test]
async fn revoking_takes_effect_immediately() {
    let pc = Pc::start().await;
    let (lost, kept) = (pc.pair().await, pc.pair().await);
    let id = pc.store.devices().unwrap()[0].id.clone();
    pc.store.revoke(&id).unwrap();
    assert_eq!(pc.send(&lost, "evil").await, StatusCode::UNAUTHORIZED);
    assert_eq!(pc.send(&kept, "fine").await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn other_websites_cannot_use_a_paired_browser() {
    let pc = Pc::start().await;
    let cookie = pc.pair().await;
    let other_port = format!("https://{HOST}:1");
    for origin in [
        Some("https://evil.example"),
        Some(&other_port),
        Some("null"),
        None,
    ] {
        let mut request = pc
            .client
            .post(pc.url("/api/clipboard"))
            .header(header::COOKIE, &cookie)
            .body("evil");
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        let status = request.send().await.unwrap().status();
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    assert_eq!(pc.clipboard(), None);
}

#[tokio::test]
async fn bad_text_is_refused() {
    let pc = Pc::start().await;
    let cookie = pc.pair().await;
    assert_eq!(pc.send(&cookie, "").await, StatusCode::BAD_REQUEST);
    let not_utf8 = pc.send(&cookie, vec![0xff, 0xfe]).await;
    assert_eq!(not_utf8, StatusCode::BAD_REQUEST);
    let too_long = pc.send(&cookie, "x".repeat(MAX_TEXT_BYTES + 1)).await;
    assert_eq!(too_long, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(pc.clipboard(), None);

    let longest = pc.send(&cookie, "x".repeat(MAX_TEXT_BYTES)).await;
    assert_eq!(longest, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn plain_http_does_not_work() {
    let pc = Pc::start().await;
    let url = format!("http://{HOST}:{}/", pc.addr.port());
    assert!(pc.client.get(url).send().await.is_err());
}

#[tokio::test]
async fn impostors_and_real_websites_fail_verification() {
    let pc = Pc::start().await;

    // Someone else's clipshare, as an attacker intercepting the connection would have.
    let other = tempfile::tempdir().unwrap();
    let other_ca = Certificates::open(other.path()).unwrap().ca_der().unwrap();
    let phone = client(pc.addr, HOST, &other_ca);
    assert!(phone.get(pc.url("/")).send().await.is_err());

    // Even with the CA's key, a certificate for a public website isn't accepted.
    let certs = Certificates::open(pc.dir.path()).unwrap();
    certs.refresh(Some("example.com"), &[]).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls = Arc::new(RwLock::new(Arc::new(certs.server_config().unwrap())));
    let app = App {
        store: Store::open(pc.dir.path().into()).unwrap(),
        clipboard: Box::new(FakeClipboard::default()),
        events: unbounded_channel().0,
        ca_der: vec![],
    };
    tokio::spawn(server::serve(listener, tls, app));
    let phone = client(addr, "example.com", &certs.ca_der().unwrap());
    let error = phone
        .get(format!("https://example.com:{}/", addr.port()))
        .send()
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("NameConstraint"), "{error:?}");
}
