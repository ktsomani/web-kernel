//! A one-request HTTP/1.1 client pinned to an address the SSRF guard has
//! already checked. Unlike a general client it never resolves names,
//! never follows redirects and never pools connections, and it reports
//! each phase's time separately: TCP connect, TLS handshake, time to
//! first byte, total.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue, HOST};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{self, pki_types::ServerName, ClientConfig};
use tokio_rustls::TlsConnector;
use url::{Host, Url};

/// What to do when a body passes the cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverCap {
    /// Keep the first `cap` bytes (robots.txt: RFC 9309 §2.5).
    Truncate,
    /// Stop reading and fail (pages).
    Abort,
}

#[derive(Debug, Clone, Default)]
pub struct Timings {
    pub tcp_ms: u64,
    /// `None` for plain HTTP.
    pub tls_ms: Option<u64>,
    /// From sending the request to the response head.
    pub ttfb_ms: u64,
    /// Connect through the last body byte.
    pub total_ms: u64,
}

impl Timings {
    pub fn json(&self, dns_ms: u64) -> Value {
        json!({
            "dns_ms": dns_ms,
            "tcp_ms": self.tcp_ms,
            "tls_ms": self.tls_ms,
            "ttfb_ms": self.ttfb_ms,
            "total_ms": self.total_ms,
        })
    }
}

#[derive(Debug)]
pub struct Fetched {
    pub status: u16,
    /// Lower-case names, in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub timings: Timings,
}

impl Fetched {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub enum FetchError {
    Connect(String),
    Tls(String),
    Http(String),
    TooLarge { cap: usize },
}

impl FetchError {
    pub fn code(&self) -> &'static str {
        match self {
            FetchError::Connect(_) => "connect_failed",
            FetchError::Tls(_) => "tls_failed",
            FetchError::Http(_) => "http_failed",
            FetchError::TooLarge { .. } => "body_too_large",
        }
    }
    pub fn message(&self) -> String {
        match self {
            FetchError::Connect(e) => format!("Could not connect: {e}"),
            FetchError::Tls(e) => format!("TLS handshake failed: {e}"),
            FetchError::Http(e) => format!("HTTP exchange failed: {e}"),
            FetchError::TooLarge { cap } => {
                format!(
                    "The body passed the {} MiB cap, so reading stopped.",
                    cap / (1024 * 1024)
                )
            }
        }
    }
}

fn tls_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            // The same provider and verifier reqwest uses for the crawler.
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
                .map_err(|e| e.to_string())?;
            let mut cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .dangerous() // a custom verifier, not "no verification"
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(Arc::new(cfg))
        })
        .clone()
}

/// GET `url` from exactly `ip`, sending `headers` (plus `Host`).
pub async fn get(
    url: &Url,
    ip: IpAddr,
    headers: &[(String, String)],
    cap: usize,
    over: OverCap,
    connect_timeout: Duration,
) -> Result<Fetched, FetchError> {
    let port = url.port_or_known_default().unwrap_or(80);
    let t0 = Instant::now();
    let tcp = tokio::time::timeout(
        connect_timeout,
        TcpStream::connect(SocketAddr::new(ip, port)),
    )
    .await
    .map_err(|_| FetchError::Connect("timed out".into()))?
    .map_err(|e| FetchError::Connect(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    let tcp_ms = t0.elapsed().as_millis() as u64;

    let mut timings = Timings {
        tcp_ms,
        ..Timings::default()
    };
    if url.scheme() == "https" {
        let t = Instant::now();
        let name = match url.host() {
            Some(Host::Domain(d)) => {
                ServerName::try_from(d.to_owned()).map_err(|e| FetchError::Tls(e.to_string()))?
            }
            Some(Host::Ipv4(v4)) => ServerName::IpAddress(IpAddr::V4(v4).into()),
            Some(Host::Ipv6(v6)) => ServerName::IpAddress(IpAddr::V6(v6).into()),
            None => return Err(FetchError::Tls("no host".into())),
        };
        let cfg = tls_config().map_err(FetchError::Tls)?;
        let tls = tokio::time::timeout(connect_timeout, TlsConnector::from(cfg).connect(name, tcp))
            .await
            .map_err(|_| FetchError::Tls("timed out".into()))?
            .map_err(|e| FetchError::Tls(e.to_string()))?;
        timings.tls_ms = Some(t.elapsed().as_millis() as u64);
        exchange(tls, url, headers, cap, over, t0, timings).await
    } else {
        exchange(tcp, url, headers, cap, over, t0, timings).await
    }
}

async fn exchange<S>(
    stream: S,
    url: &Url,
    headers: &[(String, String)],
    cap: usize,
    over: OverCap,
    t0: Instant,
    mut timings: Timings,
) -> Result<Fetched, FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| FetchError::Http(e.to_string()))?;
    // Dropped with the sender at the end of this function.
    let conn = tokio::spawn(conn);

    let mut target = url.path().to_owned();
    if let Some(q) = url.query() {
        target.push('?');
        target.push_str(q);
    }
    let authority = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        _ => return Err(FetchError::Http("no host".into())),
    };
    let mut req = Request::get(target)
        .header(HOST, authority)
        .body(Empty::<Bytes>::new())
        .map_err(|e| FetchError::Http(e.to_string()))?;
    for (k, v) in headers {
        let (Ok(k), Ok(v)) = (
            HeaderName::try_from(k.as_str()),
            HeaderValue::try_from(v.as_str()),
        ) else {
            continue;
        };
        req.headers_mut().insert(k, v);
    }

    let sent = Instant::now();
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| FetchError::Http(e.to_string()))?;
    timings.ttfb_ms = sent.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();

    let mut body = Vec::new();
    let mut truncated = false;
    let mut incoming = resp.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|e| FetchError::Http(e.to_string()))?;
        let Some(chunk) = frame.data_ref() else {
            continue;
        };
        if body.len() + chunk.len() > cap {
            match over {
                OverCap::Abort => {
                    conn.abort();
                    return Err(FetchError::TooLarge { cap });
                }
                OverCap::Truncate => {
                    body.extend_from_slice(&chunk[..cap - body.len()]);
                    truncated = true;
                    break;
                }
            }
        }
        body.extend_from_slice(chunk);
    }
    conn.abort();
    timings.total_ms = t0.elapsed().as_millis() as u64;
    Ok(Fetched {
        status,
        headers,
        body,
        truncated,
        timings,
    })
}
