//! The deep crawler's HTTP client: HTTP/1.1 over `hyper`'s pooled client,
//! with a connector of our own. That connector resolves names only through
//! [`DnsCache`] (so every address passes the SSRF guard), times the TCP and
//! TLS steps apart, and counts the sockets that are open.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Uri};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::client::legacy::Client as Pool;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::politeness::DnsCache;
use crate::tls::tls_config;

/// Time spent on one request, without waits for politeness.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Timing {
    /// Name lookup; about zero when cached.
    pub dns: Duration,
    /// The answer came from the cache.
    pub dns_cached: bool,
    /// TLS handshake; `None` for plain HTTP and reused connections.
    pub tls: Option<Duration>,
    /// Request sent to response head.
    pub ttfb: Duration,
    /// Lookup, connect, request and body.
    pub total: Duration,
}

/// Open sockets, and the most there were at once; shared by everything
/// that opens one.
#[derive(Debug, Clone, Default)]
pub struct Sockets(Arc<(AtomicUsize, AtomicUsize)>);

impl Sockets {
    pub fn open(&self) -> usize {
        self.0 .0.load(Ordering::Relaxed)
    }

    pub fn peak(&self) -> usize {
        self.0 .1.load(Ordering::Relaxed)
    }

    /// Count one socket until the guard is dropped.
    pub fn guard(&self) -> SocketGuard {
        let n = self.0 .0.fetch_add(1, Ordering::Relaxed) + 1;
        self.0 .1.fetch_max(n, Ordering::Relaxed);
        SocketGuard(self.clone())
    }
}

#[derive(Debug)]
pub struct SocketGuard(Sockets);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.0 .0 .0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct ConnectError {
    kind: &'static str,
    message: String,
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ConnectError {}

fn io_kind(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => "reset",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => "unreachable",
        // Our own machine is out of ports or buffers.
        io::ErrorKind::AddrInUse => "local_socket",
        _ if e.raw_os_error() == Some(10055) => "local_socket",
        _ => "connect",
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

struct Socket {
    io: Box<dyn Stream>,
    times: ConnectTimes,
    _open: SocketGuard,
}

/// How long opening a connection took. Every response on the connection
/// carries a copy; only the first may claim it.
#[derive(Debug, Clone)]
struct ConnectTimes {
    total: Duration,
    tls: Option<Duration>,
    peer: Option<IpAddr>,
    claimed: Arc<AtomicBool>,
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// `TokioIo` around it gives hyper its own I/O traits.
struct Conn(TokioIo<Socket>);

impl hyper::rt::Read for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Connection for Conn {
    fn connected(&self) -> Connected {
        Connected::new().extra(self.0.inner().times.clone())
    }
}

#[derive(Clone)]
struct Connector {
    dns: Arc<DnsCache>,
    tls: Arc<ClientConfig>,
    sockets: Sockets,
    dial: Dial,
    timeout: Duration,
}

impl Connector {
    async fn connect(self, uri: Uri) -> Result<Conn, ConnectError> {
        let err = |kind, message: String| ConnectError { kind, message };
        let https = uri.scheme_str() == Some("https");
        let host = uri.host().unwrap_or("").trim_matches(['[', ']']).to_owned();
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        // Answered from the cache: the caller has just looked it up.
        let ips = self
            .dns
            .lookup(&host)
            .await
            .map_err(|e| err(e.label(), e.to_string()))?;
        let start = Instant::now();
        let tcp = self
            .dial
            .connect(&ips, port, self.timeout)
            .await
            .map_err(|e| err(io_kind(&e), e.to_string()))?;
        let _ = tcp.set_nodelay(true);
        let open = self.sockets.guard();
        let peer = tcp.peer_addr().ok().map(|a| a.ip());
        let (io, tls): (Box<dyn Stream>, _) = if https {
            let t = Instant::now();
            let name = ServerName::try_from(host).map_err(|e| err("tls", e.to_string()))?;
            let stream = tokio::time::timeout(
                self.timeout,
                TlsConnector::from(self.tls).connect(name, tcp),
            )
            .await
            .map_err(|_| err("timeout", "TLS handshake".into()))?
            .map_err(|e| err("tls", e.to_string()))?;
            (Box::new(stream), Some(t.elapsed()))
        } else {
            (Box::new(tcp), None)
        };
        Ok(Conn(TokioIo::new(Socket {
            io,
            times: ConnectTimes {
                total: start.elapsed(),
                tls,
                peer,
                claimed: Arc::default(),
            },
            _open: open,
        })))
    }
}

/// Where connections really go.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dial {
    /// Test farm: every address stands for this one, a loopback address.
    pub farm: Option<SocketAddr>,
}

impl Dial {
    pub fn address(&self, ip: IpAddr, port: u16) -> SocketAddr {
        self.farm.unwrap_or(SocketAddr::new(ip, port))
    }

    /// Connect to the first of (at most two) addresses that answers.
    pub(crate) async fn connect(
        &self,
        ips: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        let mut last = io::Error::from(io::ErrorKind::HostUnreachable);
        for ip in ips.iter().take(2) {
            let to = TcpStream::connect(self.address(*ip, port));
            match tokio::time::timeout(timeout, to).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => last = e,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(last)
    }
}

impl tower_service::Service<Uri> for Connector {
    type Response = Conn;
    type Error = ConnectError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, ConnectError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), ConnectError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(self.clone().connect(uri))
    }
}

pub struct HttpClient {
    pool: Pool<Connector, Empty<Bytes>>,
    timeout: Duration,
}

/// A response whose body has not been read.
pub struct Response {
    pub status: u16,
    /// Lower-case names, in arrival order.
    pub headers: Vec<(String, String)>,
    /// `tls` and `ttfb` only.
    pub timing: Timing,
    /// The address that answered.
    pub peer: Option<IpAddr>,
    body: Incoming,
    deadline: Instant,
}

impl Response {
    /// The next piece of the body as sent (still compressed, if it was).
    /// `None` at its end, or where the connection broke. An error when the
    /// request's time is up.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, &'static str> {
        loop {
            let frame = tokio::time::timeout_at(self.deadline.into(), self.body.frame()).await;
            match frame {
                Ok(Some(Ok(f))) => {
                    if let Ok(data) = f.into_data() {
                        return Ok(Some(data));
                    }
                }
                Ok(_) => return Ok(None),
                Err(_) => return Err("timeout"),
            }
        }
    }
}

impl HttpClient {
    /// `timeout` covers a whole request, from connect to the last byte.
    pub fn new(
        dns: Arc<DnsCache>,
        sockets: Sockets,
        dial: Dial,
        timeout: Duration,
    ) -> io::Result<HttpClient> {
        let connector = Connector {
            dns,
            tls: tls_config().map_err(io::Error::other)?,
            sockets,
            dial,
            timeout: Duration::from_secs(5).min(timeout),
        };
        // One request at a time per host, a second or more apart: keep the
        // connection for the next one, but not for long. With a thousand
        // hosts taking turns, most come back much later than that, and 10 s
        // held ten idle sockets for every busy one.
        let pool = Pool::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(3))
            .pool_max_idle_per_host(1)
            .pool_timer(TokioTimer::new())
            .build(connector);
        Ok(HttpClient { pool, timeout })
    }

    /// Send a `GET`. Redirects come back as responses.
    pub async fn get(
        &self,
        url: &Url,
        headers: &[(String, String)],
    ) -> Result<Response, &'static str> {
        let mut req = Request::get(url.as_str());
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let req = req.body(Empty::new()).map_err(|_| "error")?;
        let start = Instant::now();
        let deadline = start + self.timeout;
        let resp = tokio::time::timeout_at(deadline.into(), self.pool.request(req))
            .await
            .map_err(|_| "timeout")?
            .map_err(|e| error_label(&e))?;
        let mut waited = start.elapsed();
        let mut timing = Timing::default();
        let mut peer = None;
        if let Some(c) = resp.extensions().get::<ConnectTimes>() {
            peer = c.peer;
            if !c.claimed.swap(true, Ordering::Relaxed) {
                waited = waited.saturating_sub(c.total);
                timing.tls = c.tls;
            }
        }
        timing.ttfb = waited;
        Ok(Response {
            status: resp.status().as_u16(),
            headers: resp
                .headers()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_owned(),
                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    )
                })
                .collect(),
            timing,
            peer,
            body: resp.into_body(),
            deadline,
        })
    }
}

/// A short name for what went wrong, as in the census.
fn error_label(e: &(dyn std::error::Error + 'static)) -> &'static str {
    let mut cause = Some(e);
    while let Some(c) = cause {
        if let Some(c) = c.downcast_ref::<ConnectError>() {
            return c.kind;
        }
        if let Some(c) = c.downcast_ref::<io::Error>() {
            return io_kind(c);
        }
        if let Some(c) = c.downcast_ref::<hyper::Error>() {
            if c.is_incomplete_message() || c.is_closed() || c.is_canceled() {
                return "reset";
            }
        }
        cause = c.source();
    }
    "error"
}
