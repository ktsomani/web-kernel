//! Where [`DnsCache`](super::DnsCache) sends its questions.
//!
//! `doh` (default), `dot` and `udp` ask public resolvers from inside the
//! process with `hickory-resolver`: no OS resolver threads, real record
//! TTLs, and neither an ISP's rate limit nor its sinkholes. `system` asks
//! the operating system (getaddrinfo), which reports no TTLs.
//!
//! Each public resolver is its own hickory client, so this module decides
//! who is asked: queries rotate, a timeout or SERVFAIL moves on to the next
//! one, and an NXDOMAIN must be confirmed by a second one, because Quad9
//! gives that answer for names on its malware blocklist. Caching, retries
//! and the circuit breaker stay in `DnsCache`; hickory's own cache is off.
//!
//! Plain UDP can be intercepted on the way by the same ISP; DoH and DoT
//! cannot be altered without breaking TLS.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::Name;
use hickory_resolver::TokioResolver;

use super::{classify_dns_error, DnsFailure};

const CLOUDFLARE: (Ipv4Addr, &str) = (Ipv4Addr::new(1, 1, 1, 1), "cloudflare-dns.com");
const QUAD9: (Ipv4Addr, &str) = (Ipv4Addr::new(9, 9, 9, 9), "dns.quad9.net");
const GOOGLE: (Ipv4Addr, &str) = (Ipv4Addr::new(8, 8, 8, 8), "dns.google");

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsMode {
    /// DNS-over-HTTPS to Cloudflare and Quad9.
    #[default]
    Doh,
    /// DNS-over-TLS to Cloudflare and Quad9.
    Dot,
    /// Plain DNS to Cloudflare, Google and Quad9.
    Udp,
    /// getaddrinfo: whatever the machine is configured to use.
    System,
}

impl DnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsMode::Doh => "doh",
            DnsMode::Dot => "dot",
            DnsMode::Udp => "udp",
            DnsMode::System => "system",
        }
    }
}

impl std::str::FromStr for DnsMode {
    type Err = String;
    fn from_str(s: &str) -> Result<DnsMode, String> {
        match s.to_ascii_lowercase().as_str() {
            "doh" => Ok(DnsMode::Doh),
            "dot" => Ok(DnsMode::Dot),
            "udp" => Ok(DnsMode::Udp),
            "system" => Ok(DnsMode::System),
            _ => Err(format!("expected doh, dot, udp or system, got {s:?}")),
        }
    }
}

/// One upstream answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub result: Result<Vec<IpAddr>, DnsFailure>,
    /// How long the zone says it holds: the lowest record TTL, or the SOA's
    /// negative TTL. `None` from the system resolver, and for failures.
    pub ttl: Option<Duration>,
}

impl Reply {
    fn failed(e: DnsFailure) -> Reply {
        Reply {
            result: Err(e),
            ttl: None,
        }
    }
}

pub struct Upstream {
    /// Empty: ask the operating system.
    resolvers: Vec<TokioResolver>,
    next: AtomicUsize,
}

impl Upstream {
    pub fn system() -> Upstream {
        Upstream {
            resolvers: Vec::new(),
            next: AtomicUsize::new(0),
        }
    }

    /// `timeout` bounds one [`query`](Upstream::query) over all resolvers.
    pub fn new(mode: DnsMode, timeout: Duration) -> Result<Upstream, String> {
        let encrypted = [CLOUDFLARE, QUAD9];
        let servers: Vec<NameServerConfig> = match mode {
            DnsMode::System => return Ok(Upstream::system()),
            DnsMode::Doh => encrypted
                .iter()
                .map(|(ip, name)| NameServerConfig::https((*ip).into(), (*name).into(), None))
                .collect(),
            DnsMode::Dot => encrypted
                .iter()
                .map(|(ip, name)| NameServerConfig::tls((*ip).into(), (*name).into()))
                .collect(),
            DnsMode::Udp => [CLOUDFLARE, GOOGLE, QUAD9]
                .iter()
                .map(|(ip, _)| NameServerConfig::udp_and_tcp((*ip).into()))
                .collect(),
        };
        Upstream::with_servers(servers, timeout)
    }

    /// Plain DNS to these addresses (a local resolver, or a test server).
    pub fn udp(servers: &[SocketAddr], timeout: Duration) -> Result<Upstream, String> {
        let servers = servers
            .iter()
            .map(|a| {
                let mut connection = ConnectionConfig::udp();
                connection.port = a.port();
                NameServerConfig::new(a.ip(), true, vec![connection])
            })
            .collect();
        Upstream::with_servers(servers, timeout)
    }

    fn with_servers(servers: Vec<NameServerConfig>, timeout: Duration) -> Result<Upstream, String> {
        let per_try = timeout / servers.len().max(1) as u32;
        let resolvers = servers
            .into_iter()
            .map(|server| {
                let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
                let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
                let o: &mut ResolverOpts = builder.options_mut();
                o.timeout = per_try;
                o.attempts = 0;
                // IPv4 first: a home laptop often has no working IPv6 route.
                o.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
                o.cache_size = 0;
                o.use_hosts_file = ResolveHosts::Never;
                o.edns0 = true;
                builder.build().map_err(|e| format!("DNS client: {e}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Upstream {
            resolvers,
            next: AtomicUsize::new(0),
        })
    }

    /// Addresses of `host`, within about `timeout`. Public resolvers give
    /// IPv4 addresses, and IPv6 ones only for names that have no IPv4.
    pub async fn query(&self, host: &str, timeout: Duration) -> Reply {
        if self.resolvers.is_empty() {
            return match tokio::time::timeout(timeout, tokio::net::lookup_host((host, 0))).await {
                Err(_) => Reply::failed(DnsFailure::Timeout),
                Ok(Err(e)) => Reply::failed(classify_dns_error(&e)),
                Ok(Ok(addrs)) => Reply {
                    result: Ok(addrs.map(|a| a.ip()).collect()),
                    ttl: None,
                },
            };
        }
        // Fully qualified: never try the machine's search domains.
        let Ok(mut name) = Name::from_ascii(host) else {
            return Reply::failed(DnsFailure::Error("name cannot be encoded".into()));
        };
        name.set_fqdn(true);
        let n = self.resolvers.len();
        let first = self.next.fetch_add(1, Ordering::Relaxed);
        let mut last = Reply::failed(DnsFailure::Timeout);
        let mut missing: Option<Reply> = None;
        for i in 0..n {
            let resolver = &self.resolvers[first.wrapping_add(i) % n];
            let reply = match tokio::time::timeout(timeout / n as u32, ask(resolver, name.clone())).await {
                Ok(r) => r,
                Err(_) => Reply::failed(DnsFailure::Timeout),
            };
            match &reply.result {
                Ok(_) => return reply,
                Err(DnsFailure::NxDomain) if missing.is_some() => return reply,
                Err(DnsFailure::NxDomain) => missing = Some(reply),
                Err(_) => last = reply,
            }
        }
        // One resolver said NXDOMAIN and no other contradicted it.
        missing.unwrap_or(last)
    }
}

async fn ask(resolver: &TokioResolver, name: Name) -> Reply {
    match resolver.lookup_ip(name).await {
        Ok(found) => Reply {
            ttl: found.as_lookup().answers().iter().map(|r| Duration::from_secs(r.ttl.into())).min(),
            result: Ok(found.iter().collect()),
        },
        Err(NetError::Dns(DnsError::NoRecordsFound(none)))
            if matches!(none.response_code, ResponseCode::NXDomain | ResponseCode::NoError) =>
        {
            // NoError means the name exists without an address, which a
            // crawler cannot use either.
            Reply {
                result: Err(DnsFailure::NxDomain),
                ttl: none.negative_ttl.map(|s| Duration::from_secs(s.into())),
            }
        }
        Err(NetError::Timeout) => Reply::failed(DnsFailure::Timeout),
        Err(e) => Reply::failed(DnsFailure::Error(e.to_string())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What a test server answers for a name: response code, A records and
    /// their TTL (the SOA minimum for a negative answer).
    pub type Answer = (u8, Vec<Ipv4Addr>, u32);

    fn skip_name(m: &[u8], mut at: usize) -> usize {
        while m[at] != 0 {
            at += m[at] as usize + 1;
        }
        at + 1
    }

    fn reply(query: &[u8], (rcode, ips, ttl): &Answer) -> Vec<u8> {
        let qend = skip_name(query, 12) + 4;
        let is_a = query[qend - 4..qend - 2] == [0, 1];
        let mut r = query[..qend].to_vec();
        r[2] = 0x81;
        r[3] = 0x80 | rcode;
        let ttl = ttl.to_be_bytes();
        let answers = if is_a { ips.len() } else { 0 };
        let negative = answers == 0 && matches!(rcode, 0 | 3);
        r[6..12].copy_from_slice(&[0, answers as u8, 0, u8::from(negative), 0, 0]);
        for ip in &ips[..answers] {
            r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
            r.extend_from_slice(&ttl);
            r.extend_from_slice(&[0, 4]);
            r.extend_from_slice(&ip.octets());
        }
        if negative {
            // SOA at the root: two one-byte names and five 32-bit fields.
            r.extend_from_slice(&[0, 0, 6, 0, 1]);
            r.extend_from_slice(&ttl);
            r.extend_from_slice(&[0, 22, 0, 0]);
            r.extend_from_slice(&[0; 16]);
            r.extend_from_slice(&ttl);
        }
        r
    }

    /// The name asked for, in lower case.
    fn asked(query: &[u8]) -> String {
        let (mut at, mut labels) = (12, Vec::new());
        while query[at] != 0 {
            let n = query[at] as usize;
            labels.push(String::from_utf8_lossy(&query[at + 1..at + 1 + n]).to_lowercase());
            at += n + 1;
        }
        labels.join(".")
    }

    /// A loopback DNS server; `None` stays silent.
    pub async fn server(answer: impl Fn(&str) -> Option<Answer> + Send + 'static) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
                if let Some(a) = answer(&asked(&buf[..n])) {
                    let _ = sock.send_to(&reply(&buf[..n], &a), from).await;
                }
            }
        });
        addr
    }

    const IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const T: Duration = Duration::from_secs(3);

    #[tokio::test]
    async fn fails_over_confirms_nxdomain_and_reports_ttls() {
        // A blocklisting resolver, one that SERVFAILs, and an honest one.
        let (blocking, broken, good) = (
            server(|_| Some((3, vec![], 900))).await,
            server(|_| Some((2, vec![], 0))).await,
            server(|n| Some(if n == "real.test" { (0, vec![IP], 120) } else { (3, vec![], 900) })).await,
        );
        let up = Upstream::udp(&[blocking, broken, good], T).unwrap();
        for _ in 0..3 {
            // Whichever resolver the rotation starts with.
            let r = up.query("real.test", T).await;
            assert_eq!(r.result, Ok(vec![IP.into()]));
            assert_eq!(r.ttl, Some(Duration::from_secs(120)));
            let r = up.query("gone.test", T).await;
            assert_eq!(r.result, Err(DnsFailure::NxDomain));
            assert_eq!(r.ttl, Some(Duration::from_secs(900)), "from the SOA");
        }
    }

    #[tokio::test]
    async fn a_silent_resolver_costs_its_share_of_the_timeout() {
        let silent = server(|_| None).await;
        let good = server(|_| Some((0, vec![IP], 60))).await;
        let t = Duration::from_millis(800);
        let up = Upstream::udp(&[silent, good], t).unwrap();
        assert_eq!(up.query("real.test", t).await.result, Ok(vec![IP.into()]));
        let up = Upstream::udp(&[silent], t).unwrap();
        assert_eq!(up.query("real.test", t).await.result, Err(DnsFailure::Timeout));
        assert!(matches!(up.query(&"x".repeat(64), t).await.result, Err(DnsFailure::Error(_))));
    }

    #[tokio::test]
    async fn every_mode_parses_and_builds() {
        assert_eq!(DnsMode::default(), DnsMode::Doh);
        for mode in [DnsMode::Doh, DnsMode::Dot, DnsMode::Udp, DnsMode::System] {
            assert_eq!(mode.as_str().to_uppercase().parse(), Ok(mode));
            assert!(Upstream::new(mode, T).is_ok(), "{mode:?}");
        }
        assert!("doq".parse::<DnsMode>().is_err());
    }
}
