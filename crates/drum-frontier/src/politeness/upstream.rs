//! Where [`DnsCache`](super::DnsCache) sends its questions: the operating
//! system's resolver (default), or public resolvers asked directly over
//! UDP or DNS-over-HTTPS. The direct modes exist because a home ISP's
//! resolver may rate-limit a census, or sinkhole names it blocks.
//!
//! The DNS codec is the minimum a stub needs: one question out; response
//! code and A/AAAA records back. Queries rotate over the resolvers, a
//! timeout or SERVFAIL moves on to the next one, and an NXDOMAIN must be
//! confirmed by a second resolver, because Quad9 (`9.9.9.9`) answers
//! NXDOMAIN for names on its malware blocklist.
//!
//! Plain UDP can be intercepted on the way by the same ISP; DoH cannot be
//! altered without breaking TLS.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::{classify_dns_error, DnsFailure};

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Resolvers asked in `udp` mode.
const UDP_RESOLVERS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
];
/// Resolvers asked in `doh` mode, by address so nothing needs resolving
/// first. Quad9 is missing because its DoH refuses HTTP/1.1 (505), the
/// only version this build speaks.
const DOH_RESOLVERS: [&str; 2] = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsMode {
    /// getaddrinfo: whatever the machine is configured to use.
    #[default]
    System,
    /// DNS-over-HTTPS to Cloudflare and Google.
    Doh,
    /// Plain DNS to Cloudflare, Google and Quad9.
    Udp,
}

impl DnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsMode::System => "system",
            DnsMode::Doh => "doh",
            DnsMode::Udp => "udp",
        }
    }
}

impl std::str::FromStr for DnsMode {
    type Err = String;
    fn from_str(s: &str) -> Result<DnsMode, String> {
        match s.to_ascii_lowercase().as_str() {
            "system" => Ok(DnsMode::System),
            "doh" => Ok(DnsMode::Doh),
            "udp" => Ok(DnsMode::Udp),
            _ => Err(format!("expected system, doh or udp, got {s:?}")),
        }
    }
}

enum Kind {
    System,
    Udp(Vec<SocketAddr>),
    Doh(reqwest::Client, Vec<String>),
}

pub struct Upstream {
    kind: Kind,
    next: AtomicUsize,
}

impl Upstream {
    pub fn system() -> Upstream {
        Upstream::of(Kind::System)
    }

    /// Plain DNS to these servers.
    pub fn udp(servers: Vec<SocketAddr>) -> Upstream {
        assert!(!servers.is_empty(), "at least one resolver");
        Upstream::of(Kind::Udp(servers))
    }

    pub fn new(mode: DnsMode) -> reqwest::Result<Upstream> {
        Ok(match mode {
            DnsMode::System => Upstream::system(),
            DnsMode::Udp => Upstream::udp(
                UDP_RESOLVERS
                    .iter()
                    .map(|ip| SocketAddr::from((*ip, 53)))
                    .collect(),
            ),
            DnsMode::Doh => {
                // Its own client: kept-alive connections to two hosts, and
                // never through the census's DNS cache.
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .pool_max_idle_per_host(super::MAX_CONCURRENT_LOOKUPS)
                    .build()?;
                let urls = DOH_RESOLVERS.iter().map(|u| u.to_string()).collect();
                Upstream::of(Kind::Doh(client, urls))
            }
        })
    }

    fn of(kind: Kind) -> Upstream {
        Upstream {
            kind,
            next: AtomicUsize::new(0),
        }
    }

    /// Addresses of `host`, within about `timeout`. The direct modes return
    /// IPv4 addresses, and IPv6 ones only for names that have no IPv4.
    pub async fn query(&self, host: &str, timeout: Duration) -> Result<Vec<IpAddr>, DnsFailure> {
        let servers = match &self.kind {
            Kind::System => {
                return match tokio::time::timeout(timeout, tokio::net::lookup_host((host, 0))).await {
                    Err(_) => Err(DnsFailure::Timeout),
                    Ok(Err(e)) => Err(classify_dns_error(&e)),
                    Ok(Ok(addrs)) => Ok(addrs.map(|a| a.ip()).collect()),
                }
            }
            Kind::Udp(s) => s.len(),
            Kind::Doh(_, u) => u.len(),
        };
        let first = self.next.fetch_add(1, Ordering::Relaxed);
        let per_try = timeout / servers as u32;
        let mut last = Err(DnsFailure::Timeout);
        let mut nxdomain = false;
        for i in 0..servers {
            let server = first.wrapping_add(i) % servers;
            let answer = match tokio::time::timeout(per_try, self.ask(server, host)).await {
                Ok(a) => a,
                Err(_) => Err(DnsFailure::Timeout),
            };
            match answer {
                Ok(ips) => return Ok(ips),
                Err(DnsFailure::NxDomain) if nxdomain => return Err(DnsFailure::NxDomain),
                Err(DnsFailure::NxDomain) => nxdomain = true,
                Err(e) => last = Err(e),
            }
        }
        // One resolver said NXDOMAIN and no other contradicted it.
        if nxdomain {
            return Err(DnsFailure::NxDomain);
        }
        last
    }

    async fn ask(&self, server: usize, host: &str) -> Result<Vec<IpAddr>, DnsFailure> {
        let v4 = self.exchange(server, host, TYPE_A).await?;
        if !v4.is_empty() {
            return Ok(v4);
        }
        // Empty here too means the name exists without an address, which
        // the caller reports like NXDOMAIN.
        self.exchange(server, host, TYPE_AAAA).await
    }

    async fn exchange(&self, server: usize, host: &str, qtype: u16) -> Result<Vec<IpAddr>, DnsFailure> {
        let io = |e: std::io::Error| DnsFailure::Error(e.to_string());
        match &self.kind {
            Kind::System => unreachable!("handled in query"),
            Kind::Udp(servers) => {
                let id = random_id();
                let q = encode_query(id, host, qtype)?;
                let to = servers[server];
                let any: IpAddr = if to.is_ipv4() {
                    Ipv4Addr::UNSPECIFIED.into()
                } else {
                    Ipv6Addr::UNSPECIFIED.into()
                };
                // A fresh socket per question: random port, random id.
                let sock = tokio::net::UdpSocket::bind((any, 0)).await.map_err(io)?;
                sock.connect(to).await.map_err(io)?;
                sock.send(&q).await.map_err(io)?;
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.recv(&mut buf).await.map_err(io)?;
                    // Anything that does not answer our question is ignored.
                    if let Some(r) = parse_response(id, host, qtype, &buf[..n]) {
                        return r;
                    }
                }
            }
            Kind::Doh(client, urls) => {
                let http = |e: reqwest::Error| DnsFailure::Error(format!("doh: {e}"));
                // RFC 8484 asks for id 0.
                let resp = client
                    .post(&urls[server])
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(encode_query(0, host, qtype)?)
                    .send()
                    .await
                    .map_err(http)?;
                if resp.status() != reqwest::StatusCode::OK {
                    return Err(DnsFailure::Error(format!("doh: HTTP {}", resp.status())));
                }
                let body = resp.bytes().await.map_err(http)?;
                parse_response(0, host, qtype, &body)
                    .unwrap_or_else(|| Err(DnsFailure::Error("doh: malformed answer".into())))
            }
        }
    }
}

fn random_id() -> u16 {
    RandomState::new().build_hasher().finish() as u16
}

/// One recursive question, with EDNS0 advertising 1,232-byte answers.
fn encode_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, DnsFailure> {
    let bad = || DnsFailure::Error("name cannot be encoded".into());
    if host.is_empty() || host.len() > 253 {
        return Err(bad());
    }
    let mut q = Vec::with_capacity(host.len() + 29);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]); // RD; 1 question, 1 additional
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(bad());
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]); // class IN
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]); // OPT, 1232 bytes
    Ok(q)
}

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// Offset just past the name at `at`. A compression pointer ends a name
/// and is never followed, so a pointer loop cannot hang the parser.
fn skip_name(m: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *m.get(at)? {
            0 => return Some(at + 1),
            n if n & 0xC0 == 0xC0 => return Some(at + 2),
            n if n & 0xC0 == 0 => at += 1 + n as usize,
            _ => return None,
        }
    }
}

/// `None` if `m` is not a well-formed answer to this very question.
fn parse_response(id: u16, host: &str, qtype: u16, m: &[u8]) -> Option<Result<Vec<IpAddr>, DnsFailure>> {
    let flags = u16_at(m, 2)?;
    if u16_at(m, 0)? != id || flags & 0x8000 == 0 || u16_at(m, 4)? != 1 {
        return None;
    }
    // The question is echoed uncompressed, perhaps in another case.
    let sent = encode_query(id, host, qtype).ok()?;
    let end = 12 + host.len() + 2 + 4;
    if !m.get(12..end)?.eq_ignore_ascii_case(&sent[12..end]) {
        return None;
    }
    match flags & 0x000F {
        0 => {}
        2 => return Some(Err(DnsFailure::Error("SERVFAIL".into()))),
        3 => return Some(Err(DnsFailure::NxDomain)),
        5 => return Some(Err(DnsFailure::Error("REFUSED".into()))),
        n => return Some(Err(DnsFailure::Error(format!("rcode {n}")))),
    }
    let truncated = flags & 0x0200 != 0;
    let mut ips = Vec::new();
    let mut at = end;
    for _ in 0..u16_at(m, 6)? {
        // The CNAME chain and the final records come in one answer; only
        // the addresses matter. A truncated answer may stop mid-record.
        let Some((rtype, data, next)) = record(m, at) else {
            if truncated {
                break;
            }
            return None;
        };
        match (rtype, data.len()) {
            (TYPE_A, 4) if qtype == TYPE_A => {
                ips.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]).into());
            }
            (TYPE_AAAA, 16) if qtype == TYPE_AAAA => {
                ips.push(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into());
            }
            _ => {}
        }
        at = next;
    }
    if truncated && ips.is_empty() {
        return Some(Err(DnsFailure::Error("truncated answer".into())));
    }
    Some(Ok(ips))
}

/// The record at `at`: type, data, offset of the next one.
fn record(m: &[u8], at: usize) -> Option<(u16, &[u8], usize)> {
    let at = skip_name(m, at)?;
    let len = u16_at(m, at + 8)? as usize;
    let next = at + 10 + len;
    Some((u16_at(m, at)?, m.get(at + 10..next)?, next))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// An answer to `query` with this rcode and these A records (behind a
    /// CNAME, as CDN-hosted names have).
    pub fn reply(query: &[u8], rcode: u8, ips: &[Ipv4Addr]) -> Vec<u8> {
        let qend = skip_name(query, 12).unwrap() + 4;
        let mut r = query[..qend].to_vec();
        r[2] = 0x81;
        r[3] = 0x80 | rcode;
        r[6..12].copy_from_slice(&[0, ips.len() as u8 + u8::from(!ips.is_empty()), 0, 0, 0, 0]);
        if !ips.is_empty() {
            r.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, b'x', 0xC0, 12]);
        }
        for ip in ips {
            r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip.octets());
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

    /// A loopback DNS server: `answer(name)` gives rcode and A records, or
    /// `None` to stay silent.
    pub async fn server(
        answer: impl Fn(&str) -> Option<(u8, Vec<Ipv4Addr>)> + Send + 'static,
    ) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
                if let Some((rcode, ips)) = answer(&asked(&buf[..n])) {
                    // A forged answer with the wrong id first: must be ignored.
                    let mut forged = reply(&buf[..n], 0, &[Ipv4Addr::new(6, 6, 6, 6)]);
                    forged[0] ^= 0xFF;
                    let _ = sock.send_to(&forged, from).await;
                    let _ = sock.send_to(&reply(&buf[..n], rcode, &ips), from).await;
                }
            }
        });
        addr
    }

    const IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    #[test]
    fn parses_answers_and_rejects_mismatches() {
        let q = encode_query(7, "www.example.com", TYPE_A).unwrap();
        let r = reply(&q, 0, &[IP]);
        let parse = |id, host, m: &[u8]| parse_response(id, host, TYPE_A, m);
        assert_eq!(parse(7, "www.example.com", &r), Some(Ok(vec![IP.into()])));
        assert_eq!(parse(8, "www.example.com", &r), None, "wrong id");
        assert_eq!(parse(7, "www.example.org", &r), None, "another question");
        assert_eq!(parse(7, "www.example.com", &q), None, "a query, not an answer");
        assert_eq!(parse(7, "www.example.com", &reply(&q, 3, &[])), Some(Err(DnsFailure::NxDomain)));
        assert!(matches!(
            parse(7, "www.example.com", &reply(&q, 2, &[])),
            Some(Err(DnsFailure::Error(_)))
        ));
        // Cut anywhere: rejected, never a panic.
        for cut in 0..r.len() {
            assert_eq!(parse(7, "www.example.com", &r[..cut]), None, "cut at {cut}");
        }
        // Truncated flag with no usable record: an error, not "no address".
        let mut tc = reply(&q, 0, &[]);
        tc[2] |= 0x02;
        assert!(matches!(parse(7, "www.example.com", &tc), Some(Err(DnsFailure::Error(_)))));

        assert!(encode_query(1, "a..b", TYPE_A).is_err());
        assert!(encode_query(1, &format!("{}.com", "x".repeat(64)), TYPE_A).is_err());
        assert_eq!("DoH".parse(), Ok(DnsMode::Doh));
        assert!("dot".parse::<DnsMode>().is_err());
    }

    #[tokio::test]
    async fn fails_over_and_confirms_nxdomain() {
        // A blocklisting resolver, one that SERVFAILs, and an honest one.
        let honest = |n: &str| Some(if n == "real.test" { (0, vec![IP]) } else { (3, vec![]) });
        let (blocking, broken, good) = (
            server(|_| Some((3, vec![]))).await,
            server(|_| Some((2, vec![]))).await,
            server(honest).await,
        );
        let t = Duration::from_secs(3);
        let up = Upstream::udp(vec![blocking, broken, good]);
        for _ in 0..3 {
            // Whichever resolver the rotation starts with.
            assert_eq!(up.query("real.test", t).await, Ok(vec![IP.into()]));
            assert_eq!(up.query("gone.test", t).await, Err(DnsFailure::NxDomain));
        }
        // A silent resolver costs its share of the timeout, not the answer.
        let silent = server(|_| None).await;
        let up = Upstream::udp(vec![silent, good]);
        assert_eq!(
            up.query("real.test", Duration::from_millis(600)).await,
            Ok(vec![IP.into()])
        );
    }
}
