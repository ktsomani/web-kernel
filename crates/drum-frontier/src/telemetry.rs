//! What a running crawl reports: latency percentiles from streaming HDR
//! histograms, and counts and gauges gathered into one [`Snapshot`], printed
//! every few seconds and at the end.

use std::fmt;
use std::time::Duration;

use hdrhistogram::Histogram;

use crate::http::Timing;

/// Longest time a histogram tells apart; longer ones count as this.
const MAX_US: u64 = 120_000_000;

/// A duration histogram in microseconds, exact to three digits and of a
/// fixed size however many values it holds.
#[derive(Debug, Clone)]
pub struct Latency(Histogram<u64>);

impl Default for Latency {
    fn default() -> Latency {
        Latency(Histogram::new_with_bounds(1, MAX_US, 3).expect("valid bounds"))
    }
}

/// Percentiles in milliseconds; zeros when nothing was recorded.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Percentiles {
    pub count: u64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

impl Latency {
    pub fn record(&mut self, d: Duration) {
        self.0
            .saturating_record((d.as_micros() as u64).clamp(1, MAX_US));
    }

    pub fn percentiles(&self) -> Percentiles {
        if self.0.is_empty() {
            return Percentiles::default();
        }
        let ms = |q| self.0.value_at_quantile(q) as f64 / 1_000.0;
        Percentiles {
            count: self.0.len(),
            p50: ms(0.50),
            p95: ms(0.95),
            p99: ms(0.99),
        }
    }
}

/// Histograms over every request, robots.txt and sitemaps included.
#[derive(Debug, Clone, Default)]
pub struct Latencies {
    /// Lookups that left the cache: the time a resolver took to answer...
    pub dns: Latency,
    /// ...and the wait for a lookup slot before it was asked.
    pub dns_wait: Latency,
    /// Full handshakes; reused connections have none.
    pub tls: Latency,
    pub ttfb: Latency,
    pub total: Latency,
    /// Pages rendered in Chromium.
    pub render: Latency,
}

impl Latencies {
    pub fn record(&mut self, t: &Timing) {
        if !t.dns_cached {
            self.dns.record(t.dns);
            self.dns_wait.record(t.dns_wait);
        }
        if let Some(tls) = t.tls {
            self.tls.record(tls);
        }
        self.ttfb.record(t.ttfb);
        self.total.record(t.total);
    }
}

/// The state of a crawl at one moment.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Snapshot {
    pub elapsed: Duration,
    pub page_requests: u64,
    pub ok_html: u64,
    pub errors: u64,
    /// Pages read over plain HTTP, and those rendered in Chromium.
    pub tier1_pages: u64,
    pub tier2_pages: u64,
    /// Rendered pages that gave real text.
    pub js_rescued: u64,
    pub js_failed: u64,
    /// JavaScript shells left alone: over the domain's budget.
    pub js_over_budget: u64,
    pub conditional_requests: u64,
    pub unchanged_304: u64,
    /// URLs waiting on disk, and those in per-host queues in memory.
    pub front_queue: u64,
    pub back_queue: u64,
    pub active_hosts: u64,
    pub budget_rejected: u64,
    pub trap_rejected: u64,
    pub running: u64,
    /// Records the writer has not yet made durable.
    pub unwritten: u64,
    pub sockets: u64,
    pub rss_bytes: Option<u64>,
    pub dns: Percentiles,
    pub dns_wait: Percentiles,
    /// Lookups the cache answered, those it did not, and of the latter the
    /// ones for a name whose record had expired.
    pub dns_hits: u64,
    pub dns_misses: u64,
    pub dns_expired: u64,
    pub tls: Percentiles,
    pub ttfb: Percentiles,
    pub total: Percentiles,
    pub render: Percentiles,
}

/// `part` of `whole` in percent; zero of nothing is zero.
fn share(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        100.0 * part as f64 / whole as f64
    }
}

impl Snapshot {
    /// Of the pages rendered, how many gave real text, in percent.
    pub fn js_rescue_rate(&self) -> f64 {
        share(self.js_rescued, self.tier2_pages + self.js_failed)
    }

    /// Of the conditional requests, how many were answered `304`, in percent.
    pub fn hit_rate_304(&self) -> f64 {
        share(self.unchanged_304, self.conditional_requests)
    }
}

impl fmt::Display for Percentiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.count == 0 {
            return write!(f, "-");
        }
        write!(f, "{:.0}/{:.0}/{:.0}", self.p50, self.p95, self.p99)
    }
}

impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.elapsed.as_secs_f64();
        let rss = self
            .rss_bytes
            .map_or("?".to_owned(), |b| (b >> 20).to_string());
        writeln!(
            f,
            "[{secs:.0}s] {} pages {:.1}/s | ok {} err {} | http {} cdp {} rescued {} ({:.0}%) | 304 {} ({:.0}%)",
            self.page_requests,
            self.page_requests as f64 / secs.max(0.001),
            self.ok_html,
            self.errors,
            self.tier1_pages,
            self.tier2_pages,
            self.js_rescued,
            self.js_rescue_rate(),
            self.unchanged_304,
            self.hit_rate_304(),
        )?;
        writeln!(
            f,
            "   queues: front {} back {} on {} hosts | rejected: budget {} traps {} | running {} unwritten {} sockets {} rss {rss} MB",
            self.front_queue,
            self.back_queue,
            self.active_hosts,
            self.budget_rejected,
            self.trap_rejected,
            self.running,
            self.unwritten,
            self.sockets,
        )?;
        write!(
            f,
            "   p50/p95/p99 ms: dns miss {} | tls {} | ttfb {} | total {} | render {}",
            self.dns, self.tls, self.ttfb, self.total, self.render
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_match_the_exact_ones() {
        // A long-tailed set: exact percentiles by sorting.
        let mut us: Vec<u64> = (0..100_000u64)
            .map(|i| {
                let h = xxhash_rust::xxh3::xxh3_64(&i.to_le_bytes());
                let u = (h % 1_000_000) as f64 / 1_000_000.0;
                (1_000.0 * (-(1.0 - u).ln() * 2.0).exp()).min(1e8) as u64
            })
            .collect();
        let mut hist = Latency::default();
        us.iter()
            .for_each(|u| hist.record(Duration::from_micros(*u)));
        us.sort_unstable();
        let p = hist.percentiles();
        assert_eq!(p.count, 100_000);
        for (q, got) in [(0.50, p.p50), (0.95, p.p95), (0.99, p.p99)] {
            let exact = us[(q * us.len() as f64).ceil() as usize - 1] as f64 / 1_000.0;
            assert!(
                (got - exact).abs() <= exact * 0.002,
                "p{q}: {got} vs {exact}"
            );
        }
    }

    #[test]
    fn simple_percentiles_and_extremes() {
        assert_eq!(Latency::default().percentiles(), Percentiles::default());
        let mut l = Latency::default();
        for ms in 1..=100 {
            l.record(Duration::from_millis(ms));
        }
        let p = l.percentiles();
        assert!(
            (p.p50 - 50.0).abs() < 0.1 && (p.p95 - 95.0).abs() < 0.1 && (p.p99 - 99.0).abs() < 0.1,
            "{p:?}"
        );
        // Out of range on both sides: counted, not lost.
        l.record(Duration::ZERO);
        l.record(Duration::from_secs(3_600));
        assert_eq!(l.percentiles().count, 102);
    }

    #[test]
    fn cached_lookups_and_reused_connections_do_not_flatter_the_numbers() {
        let mut l = Latencies::default();
        let ms = Duration::from_millis;
        let mut t = Timing {
            dns: ms(30),
            dns_wait: ms(1),
            dns_cached: false,
            tls: Some(ms(40)),
            ttfb: ms(100),
            total: ms(200),
        };
        l.record(&t);
        (t.dns, t.dns_cached, t.tls) = (Duration::ZERO, true, None);
        l.record(&t);
        let counts = [&l.dns, &l.tls, &l.ttfb, &l.total].map(|h| h.percentiles().count);
        assert_eq!(counts, [1, 1, 2, 2]);
    }

    #[test]
    fn rates_and_text() {
        let s = Snapshot {
            tier2_pages: 3,
            js_failed: 1,
            js_rescued: 2,
            conditional_requests: 8,
            unchanged_304: 6,
            ..Snapshot::default()
        };
        assert_eq!((s.js_rescue_rate(), s.hit_rate_304()), (50.0, 75.0));
        assert_eq!(Snapshot::default().js_rescue_rate(), 0.0);
        let text = s.to_string();
        for part in [
            "rescued 2 (50%)",
            "304 6 (75%)",
            "front 0 back 0",
            "dns miss -",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }
}
