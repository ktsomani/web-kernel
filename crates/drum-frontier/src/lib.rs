//! `drum-frontier`: building blocks for a crawl frontier.
//!
//! - [`url_norm`]: canonicalize raw URLs, derive politeness keys, and hash
//!   canonical URLs into stable 64-bit dedup keys.
//! - [`drum`]: IRLbot-style disk-backed URL-seen set with batched,
//!   RAM-bounded check+update.
//! - [`crawl`] (feature `crawl`): async, polite crawl pipeline built on both.
//! - [`inspect`] (feature `serve`): the Live Inspector HTTP API (SSE).
//! - [`census`] (feature `census`): one polite pass over a Tranco list,
//!   with [`politeness`] (DNS cache, per-IP limiter) and [`shingle`]
//!   (MinHash near-duplicate sketches).
//! - [`deep`] (feature `deep`): a resumable multi-hop crawl over
//!   [`frontier`], a disk-backed Mercator frontier with leases and
//!   per-domain budgets.
//! - [`net_guard`]: the SSRF address check shared by `serve` and `census`.

#[cfg(feature = "census")]
pub mod census;
#[cfg(feature = "crawl")]
pub mod crawl;
pub mod drum;
#[cfg(feature = "deep")]
pub mod deep;
#[cfg(feature = "deep")]
pub mod frontier;
#[cfg(feature = "deep")]
pub mod http;
#[cfg(feature = "deep")]
pub mod js_tier;
#[cfg(feature = "deep")]
pub mod sink;
#[cfg(feature = "deep")]
pub mod telemetry;
#[cfg(any(feature = "serve", feature = "deep"))]
mod tls;
#[cfg(feature = "serve")]
pub mod inspect;
pub mod net_guard;
#[cfg(feature = "census")]
pub mod politeness;
pub mod shingle;
pub mod url_norm;

pub use drum::{Drum, DrumConfig, DrumStats};
pub use url_norm::{normalize, resolve, NormError, NormalizedUrl, MAX_URL_BYTES};
