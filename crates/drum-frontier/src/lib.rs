//! `drum-frontier`: building blocks for a crawl frontier.
//!
//! - [`url_norm`]: canonicalize raw URLs, derive politeness keys, and hash
//!   canonical URLs into stable 64-bit dedup keys.
//! - [`drum`]: IRLbot-style disk-backed URL-seen set with batched,
//!   RAM-bounded check+update.
//! - [`crawl`] (feature `crawl`): async, polite crawl pipeline built on both.
//! - [`inspect`] (feature `serve`): the Live Inspector HTTP API (SSE).

#[cfg(feature = "crawl")]
pub mod crawl;
pub mod drum;
#[cfg(feature = "serve")]
pub mod inspect;
pub mod url_norm;

pub use drum::{Drum, DrumConfig, DrumStats};
pub use url_norm::{normalize, resolve, NormError, NormalizedUrl, MAX_URL_BYTES};
