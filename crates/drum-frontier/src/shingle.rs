//! Broder-style near-duplicate fingerprints for whole pages (AltaVista
//! "resemblance", Broder 1997): normalize the text, cut it into overlapping
//! w-word shingles, and keep the minimum of 16 independent hashes over the
//! shingle set. Two pages' sketches agree in position `i` with probability
//! equal to the Jaccard similarity of their shingle sets, so the share of
//! equal positions estimates resemblance from 64 bytes per page.
//!
//! [`lsh_clusters`] then finds near-duplicate groups without comparing all
//! pairs: the 16 hashes are cut into 8 bands of 2, pages that agree on a
//! whole band land in the same bucket, and each candidate is verified on
//! the full sketch before a union-find merge.
//!
//! Normalization drops every token that holds a digit, so dates, prices,
//! counters and ids do not make two copies of one template look different;
//! it keeps letters only, so punctuation never forms shingles.

use std::borrow::Cow;
use std::collections::HashMap;

use xxhash_rust::xxh3::{xxh3_128, xxh3_64};

/// Hashes per sketch.
pub const SKETCH_LEN: usize = 16;
/// LSH bands, and hashes per band (`BANDS * ROWS == SKETCH_LEN`).
pub const BANDS: usize = 8;
pub const ROWS: usize = 2;
/// Words per shingle on normal pages, and on short ones.
pub const SHINGLE_WORDS: usize = 5;
pub const SHORT_SHINGLE_WORDS: usize = 3;
/// Pages with fewer words than this use [`SHORT_SHINGLE_WORDS`].
pub const SHORT_PAGE_WORDS: usize = 15;
/// Pages whose visible text has fewer words fall back to the raw HTML.
pub const MIN_TEXT_WORDS: usize = 10;

/// A 16 x u32 MinHash sketch.
pub type Sketch = [u32; SKETCH_LEN];

/// Fingerprint of one page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// xxh3-128 of the normalized text, 32 hex digits.
    pub content_hash: String,
    pub sketch: Sketch,
    /// Words in the normalized text.
    pub token_count: usize,
    /// Whether the HTML fallback was used (too little visible text).
    pub from_html: bool,
}

/// Lower-case words of letters, one space between them. A token holding
/// any digit is dropped whole, so dates, times, prices, counters, session
/// ids and hex ray ids (`8f1a2b`) never make two copies of one template
/// look different. Everything that is not a letter or digit separates.
pub fn normalize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    let mut has_digit = false;
    let flush = |word: &mut String, has_digit: &mut bool, out: &mut String| {
        if !word.is_empty() && !*has_digit {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
        word.clear();
        *has_digit = false;
    };
    for c in text.chars() {
        if c.is_alphabetic() {
            word.extend(c.to_lowercase());
        } else if c.is_numeric() {
            has_digit = true;
        } else {
            flush(&mut word, &mut has_digit, &mut out);
        }
    }
    flush(&mut word, &mut has_digit, &mut out);
    out
}

/// Text outside `<...>` tags, scripts and styles included: the fallback
/// for pages with almost no visible text (WAF interstitials, JS shells),
/// so one challenge template still produces one fingerprint everywhere.
pub fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// Fingerprint a page from its extracted visible text, falling back to the
/// tag-stripped `html` when the text has under [`MIN_TEXT_WORDS`] words.
/// `None` if neither has a single word.
pub fn fingerprint_page(visible_text: &str, html: &str) -> Option<Fingerprint> {
    fingerprint_with(visible_text, || Cow::Owned(strip_tags(html)))
}

/// [`fingerprint_page`] for a body whose tags are already stripped.
pub fn fingerprint_stripped(visible_text: &str, stripped: &str) -> Option<Fingerprint> {
    fingerprint_with(visible_text, || Cow::Borrowed(stripped))
}

fn fingerprint_with<'a>(visible_text: &str, stripped: impl FnOnce() -> Cow<'a, str>) -> Option<Fingerprint> {
    let norm = normalize_text(visible_text);
    if norm.split(' ').filter(|w| !w.is_empty()).count() >= MIN_TEXT_WORDS {
        return fingerprint_normalized(&norm, false);
    }
    let fallback = normalize_text(&stripped());
    if fallback.is_empty() {
        return fingerprint_normalized(&norm, false);
    }
    fingerprint_normalized(&fallback, true)
}

/// Fingerprint already-normalized text.
pub fn fingerprint_normalized(norm: &str, from_html: bool) -> Option<Fingerprint> {
    let words: Vec<&str> = norm.split(' ').filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return None;
    }
    let w = if words.len() < SHORT_PAGE_WORDS {
        SHORT_SHINGLE_WORDS
    } else {
        SHINGLE_WORDS
    }
    .min(words.len());

    let mut sketch = [u32::MAX; SKETCH_LEN];
    let mut buf = String::with_capacity(64);
    for window in words.windows(w) {
        buf.clear();
        for (i, word) in window.iter().enumerate() {
            if i > 0 {
                buf.push(' ');
            }
            buf.push_str(word);
        }
        let base = xxh3_64(buf.as_bytes());
        for (i, slot) in sketch.iter_mut().enumerate() {
            let h = permute(base, i);
            if h < *slot {
                *slot = h;
            }
        }
    }
    Some(Fingerprint {
        content_hash: format!("{:032x}", xxh3_128(norm.as_bytes())),
        sketch,
        token_count: words.len(),
        from_html,
    })
}

/// The `i`-th of 16 deterministic hash functions, derived from one base
/// hash: a SplitMix64 finalizer over the base XOR a per-function constant.
fn permute(base: u64, i: usize) -> u32 {
    const SEEDS: [u64; SKETCH_LEN] = [
        0x9E37_79B9_7F4A_7C15,
        0xBF58_476D_1CE4_E5B9,
        0x94D0_49BB_1331_11EB,
        0xD6E8_FEB8_6659_FD93,
        0xA076_1D64_78BD_642F,
        0xE703_7ED1_A0B4_28DB,
        0x8EBC_6AF0_9C88_C6E3,
        0x5899_65CC_7537_4CC3,
        0x1D8E_4E27_C47D_124F,
        0xC2B2_AE3D_27D4_EB4F,
        0x1656_67B1_9E37_79F9,
        0x27D4_EB2F_1656_67C5,
        0xFF51_AFD7_ED55_8CCD,
        0xC4CE_B9FE_1A85_EC53,
        0x2545_F491_4F6C_DD1D,
        0x9FB2_1C65_1E98_DF25,
    ];
    let mut z = base ^ SEEDS[i];
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 32) as u32
}

/// Estimated Jaccard similarity: the share of equal sketch positions.
pub fn jaccard(a: &Sketch, b: &Sketch) -> f64 {
    a.iter().zip(b).filter(|(x, y)| x == y).count() as f64 / SKETCH_LEN as f64
}

/// 128 hex digits (64 bytes).
pub fn sketch_to_hex(s: &Sketch) -> String {
    let mut out = String::with_capacity(SKETCH_LEN * 8);
    for h in s {
        out.push_str(&format!("{h:08x}"));
    }
    out
}

pub fn sketch_from_hex(hex: &str) -> Option<Sketch> {
    if hex.len() != SKETCH_LEN * 8 || !hex.is_ascii() {
        return None;
    }
    let mut s = [0u32; SKETCH_LEN];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
    }
    Some(s)
}

/// Union-find with path halving and union by size.
pub struct UnionFind {
    parent: Vec<u32>,
    size: Vec<u32>,
}

impl UnionFind {
    pub fn new(n: usize) -> UnionFind {
        UnionFind {
            parent: (0..n as u32).collect(),
            size: vec![1; n],
        }
    }

    pub fn find(&mut self, mut x: u32) -> u32 {
        while self.parent[x as usize] != x {
            let p = self.parent[x as usize];
            self.parent[x as usize] = self.parent[p as usize];
            x = self.parent[x as usize];
        }
        x
    }

    pub fn union(&mut self, a: u32, b: u32) {
        let (mut a, mut b) = (self.find(a), self.find(b));
        if a == b {
            return;
        }
        if self.size[a as usize] < self.size[b as usize] {
            std::mem::swap(&mut a, &mut b);
        }
        self.parent[b as usize] = a;
        self.size[a as usize] += self.size[b as usize];
    }
}

/// Group sketches into near-duplicate clusters: banded LSH for candidates,
/// verified at `min_jaccard` on the full sketch, merged with union-find.
///
/// Within a bucket every member is compared with the bucket's first member
/// and with its predecessor rather than with every other member, so a
/// bucket of 10,000 identical parked pages costs 20,000 comparisons, not
/// 50 million. Returns clusters (indices into `sketches`) of two or more,
/// largest first.
pub fn lsh_clusters(sketches: &[Sketch], min_jaccard: f64) -> Vec<Vec<usize>> {
    let mut uf = UnionFind::new(sketches.len());
    let mut buckets: HashMap<(u8, u64), Vec<u32>> = HashMap::new();
    for band in 0..BANDS {
        buckets.clear();
        for (idx, s) in sketches.iter().enumerate() {
            let key = ((s[band * ROWS] as u64) << 32) | s[band * ROWS + 1] as u64;
            buckets.entry((band as u8, key)).or_default().push(idx as u32);
        }
        for members in buckets.values() {
            let Some(&first) = members.first() else { continue };
            for pair in members.windows(2) {
                let (prev, cur) = (pair[0], pair[1]);
                for other in [first, prev] {
                    if other != cur
                        && jaccard(&sketches[other as usize], &sketches[cur as usize])
                            >= min_jaccard
                    {
                        uf.union(other, cur);
                    }
                }
            }
        }
    }
    let mut groups: HashMap<u32, Vec<usize>> = HashMap::new();
    for idx in 0..sketches.len() {
        let root = uf.find(idx as u32);
        groups.entry(root).or_default().push(idx);
    }
    let mut clusters: Vec<Vec<usize>> = groups.into_values().filter(|g| g.len() >= 2).collect();
    clusters.sort_by(|a, b| b.len().cmp(&a.len()).then(a[0].cmp(&b[0])));
    clusters
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parked(domain: &str, date: &str) -> String {
        format!(
            "{domain} is for sale! This premium domain name is available \
             for purchase today. Make an offer through our secure escrow service \
             and our brokers will contact you within one business day. Buyer \
             protection is included with every transaction, and ownership transfer \
             usually completes quickly. Financing options and payment plans are \
             available for qualified buyers worldwide. Copyright {date} Parking \
             Services Inc. All rights reserved. Privacy policy and terms of use \
             apply to all domain sales listed on this marketplace."
        )
    }

    #[test]
    fn normalization_drops_digits_and_punctuation() {
        assert_eq!(
            normalize_text("Hello, World!  Updated 2026-12-19 at 10:42 — v2beta ray 8f1a2b"),
            "hello world updated at ray"
        );
        assert_eq!(normalize_text("  "), "");
    }

    #[test]
    fn pages_differing_by_domain_and_timestamp_cluster() {
        let a = fingerprint_page(&parked("alpha-shop.com", "2025-01-03 10:00"), "").unwrap();
        let b = fingerprint_page(&parked("bravo-deals.net", "2026-12-19 23:59"), "").unwrap();
        assert!(jaccard(&a.sketch, &b.sketch) >= 0.75, "{}", jaccard(&a.sketch, &b.sketch));
        // Different dates alone do not change the content hash.
        let c = fingerprint_page(&parked("alpha-shop.com", "1999"), "").unwrap();
        assert_eq!(a.content_hash, c.content_hash);
        assert_ne!(a.content_hash, b.content_hash);
    }

    #[test]
    fn unrelated_articles_stay_apart() {
        let x = fingerprint_page(
            "The committee approved the new transit budget on Tuesday, adding \
             bus routes to the northern suburbs and extending light rail service \
             hours on weekends after months of public hearings and debate.",
            "",
        )
        .unwrap();
        let y = fingerprint_page(
            "Our sourdough recipe uses a slow overnight ferment: mix flour, water \
             and starter, rest the dough, fold it every half hour, then bake it \
             in a covered dutch oven until the crust turns deep golden brown.",
            "",
        )
        .unwrap();
        assert!(jaccard(&x.sketch, &y.sketch) < 0.25);

        let pages = vec![
            fingerprint_page(&parked("a.com", "1"), "").unwrap().sketch,
            x.sketch,
            fingerprint_page(&parked("b.org", "2"), "").unwrap().sketch,
            y.sketch,
            fingerprint_page(&parked("c.io", "3"), "").unwrap().sketch,
        ];
        let clusters = lsh_clusters(&pages, 0.75);
        assert_eq!(clusters, vec![vec![0, 2, 4]]);
    }

    #[test]
    fn short_text_falls_back_to_html() {
        let html = |ray: &str| {
            format!(
                "<html><head><title>Just a moment...</title></head><body>\
                 <script>window._cf_chl_opt={{cRay:'{ray}',cType:'managed'}};\
                 load challenge platform orchestrate script now</script>\
                 <noscript>Enable JavaScript and cookies to continue</noscript></body></html>"
            )
        };
        let a = fingerprint_page("Just a moment", &html("8f1234")).unwrap();
        let b = fingerprint_page("Just a moment", &html("9a5678")).unwrap();
        assert!(a.from_html && b.from_html);
        assert_eq!(a.content_hash, b.content_hash);
        assert!(fingerprint_page("", "").is_none());
    }

    #[test]
    fn sketch_hex_round_trips() {
        let f = fingerprint_page(&parked("x.com", "1"), "").unwrap();
        let hex = sketch_to_hex(&f.sketch);
        assert_eq!(hex.len(), 128);
        assert_eq!(sketch_from_hex(&hex), Some(f.sketch));
        assert_eq!(sketch_from_hex("zz"), None);
    }

    #[test]
    fn big_identical_bucket_is_linear_and_complete() {
        let s = fingerprint_page(&parked("same.com", "1"), "").unwrap().sketch;
        let sketches = vec![s; 5_000];
        let clusters = lsh_clusters(&sketches, 0.75);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].len(), 5_000);
    }
}
