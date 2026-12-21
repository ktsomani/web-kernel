//! A host's pending URLs in memory: a FIFO of `/path?query` strings in one
//! byte buffer, each stored as the length it shares with the one before it
//! plus the rest. The host string lives once, beside the queue.

use super::store::{Reader, Writer};

/// One pending URL without its host.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub path: String,
    pub https: bool,
    /// A sitemap file rather than a page.
    pub sitemap: bool,
    pub tier: u8,
    /// Position in the disk queue; with the tier and host, its key there.
    pub seq: u64,
    pub depth: u32,
    pub cash: f32,
    pub attempts: u8,
    pub redirects: u8,
}

impl Item {
    /// Everything but the path.
    pub(super) fn encode_rest(&self, w: &mut Writer) {
        w.u8(u8::from(self.https) | u8::from(self.sitemap) << 1 | self.tier << 2);
        w.uint(self.seq);
        w.uint(self.depth.into());
        w.f32(self.cash);
        w.u8(self.attempts);
        w.u8(self.redirects);
    }

    pub(super) fn decode_rest(path: String, r: &mut Reader) -> Item {
        let flags = r.u8();
        Item {
            path,
            https: flags & 1 != 0,
            sitemap: flags & 2 != 0,
            tier: flags >> 2,
            seq: r.uint(),
            depth: r.uint() as u32,
            cash: r.f32(),
            attempts: r.u8(),
            redirects: r.u8(),
        }
    }
}

#[derive(Debug, Default)]
pub struct PathQueue {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    /// The path last pushed, and the one last popped.
    last_in: String,
    last_out: String,
}

impl PathQueue {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes held for the queued URLs.
    pub fn bytes(&self) -> usize {
        self.buf.len() - self.head
    }

    /// Whether the next URL is `https`; `true` if there is none.
    pub fn peek_https(&self) -> bool {
        if self.len == 0 {
            return true;
        }
        let mut r = Reader(&self.buf[self.head..]);
        r.uint();
        r.bytes();
        r.u8() & 1 != 0
    }

    pub fn push(&mut self, it: &Item) {
        let mut shared = it
            .path
            .bytes()
            .zip(self.last_in.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        while !it.path.is_char_boundary(shared) {
            shared -= 1;
        }
        let mut w = Writer(std::mem::take(&mut self.buf));
        w.uint(shared as u64);
        w.bytes(&it.path.as_bytes()[shared..]);
        it.encode_rest(&mut w);
        self.buf = w.0;
        self.last_in.truncate(shared);
        self.last_in.push_str(&it.path[shared..]);
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<Item> {
        if self.len == 0 {
            return None;
        }
        let mut r = Reader(&self.buf[self.head..]);
        let shared = r.uint() as usize;
        let rest = std::str::from_utf8(r.bytes()).expect("pushed as a string");
        self.last_out.truncate(shared);
        self.last_out.push_str(rest);
        let item = Item::decode_rest(self.last_out.clone(), &mut r);
        self.head = self.buf.len() - r.0.len();
        self.len -= 1;
        if self.len == 0 {
            // Start over, keeping the allocation.
            self.buf.clear();
            self.head = 0;
            self.last_in.clear();
            self.last_out.clear();
        }
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, seq: u64) -> Item {
        Item {
            path: path.into(),
            https: seq.is_multiple_of(2),
            sitemap: seq.is_multiple_of(5),
            tier: (seq % 4) as u8,
            seq,
            depth: seq as u32,
            cash: 0.25,
            attempts: 1,
            redirects: 2,
        }
    }

    #[test]
    fn fifo_round_trip_with_interleaved_pops() {
        let paths = [
            "/products/shoes/red",
            "/products/shoes/blue",
            "/",
            "/é/a",
            "/è/a",
            "/products",
            "/products?x=1",
        ];
        let mut q = PathQueue::default();
        let (mut want, mut got) = (Vec::new(), Vec::new());
        for round in 0..20u64 {
            for (i, p) in paths.iter().enumerate() {
                let it = item(p, round * 10 + i as u64);
                q.push(&it);
                want.push(it);
            }
            for _ in 0..(round % 9) {
                let https = q.peek_https();
                let it = q.pop().unwrap();
                assert_eq!(it.https, https);
                got.push(it);
            }
        }
        while let Some(it) = q.pop() {
            got.push(it);
        }
        assert_eq!(got, want);
        assert!(q.is_empty() && q.bytes() == 0);
    }

    #[test]
    fn shared_prefixes_are_stored_once() {
        let mut q = PathQueue::default();
        let mut plain = 0;
        for i in 0..1_000 {
            let p = format!("/catalogue/category/books/mystery_3/item-{i:05}.html");
            plain += p.len();
            q.push(&item(&p, i));
        }
        assert_eq!(q.len(), 1_000);
        assert!(q.bytes() * 2 < plain, "{} of {plain} bytes", q.bytes());
    }
}
