//! The deep crawler's output: Parquet, WARC or JSON lines, written by one
//! background thread so that no fetch ever waits for the disk.
//!
//! **Exactly once.** The crawl puts each [`Record`] in the frontier's
//! outbox, in the same atomic step that finishes its URL, and sends a copy
//! here over a bounded channel. Once files holding the records up to some
//! sequence number are safely on disk, the writer sends an [`Ack`]; the
//! crawl then deletes those from the outbox and saves the [`Position`]
//! reached, again in one step. After a crash [`Sink::start`] cuts or deletes
//! whatever lies past the saved position, and the outbox is sent again.
//!
//! **Files.** `pages-000001.parquet`, ...: row groups of 1,000 pages, a new
//! file every 10,000 rows, five minutes, or at the end of a run. A file gets
//! its name only when it is complete, so `pages-*.parquet` can be queried
//! while a crawl runs. `crawl-000001.warc.gz`, ...: up to about 1 GiB each.
//! `pages.jsonl`: one file.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use tokio::sync::mpsc;

pub mod table;
pub mod warc;

pub const PAGES_FILE: &str = "pages.jsonl";
/// Records between the crawl and the writer; when full, the crawl starts no
/// new requests until there is room.
pub const CHANNEL_RECORDS: usize = 256;
const ROWS_PER_FILE: usize = 10_000;
const MAX_FILE_AGE: Duration = Duration::from_secs(300);
const WARC_FILE_BYTES: u64 = 1 << 30;
/// Make written data durable this often, or after this many records.
const SETTLE_EVERY: Duration = Duration::from_secs(1);
const SETTLE_RECORDS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutFormat {
    Jsonl,
    #[default]
    Parquet,
    Warc,
    /// Parquet and WARC.
    Both,
}

impl OutFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            OutFormat::Jsonl => "jsonl",
            OutFormat::Parquet => "parquet",
            OutFormat::Warc => "warc",
            OutFormat::Both => "both",
        }
    }

    pub fn warc(self) -> bool {
        matches!(self, OutFormat::Warc | OutFormat::Both)
    }

    fn parquet(self) -> bool {
        matches!(self, OutFormat::Parquet | OutFormat::Both)
    }
}

impl FromStr for OutFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<OutFormat, String> {
        [
            OutFormat::Jsonl,
            OutFormat::Parquet,
            OutFormat::Warc,
            OutFormat::Both,
        ]
        .into_iter()
        .find(|f| f.as_str() == s)
        .ok_or_else(|| format!("{s:?} is not one of jsonl, parquet, warc, both"))
    }
}

/// One fetched URL.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Record {
    /// Its metadata and text, by column name.
    pub line: Map<String, Value>,
    /// Finished (compressed) WARC records of the exchange, if wanted.
    pub warc: Vec<u8>,
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let json = serde_json::to_vec(&self.line).expect("a JSON map serializes");
        let mut out = Vec::with_capacity(4 + json.len() + self.warc.len());
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
        out.extend_from_slice(&self.warc);
        out
    }

    pub fn decode(b: &[u8]) -> io::Result<Record> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "damaged outbox record");
        let (n, rest) = b.split_first_chunk::<4>().ok_or_else(bad)?;
        let (json, warc) = rest
            .split_at_checked(u32::from_le_bytes(*n) as usize)
            .ok_or_else(bad)?;
        Ok(Record {
            line: serde_json::from_slice(json)?,
            warc: warc.to_vec(),
        })
    }
}

/// How far each kind of output is complete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Position {
    pub jsonl_bytes: u64,
    /// Finished Parquet files.
    pub parquet_files: u64,
    /// The WARC file being written (0: none yet) and its length.
    pub warc_file: u64,
    pub warc_bytes: u64,
}

/// Records up to `through` are on disk; the files end at `at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub through: u64,
    pub at: Position,
}

/// The crawl's end of the writer.
pub struct Sink {
    pub records: mpsc::Sender<(u64, Record)>,
    pub acks: mpsc::UnboundedReceiver<Ack>,
    thread: JoinHandle<io::Result<()>>,
}

impl Sink {
    /// Drop output past `at`, then start the writer.
    pub fn start(dir: &Path, format: OutFormat, at: Position) -> io::Result<Sink> {
        let writer = Writer::open(dir, format, at)?;
        let (records, rx) = mpsc::channel(CHANNEL_RECORDS);
        let (ack_tx, acks) = mpsc::unbounded_channel();
        let thread = std::thread::Builder::new()
            .name("sink".into())
            .spawn(move || writer.run(rx, ack_tx))?;
        Ok(Sink {
            records,
            acks,
            thread,
        })
    }

    /// Let the writer finish what it was sent. Returns the last ack.
    pub async fn finish(self) -> io::Result<Option<Ack>> {
        let Sink {
            records,
            mut acks,
            thread,
        } = self;
        drop(records);
        let mut last = None;
        while let Some(a) = acks.recv().await {
            last = Some(a);
        }
        // The ack channel closed, so the thread is on its last lines.
        thread
            .join()
            .map_err(|_| io::Error::other("the output writer panicked"))??;
        Ok(last)
    }
}

fn parquet_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("pages-{n:06}.parquet"))
}

fn warc_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("crawl-{n:06}.warc.gz"))
}

/// The number in one of our own file names, and whether it is unfinished.
fn numbered(name: &str, prefix: &str, suffix: &str) -> Option<(u64, bool)> {
    let (name, tmp) = match name.strip_suffix(".tmp") {
        Some(n) => (n, true),
        None => (name, false),
    };
    let digits = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    (digits.len() == 6).then_some(())?;
    Some((digits.parse().ok()?, tmp))
}

struct Writer {
    dir: PathBuf,
    format: OutFormat,
    /// Where the files end; ahead of the last ack for JSON lines and WARC.
    at: Position,
    jsonl: Option<BufWriter<File>>,
    warc: Option<BufWriter<File>>,
    table: Option<table::TableFile>,
    last_seq: u64,
    /// Records since the last ack.
    pending: usize,
    settled: Instant,
}

impl Writer {
    fn open(dir: &Path, format: OutFormat, mut at: Position) -> io::Result<Writer> {
        // Files past the position hold records that will be sent again.
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let stale = numbered(name, "pages-", ".parquet")
                .is_some_and(|(n, tmp)| tmp || n > at.parquet_files)
                || numbered(name, "crawl-", ".warc.gz").is_some_and(|(n, _)| n > at.warc_file);
            if stale {
                std::fs::remove_file(entry.path())?;
            }
        }
        let append = |path: PathBuf, len: &mut u64| -> io::Result<BufWriter<File>> {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)?;
            // Shorter: someone moved the old file away. Start over.
            *len = (*len).min(file.metadata()?.len());
            file.set_len(*len)?;
            file.seek(SeekFrom::End(0))?;
            Ok(BufWriter::with_capacity(1 << 16, file))
        };
        let jsonl = if format == OutFormat::Jsonl {
            Some(append(dir.join(PAGES_FILE), &mut at.jsonl_bytes)?)
        } else {
            None
        };
        let warc = if format.warc() && at.warc_file > 0 {
            Some(append(warc_path(dir, at.warc_file), &mut at.warc_bytes)?)
        } else {
            None
        };
        Ok(Writer {
            dir: dir.to_owned(),
            format,
            at,
            jsonl,
            warc,
            table: None,
            last_seq: 0,
            pending: 0,
            settled: Instant::now(),
        })
    }

    fn run(
        mut self,
        mut rx: mpsc::Receiver<(u64, Record)>,
        acks: mpsc::UnboundedSender<Ack>,
    ) -> io::Result<()> {
        // Only for a receive with a timeout.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        loop {
            let wait = SETTLE_EVERY.saturating_sub(self.settled.elapsed());
            match rt.block_on(async { tokio::time::timeout(wait, rx.recv()).await }) {
                Ok(Some((seq, record))) => {
                    self.write(record)?;
                    self.last_seq = seq;
                    self.pending += 1;
                    if self.pending.is_multiple_of(SETTLE_RECORDS) {
                        self.settle(false, &acks)?;
                    }
                }
                Ok(None) => return self.settle(true, &acks),
                Err(_) => self.settle(false, &acks)?,
            }
        }
    }

    fn write(&mut self, r: Record) -> io::Result<()> {
        if self.format.warc() && !r.warc.is_empty() {
            if self.warc.is_none() || self.at.warc_bytes >= WARC_FILE_BYTES {
                self.next_warc()?;
            }
            let w = self.warc.as_mut().expect("just opened");
            w.write_all(&r.warc)?;
            self.at.warc_bytes += r.warc.len() as u64;
        }
        if let Some(w) = &mut self.jsonl {
            let line = format!("{}\n", Value::Object(r.line));
            w.write_all(line.as_bytes())?;
            self.at.jsonl_bytes += line.len() as u64;
        } else if self.format.parquet() {
            if self.table.is_none() {
                let path = parquet_path(&self.dir, self.at.parquet_files + 1);
                self.table = Some(table::TableFile::create(&path)?);
            }
            self.table.as_mut().expect("just opened").push(r.line)?;
        }
        Ok(())
    }

    fn next_warc(&mut self) -> io::Result<()> {
        if let Some(mut w) = self.warc.take() {
            w.flush()?;
            w.get_ref().sync_data()?;
        }
        self.at.warc_file += 1;
        let path = warc_path(&self.dir, self.at.warc_file);
        let info = warc::warcinfo(&path.file_name().unwrap_or_default().to_string_lossy());
        let mut w = BufWriter::with_capacity(1 << 16, File::create(path)?);
        w.write_all(&info)?;
        self.at.warc_bytes = info.len() as u64;
        self.warc = Some(w);
        Ok(())
    }

    /// Make what was written durable and say so. A Parquet file is only
    /// readable once complete, so its records wait until it is closed.
    fn settle(&mut self, end: bool, acks: &mpsc::UnboundedSender<Ack>) -> io::Result<()> {
        self.settled = Instant::now();
        if self.pending == 0 {
            return Ok(());
        }
        if let Some(t) = &self.table {
            if !end && t.rows() < ROWS_PER_FILE && t.age() < MAX_FILE_AGE {
                return Ok(());
            }
        }
        for w in [&mut self.jsonl, &mut self.warc].into_iter().flatten() {
            w.flush()?;
            w.get_ref().sync_data()?;
        }
        if let Some(t) = self.table.take() {
            t.close()?;
            self.at.parquet_files += 1;
        }
        self.pending = 0;
        // The crawl may be gone already; the outbox still has the records.
        let _ = acks.send(Ack {
            through: self.last_seq,
            at: self.at,
        });
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
