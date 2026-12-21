//! Pages as a Parquet table, through Arrow, so DuckDB, Polars, Spark and
//! pyarrow read it directly.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use arrow_array::builder::{ListBuilder, StringBuilder};
use arrow_array::{
    ArrayRef, BooleanArray, Float32Array, Int32Array, RecordBatch, StringArray,
    TimestampMillisecondArray,
};
use arrow_schema::{DataType, Field, Schema, SchemaRef, TimeUnit};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use serde_json::{Map, Value};

/// Pages per row group.
pub const ROW_GROUP: usize = 1_000;
const ZSTD_LEVEL: i32 = 3;

type Row = Map<String, Value>;

/// The columns, in order. Rows are looked up by these names.
pub fn schema() -> SchemaRef {
    static SCHEMA: OnceLock<SchemaRef> = OnceLock::new();
    let build = || {
        let must = |name: &str, t| Field::new(name, t, false);
        let may = |name: &str, t| Field::new(name, t, true);
        let time = DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into()));
        let texts = DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)));
        Arc::new(Schema::new(vec![
            must("url", DataType::Utf8),
            must("host", DataType::Utf8),
            // Null when there was no response; see `error`.
            may("status", DataType::Int32),
            must("render_tier", DataType::Utf8),
            may("content_type", DataType::Utf8),
            may("text_len", DataType::Int32),
            may("out_links", DataType::Int32),
            may("simhash_cluster", DataType::Utf8),
            may("dns_ms", DataType::Float32),
            // Null for plain HTTP and for reused connections.
            may("tls_ms", DataType::Float32),
            may("ttfb_ms", DataType::Float32),
            must("ai_signals", texts),
            must("fetched_at", time),
            must("js_rescued", DataType::Boolean),
            may("total_ms", DataType::Float32),
            may("class", DataType::Utf8),
            may("error", DataType::Utf8),
            may("location", DataType::Utf8),
            may("canonical", DataType::Utf8),
            must("crawl", DataType::Int32),
            must("depth", DataType::Int32),
            must("noindex", DataType::Boolean),
            must("near_duplicate", DataType::Boolean),
            may("content_hash", DataType::Utf8),
            may("title", DataType::Utf8),
            may("text", DataType::Utf8),
        ]))
    };
    Arc::clone(SCHEMA.get_or_init(build))
}

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("parquet: {e}"))
}

/// Rows to Arrow. Every column is found by name; a missing or mistyped
/// value is null, or empty, false or zero where null is not allowed.
pub fn to_batch(rows: &[Row]) -> io::Result<RecordBatch> {
    let schema = schema();
    let columns = schema
        .fields()
        .iter()
        .map(|f| column(f, rows))
        .collect::<Vec<ArrayRef>>();
    RecordBatch::try_new(schema, columns).map_err(invalid)
}

fn column(f: &Field, rows: &[Row]) -> ArrayRef {
    let need = !f.is_nullable();
    let values = rows.iter().map(|r| r.get(f.name().as_str()));
    match f.data_type() {
        DataType::Int32 => {
            let int = |v: Option<&Value>| {
                let n = v
                    .and_then(Value::as_i64)
                    .map(|n| n.min(i32::MAX.into()) as i32);
                n.or(need.then_some(0))
            };
            Arc::new(values.map(int).collect::<Int32Array>())
        }
        DataType::Float32 => {
            let float = |v: Option<&Value>| v.and_then(Value::as_f64).map(|n| n as f32);
            Arc::new(values.map(float).collect::<Float32Array>())
        }
        DataType::Boolean => {
            let flag = |v: Option<&Value>| v.and_then(Value::as_bool).unwrap_or(false);
            Arc::new(BooleanArray::from(values.map(flag).collect::<Vec<bool>>()))
        }
        DataType::Timestamp(..) => {
            // Rows hold Unix seconds.
            let time = |v: Option<&Value>| v.and_then(Value::as_i64).unwrap_or(0) * 1_000;
            let t = TimestampMillisecondArray::from_iter_values(values.map(time));
            Arc::new(t.with_timezone("UTC"))
        }
        DataType::List(_) => {
            let mut list = ListBuilder::new(StringBuilder::new());
            for v in values {
                let items = v.and_then(Value::as_array).into_iter().flatten();
                for s in items.filter_map(Value::as_str) {
                    list.values().append_value(s);
                }
                list.append(true);
            }
            Arc::new(list.finish())
        }
        _ => {
            let text = |v| Option::and_then(v, Value::as_str).or(need.then_some(""));
            Arc::new(values.map(text).collect::<StringArray>())
        }
    }
}

/// A Parquet file being written, under a temporary name until complete.
pub struct TableFile {
    path: PathBuf,
    tmp: PathBuf,
    writer: ArrowWriter<File>,
    rows: Vec<Row>,
    written: usize,
    opened: Instant,
}

impl TableFile {
    pub fn create(path: &Path) -> io::Result<TableFile> {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let level = ZstdLevel::try_new(ZSTD_LEVEL).map_err(invalid)?;
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(level))
            .set_created_by(concat!("web-kernel ", env!("CARGO_PKG_VERSION")).into())
            .build();
        let writer =
            ArrowWriter::try_new(File::create(&tmp)?, schema(), Some(props)).map_err(invalid)?;
        Ok(TableFile {
            path: path.to_owned(),
            tmp,
            writer,
            rows: Vec::with_capacity(ROW_GROUP),
            written: 0,
            opened: Instant::now(),
        })
    }

    pub fn push(&mut self, row: Row) -> io::Result<()> {
        self.rows.push(row);
        if self.rows.len() >= ROW_GROUP {
            self.flush()?;
        }
        Ok(())
    }

    /// Write the buffered rows as one row group.
    fn flush(&mut self) -> io::Result<()> {
        if self.rows.is_empty() {
            return Ok(());
        }
        self.writer.write(&to_batch(&self.rows)?).map_err(invalid)?;
        self.writer.flush().map_err(invalid)?;
        self.written += self.rows.len();
        self.rows.clear();
        Ok(())
    }

    pub fn rows(&self) -> usize {
        self.written + self.rows.len()
    }

    pub fn age(&self) -> Duration {
        self.opened.elapsed()
    }

    /// Write the footer, make the file durable and give it its name.
    pub fn close(mut self) -> io::Result<()> {
        self.flush()?;
        let file = self.writer.into_inner().map_err(invalid)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&self.tmp, &self.path)
    }
}
