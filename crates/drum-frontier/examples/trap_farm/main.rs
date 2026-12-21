//! Serve the trap farm on a loopback port:
//!
//! ```sh
//! cargo run --release --features deep --example trap_farm -- --port 8077 --seeds-out seeds.txt
//! cargo run --release --features deep -- crawl --state-dir farm-state --seeds seeds.txt \
//!   --test-farm 127.0.0.1:8077
//! ```

mod farm;

use std::process::ExitCode;

use farm::{Farm, Kind, Shape};

const USAGE: &str = "\
usage: trap_farm [--port N] [--domains N] [--pages N] [--seeds-out FILE]

  --port N          loopback port                     (default 8077)
  --domains N       simulated sites                   (default 500)
  --pages N         pages of each ordinary site       (default 150)
  --seeds-out FILE  write every site's home page here
";

struct Options {
    port: u16,
    shape: Shape,
    seeds_out: Option<String>,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut o = Options {
        port: 8_077,
        shape: Shape {
            domains: 500,
            pages: 150,
        },
        seeds_out: None,
    };
    while let Some(a) = args.next() {
        let v = args.next().ok_or_else(|| USAGE.to_owned())?;
        let n = || v.parse::<usize>().map_err(|e| format!("{a} {v}: {e}"));
        match a.as_str() {
            "--port" => o.port = v.parse().map_err(|e| format!("{a} {v}: {e}"))?,
            "--domains" => o.shape.domains = n()?.clamp(20, 10_000),
            "--pages" => o.shape.pages = n()?.clamp(5, 100_000),
            "--seeds-out" => o.seeds_out = Some(v),
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(o)
}

#[tokio::main]
async fn main() -> ExitCode {
    let o = match parse(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Some(path) = &o.seeds_out {
        if let Err(e) = std::fs::write(path, o.shape.seeds().join("\n") + "\n") {
            eprintln!("error: {path}: {e}");
            return ExitCode::from(2);
        }
    }
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", o.port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: port {}: {e}", o.port);
            return ExitCode::from(2);
        }
    };
    println!("trap farm on 127.0.0.1:{}", o.port);
    for k in Kind::ALL {
        let n = o.shape.hosts().filter(|(h, _)| *h == k).count();
        let endless = if k.is_endless() { ", without end" } else { "" };
        println!("  {:<9} {n} sites{endless}", k.name());
    }
    println!("  {} content pages", o.shape.content_urls().count());
    Farm::new(o.shape).serve(listener).await;
    ExitCode::SUCCESS
}
