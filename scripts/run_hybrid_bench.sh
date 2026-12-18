#!/usr/bin/env bash
# End-to-end run: build, crawl twice (signed), then render the NEEDS_JS
# pages under all four CDP block modes.
#
#   scripts/run_hybrid_bench.sh                 # local fixture site (default)
#   scripts/run_hybrid_bench.sh --seeds FILE    # your own permitted live URLs
#
# Options:
#   --seeds FILE            one URL per line; only use sites you may crawl
#   --user-agent UA         default: drum-frontier/0.1 (+contact URL please)
#   --signature-agent URL   https key directory URL sent in Signature-Agent
#   --runs N                benchmark passes per block mode (default 5)
#   --out DIR               keep outputs here (default: a new temp dir)
#
# Needs: cargo, node >= 22, npm, openssl. Honors CARGO_TARGET_DIR.
# The signing key is generated under /tmp for this run and deleted on exit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SEEDS=""
UA="drum-frontier/0.1 (+https://example.invalid/web-kernel-bench)"
AGENT="https://bot.example/.well-known/http-message-signatures-directory"
RUNS=5
OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --seeds) SEEDS="$2"; shift 2 ;;
    --user-agent) UA="$2"; shift 2 ;;
    --signature-agent) AGENT="$2"; shift 2 ;;
    --runs) RUNS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

for tool in cargo node npm openssl; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found" >&2; exit 2; }
done

OUT="${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/web-kernel-bench.XXXXXX")}"
mkdir -p "$OUT"
KEYDIR="$(mktemp -d /tmp/web-kernel-key.XXXXXX)"
SERVER_PID=""
cleanup() {
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  rm -rf "$KEYDIR"
}
trap cleanup EXIT

section() { printf '\n## %s\n\n' "$1"; }

# ---- Machine and toolchain ----------------------------------------------------
section "Environment"
cpu=""
if command -v lscpu >/dev/null; then cpu="$(lscpu | sed -n 's/^Model name: *//p' | head -1)"; fi
[[ -z "$cpu" ]] && cpu="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)"
[[ -z "$cpu" ]] && cpu="$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo 2>/dev/null | head -1)"
if [[ -z "$cpu" ]] && command -v powershell.exe >/dev/null; then cpu="$(powershell.exe -NoProfile -Command '(Get-CimInstance Win32_Processor | Select-Object -First 1).Name' | tr -d '\r')"; fi
cores="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo '?')"
ram_kb="$(sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' /proc/meminfo 2>/dev/null || true)"
if [[ -n "$ram_kb" ]]; then ram="$(( ram_kb / 1024 / 1024 )) GiB"
else ram="$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1024 / 1024 / 1024 )) GiB"; fi
os="$(uname -srm)"
if command -v powershell.exe >/dev/null; then
  os="$(powershell.exe -NoProfile -Command '(Get-CimInstance Win32_OperatingSystem).Caption + " " + (Get-CimInstance Win32_OperatingSystem).Version' | tr -d '\r') ($os)"
fi
echo "- CPU: ${cpu:-unknown} (${cores} logical cores)"
echo "- RAM: ${ram}"
echo "- OS: ${os}"
echo "- $(rustc --version)"
echo "- Node $(node --version), npm $(npm --version)"

# ---- Build --------------------------------------------------------------------
section "Build"
(cd "$ROOT" && cargo build --release --features crawl --quiet)
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release/drum-frontier"
[[ -x "$BIN.exe" ]] && BIN="$BIN.exe"
(cd "$ROOT/cdp-escalator" && npm ci --silent --no-audit --no-fund && npx playwright install chromium >/dev/null && npm run --silent build)
PW="$(cd "$ROOT/cdp-escalator" && node -e "import('playwright').then(async ({chromium}) => { const b = await chromium.launch(); console.log(require('playwright/package.json').version + ' / Chromium ' + b.version()); await b.close(); })")"
echo "- drum-frontier: $BIN"
echo "- Playwright ${PW}"

# ---- Seeds --------------------------------------------------------------------
POLITENESS=()
if [[ -z "$SEEDS" ]]; then
  node "$ROOT/scripts/fixture-server.mjs" > "$OUT/fixture.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 50); do BASE="$(head -1 "$OUT/fixture.log" 2>/dev/null || true)"; [[ "$BASE" == http* ]] && break; sleep 0.1; done
  [[ "$BASE" == http* ]] || { echo "fixture server did not start" >&2; cat "$OUT/fixture.log" >&2; exit 1; }
  echo "$BASE/" > "$OUT/seeds.txt"
  SEEDS="$OUT/seeds.txt"
  # A local server we run ourselves: 0.2 s per host instead of the 1 s floor.
  POLITENESS=(--politeness-secs 0.2)
  echo "Seeds: local fixture at $BASE"
else
  echo "Seeds: $SEEDS (default 1 s politeness floor)"
fi

# ---- Crawl twice ---------------------------------------------------------------
openssl genpkey -algorithm ed25519 -out "$KEYDIR/bot.pem" 2>/dev/null
crawl() {
  "$BIN" crawl --seeds "$SEEDS" --out "$OUT/state" ${POLITENESS[@]+"${POLITENESS[@]}"} \
    --user-agent "$UA" --sign-key "$KEYDIR/bot.pem" --signature-agent "$AGENT" 2>/dev/null
}
section "Crawl run 1"
crawl | tee "$OUT/run1.txt"
cp "$OUT/state/escalate.jsonl" "$OUT/escalate.run1.jsonl"
section "Crawl run 2 (same state dir: conditional requests + revisits)"
crawl | tee "$OUT/run2.txt"

metric() { awk -v k="$2" 'index($0, k) == 3 { sub("^  " k " *", ""); split($0, a, " "); print a[1]; exit }' "$1"; }
section "Run 1 vs run 2"
echo "| Metric | Run 1 | Run 2 |"
echo "|:--|--:|--:|"
for k in "page requests" "OK_HTML" "UNCHANGED_304" "NEEDS_JS" "SOFT_BLOCKED" "redirects" "robots disallowed"; do
  echo "| $k | $(metric "$OUT/run1.txt" "$k") | $(metric "$OUT/run2.txt" "$k") |"
done
rob() { sed -n 's/.*(+\([0-9]*\) robots.txt).*/\1/p' "$1"; }
echo "| robots.txt fetches | $(rob "$OUT/run1.txt") | $(rob "$OUT/run2.txt") |"

# ---- Escalate ------------------------------------------------------------------
hits_json() { node -e "fetch(process.argv[1] + '/__hits').then(r => r.text()).then(t => console.log(t))" "$BASE"; }
[[ -n "$SERVER_PID" ]] && hits_json > "$OUT/hits.before-escalation.json"

section "cdp-escalator (hybrid) on run 1's escalate.jsonl"
(cd "$ROOT/cdp-escalator" && node dist/src/cli.js --input "$OUT/escalate.run1.jsonl" --output "$OUT/escalated_results.jsonl")

section "cdp-escalator --benchmark-modes ($RUNS runs)"
(cd "$ROOT/cdp-escalator" && node dist/src/cli.js --input "$OUT/escalate.run1.jsonl" --benchmark-modes --benchmark-runs "$RUNS" 2>/dev/null)

if [[ -n "$SERVER_PID" ]]; then
  hits_json > "$OUT/hits.after.json"
  section "Fixture server's own request log"
  node -e '
    const [before, after] = process.argv.slice(1).map((f) => JSON.parse(require("fs").readFileSync(f, "utf8")));
    const n = (h, k) => h[k] ?? 0;
    console.log("- /private/admin (robots Disallow): " + n(after, "/private/admin") + " requests");
    console.log("- /wall (SOFT_BLOCKED): " + n(before, "/wall") + " from the crawler, " + (n(after, "/wall") - n(before, "/wall")) + " from cdp-escalator");
  ' "$OUT/hits.before-escalation.json" "$OUT/hits.after.json"
fi

echo
echo "Outputs: $OUT"
