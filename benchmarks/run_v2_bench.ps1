<#
.SYNOPSIS
  The v2 benchmarks: A, a crawl of the local trap farm; B, a live crawl.

.DESCRIPTION
  A (about 20 minutes, no network): builds everything, serves 500 simulated
  sites, crawls them with and without JavaScript rendering, recrawls, and
  interrupts a crawl twice with Ctrl+C. Writes benchmarks/results/trap-farm.md
  and fails if any check in it fails.

  B (20 minutes or more, live web): crawls 25,000 pages from the first 500
  domains of a Tranco list (https://tranco-list.eu, CSV "rank,domain").
  Writes benchmarks/results/live.md. Ctrl+C stops it cleanly.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File benchmarks/run_v2_bench.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File benchmarks/run_v2_bench.ps1 -Benchmark B -Tranco tranco.csv
#>
param(
    [ValidateSet('A', 'B')] [string] $Benchmark = 'A',
    # A: size of the farm, runs with and without rendering, pause per host.
    [int] $Domains = 500,
    [int] $Pages = 150,
    [int] $Budget = 50,
    [int] $Repeats = 3,
    # Seconds of rest before each run: laptops slow down as they heat up.
    [int] $CoolDown = 20,
    [int] $DelayMs = 100,
    [int] $Concurrency = 256,
    [int] $Port = 8077,
    # B
    [string] $Tranco = '',
    [int] $LivePages = 25000,
    [int] $LiveConcurrency = 128,
    # Where runs go; an old one there is replaced.
    [string] $Out = '',
    [string] $Report = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$name = if ($Benchmark -eq 'A') { 'trap-farm' } else { 'live' }
if (-not $Out) { $Out = Join-Path $root "bench-out\$name" }
if (-not $Report) { $Report = Join-Path $PSScriptRoot "results\$name.md" }
$bin = Join-Path $root 'target\release'
$exe = Join-Path $bin 'drum-frontier.exe'

function Invoke-Native([string] $File, [string[]] $Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File failed with exit code $LASTEXITCODE" }
}

# Start-Process joins arguments with spaces and does not quote them.
function Join-Arguments([string[]] $Arguments) {
    ($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
}

# Run a crawl in a console of its own while sampling the system. With
# -StopAfter, press Ctrl+C in that console after so many seconds.
function Invoke-Crawl([string] $Name, [string[]] $Arguments, [double] $StopAfter = 0) {
    if ($Benchmark -eq 'A') { Start-Sleep -Seconds $CoolDown }
    $all = @('crawl') + $Arguments + @('--summary', "$Out\$Name.json")
    $p = Start-Process $exe -ArgumentList (Join-Arguments $all) -PassThru -WindowStyle Hidden `
        -RedirectStandardError "$Out\$Name.log" -RedirectStandardOutput "$Out\$Name.txt"
    $null = $p.Handle # keeps ExitCode readable
    $samples = New-Object System.Collections.Generic.List[string]
    $samples.Add('seconds,time_wait,browser_mb')
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $stopped = $false
    while (-not $p.HasExited) {
        $wait = @(netstat -an -p tcp | Select-String 'TIME_WAIT').Count
        $browsers = @(Get-Process 'chrome-headless-shell' -ErrorAction SilentlyContinue)
        $mb = 0
        if ($browsers.Count) { $mb = [int](($browsers | Measure-Object WorkingSet64 -Sum).Sum / 1MB) }
        $samples.Add(('{0:0},{1},{2}' -f $clock.Elapsed.TotalSeconds, $wait, $mb))
        if ($StopAfter -gt 0 -and -not $stopped -and $clock.Elapsed.TotalSeconds -ge $StopAfter) {
            $stopped = $true
            Invoke-Native 'powershell' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$PSScriptRoot\send-ctrl-c.ps1", $p.Id)
        }
        $null = $p.WaitForExit(1000)
    }
    [IO.File]::WriteAllLines("$Out\$Name-samples.csv", $samples)
    if ($p.ExitCode -ne 0) { throw "crawl $Name failed with exit code $($p.ExitCode); see $Out\$Name.log" }
    $s = Get-Content "$Out\$Name.json" -Raw | ConvertFrom-Json
    Write-Host ('  {0,-8} {1,7} pages in {2,4:0} s, peak RSS {3} MB' -f $Name, $s.page_requests, $s.wall_s, $s.peak_rss_mb)
    $s
}

$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
$free = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1KB)
$battery = Get-CimInstance Win32_Battery | Select-Object -First 1
$power = if ($battery -and $battery.BatteryStatus -eq 1) { 'on battery' } else { 'on mains power' }
$commit = (git -C $root rev-parse --short HEAD)
if (git -C $root status --porcelain --untracked-files=no -- . ':!benchmarks/results') { $commit += ' with local changes' }
$machine = "$cpu, $ram GB RAM ($free MB free at the start), Windows, $power; $(Get-Date -Format 'yyyy-MM-dd'), commit $commit."

Write-Host 'Building...'
$previous = $ErrorActionPreference
$ErrorActionPreference = 'Continue' # cargo reports progress on stderr
cargo build --release --locked --manifest-path "$root\Cargo.toml" -p drum-frontier --features deep `
    --bin drum-frontier --example trap_farm --example bench_report 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 1
if ($LASTEXITCODE -ne 0) { throw 'build failed' }
$ErrorActionPreference = $previous

# Only ever delete what a run of this script made.
if (Test-Path $Out) {
    if (-not (Test-Path "$Out\.web-kernel-bench")) { throw "$Out exists and is not an earlier run; choose another -Out" }
    Remove-Item -Recurse -Force $Out
}
$null = New-Item -ItemType Directory -Force $Out, (Split-Path -Parent $Report)
$null = New-Item -ItemType File "$Out\.web-kernel-bench"

if ($Benchmark -eq 'B') {
    if (-not $Tranco -or -not (Test-Path $Tranco)) { throw 'Benchmark B needs -Tranco FILE.csv (https://tranco-list.eu)' }
    $seeds = Get-Content $Tranco -TotalCount 500 | ForEach-Object { ($_ -split ',')[-1].Trim() }
    [IO.File]::WriteAllLines("$Out\seeds.txt", [string[]] $seeds)
    Write-Host "Live crawl of $LivePages pages; progress is in $Out\live.log"
    $null = Invoke-Crawl 'live' @('--state-dir', "$Out\live", '--seeds', "$Out\seeds.txt", '--max-pages', $LivePages,
        '--concurrency', $LiveConcurrency, '--dns-mode', 'doh', '--out-format', 'parquet')
    Invoke-Native "$bin\examples\bench_report.exe" @('b', $Out, $Report, '--machine', $machine)
    exit 0
}

$farm = Start-Process "$bin\examples\trap_farm.exe" -PassThru -WindowStyle Hidden `
    -ArgumentList (Join-Arguments @('--port', $Port, '--domains', $Domains, '--pages', $Pages, '--seeds-out', "$Out\seeds.txt")) `
    -RedirectStandardOutput "$Out\farm.txt" -RedirectStandardError "$Out\farm.log"
try {
    $base = "http://127.0.0.1:$Port/__farm"
    foreach ($i in 1..50) {
        if ($farm.HasExited) { throw "the farm did not start: $(Get-Content "$Out\farm.log" -Raw)" }
        try { $null = Invoke-WebRequest "$base/reset" -UseBasicParsing -TimeoutSec 2; break } catch { Start-Sleep -Milliseconds 100 }
    }
    Get-Content "$Out\farm.txt"

    $common = @('--test-farm', "127.0.0.1:$Port", '--test-farm-delay-ms', $DelayMs, '--concurrency', $Concurrency,
        '--default-domain-budget', $Budget, '--active-hosts', 1024, '--idle-timeout', 3)
    $fresh = $common + @('--seeds', "$Out\seeds.txt")
    function Save-FarmLog([string] $Name) {
        Invoke-WebRequest "$base/stats" -UseBasicParsing -OutFile "$Out\$Name-farm.json"
        $null = Invoke-WebRequest "$base/reset" -UseBasicParsing
    }

    # Alternate, so that a machine getting slower or faster hits both alike.
    foreach ($i in 1..$Repeats) {
        $order = if ($i % 2) { 'js', 'plain' } else { 'plain', 'js' }
        foreach ($kind in $order) {
            $extra = @()
            if ($kind -eq 'js') { $extra = @('--enable-js-fallback') }
            $s = Invoke-Crawl "$kind$i" ($fresh + @('--state-dir', "$Out\$kind$i") + $extra)
            Save-FarmLog "$kind$i"
            if ("$kind$i" -eq 'js1') { $whole = $s }
        }
    }
    $null = Invoke-Crawl 'recrawl' ($common + @('--state-dir', "$Out\js1", '--recrawl', '--enable-js-fallback'))
    Save-FarmLog 'recrawl'

    # Stop twice while most pages are still to come, then finish.
    $arguments = $fresh + @('--state-dir', "$Out\int", '--enable-js-fallback')
    $after = [math]::Max(3, [math]::Min(12, 0.15 * $whole.wall_s))
    $null = Invoke-Crawl 'int1' $arguments $after
    $null = Invoke-Crawl 'int2' $arguments $after
    $null = Invoke-Crawl 'int3' $arguments
    Save-FarmLog 'int'
}
finally {
    if (-not $farm.HasExited) { $farm.Kill() }
}
& "$bin\examples\bench_report.exe" a $Out $Report --domains $Domains --pages $Pages --budget $Budget --machine $machine
exit $LASTEXITCODE
