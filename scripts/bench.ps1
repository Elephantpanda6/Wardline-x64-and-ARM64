param(
    [int]$Iterations = 1000
)

$ErrorActionPreference = "Stop"
if ($Iterations -lt 1) {
    Write-Error "Iterations must be >= 1"
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

function Invoke-CargoChecked {
    param(
        [string[]]$CargoArgs
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & cargo @CargoArgs
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($code -ne 0) {
        throw ("cargo {0} failed with exit code {1}" -f ($CargoArgs -join " "), $code)
    }
}

function Get-Percentile {
    param(
        [double[]]$SortedValues,
        [double]$Percent
    )
    if ($SortedValues.Count -eq 0) { return 0.0 }
    $rank = [int][Math]::Ceiling(($Percent / 100.0) * $SortedValues.Count) - 1
    if ($rank -lt 0) { $rank = 0 }
    if ($rank -ge $SortedValues.Count) { $rank = $SortedValues.Count - 1 }
    return $SortedValues[$rank]
}

function Measure-WardlineCommand {
    param(
        [string]$Label,
        [string]$BinaryPath,
        [string[]]$CommandArgs,
        [int]$SampleCount
    )
    $samples = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $SampleCount; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $BinaryPath @CommandArgs | Out-Null
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        $sw.Stop()
        if ($code -ne 0) {
            throw "Benchmark command '$Label' exited with code $code"
        }
        $samples.Add($sw.Elapsed.TotalMilliseconds)
    }
    $sorted = @($samples | Sort-Object)
    $p50 = Get-Percentile -SortedValues $sorted -Percent 50
    $p95 = Get-Percentile -SortedValues $sorted -Percent 95
    $p99 = Get-Percentile -SortedValues $sorted -Percent 99
    Write-Host ("{0}: samples={1} p50_ms={2:N2} p95_ms={3:N2} p99_ms={4:N2}" -f $Label, $SampleCount, $p50, $p95, $p99)
}

$BenchTmp = $null
try {
    $SampleCount = [Math]::Min(20, [Math]::Max(5, [int][Math]::Floor($Iterations / 50)))
    $Arch = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE } else { "unknown" }
    Write-Host ("=== Wardline {0} / Windows Release Benchmark (cli_samples={1}) ===" -f $Arch, $SampleCount)

    Write-Host "[1/3] Building --release binary and precompiling microbenchmark tests (outside timing)..."
    Invoke-CargoChecked -CargoArgs @("build", "-j1", "--release", "--bin", "wardline")
    Invoke-CargoChecked -CargoArgs @("test", "-j1", "--release", "-p", "wardline-policy", "--test", "timing", "--no-run")
    Invoke-CargoChecked -CargoArgs @("test", "-j1", "--release", "-p", "wardline-log", "--test", "throughput", "--no-run")
    Invoke-CargoChecked -CargoArgs @("test", "-j1", "--release", "-p", "wardline-guard", "--test", "memory_rss", "--no-run")

    $WardlineBin = Join-Path $RepoRoot "target\release\wardline.exe"
    if (-not (Test-Path $WardlineBin)) {
        throw "Expected release binary at $WardlineBin"
    }

    Write-Host ""
    Write-Host "[2/3] Running internal --release Rust microbenchmarks (std::time::Instant)..."
    Write-Host "--- policy_timing (n=10,000 decisions, p50/p95/p99/max us) ---"
    Invoke-CargoChecked -CargoArgs @("test", "-j1", "--release", "-p", "wardline-policy", "--test", "timing", "--", "--nocapture")

    Write-Host "--- audit_throughput (single-append & batch group-commit events/sec) ---"
    Invoke-CargoChecked -CargoArgs @("test", "-j1", "--release", "-p", "wardline-log", "--test", "throughput", "--", "--nocapture")

    Write-Host "--- guard_rss (idle guard resident set size) ---"
    Invoke-CargoChecked -CargoArgs @("test", "-j1", "--release", "-p", "wardline-guard", "--test", "memory_rss", "--", "--nocapture")

    Write-Host ""
    Write-Host "[3/3] Measuring prebuilt --release CLI binary latency percentiles..."
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $WardlineBin doctor --json | Out-Null
    $warmupCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($warmupCode -ne 0) {
        throw "Warmup command 'doctor --json' exited with code $warmupCode"
    }

    Measure-WardlineCommand -Label "cli_doctor_json" -BinaryPath $WardlineBin -CommandArgs @("doctor", "--json") -SampleCount $SampleCount
    Measure-WardlineCommand -Label "cli_policy_validate_json" -BinaryPath $WardlineBin -CommandArgs @("policy", "validate", "schemas/wardline.v1.toml", "--json") -SampleCount $SampleCount
    Measure-WardlineCommand -Label "cli_demo_json" -BinaryPath $WardlineBin -CommandArgs @("demo", "--json") -SampleCount $SampleCount

    $BenchTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("wardline_bench_" + [guid]::NewGuid().ToString("N"))
    $BenchWs = Join-Path $BenchTmp "ws"
    $BenchState = Join-Path $BenchTmp "state"
    $BenchPolicy = Join-Path $BenchTmp "bench_l0.toml"
    New-Item -ItemType Directory -Path $BenchWs -Force | Out-Null
    New-Item -ItemType Directory -Path $BenchState -Force | Out-Null
    $PolicyToml = @"
version = 1
name = "bench-l0"

[architecture]
mode = "strict_native"

[execution]
isolation = "L0"
deny_scripts = true
deny_lolbins = true
timeout_ms = 5000
max_memory_mb = 256
max_processes = 8
cpu_rate_percent = 80
acg = false
cet_shadow_stack = false

[filesystem]
workspace_read = ["."]
workspace_write = []

[network]
egress_mode = "blocked"
"@
    [System.IO.File]::WriteAllText($BenchPolicy, $PolicyToml, (New-Object System.Text.UTF8Encoding($false)))
    $SysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { "C:\Windows" }
    $WhoamiExe = Join-Path $SysRoot "System32\whoami.exe"
    Measure-WardlineCommand -Label "cli_run_l0_ms" -BinaryPath $WardlineBin -CommandArgs @("run", "--policy", $BenchPolicy, "--base-dir", $BenchWs, "--state-dir", $BenchState, "--isolation", "l0", "--json", $WhoamiExe) -SampleCount $SampleCount
} finally {
    if ($BenchTmp -and (Test-Path $BenchTmp)) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $BenchTmp
    }
    Pop-Location
}
