$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$HadPythonPath = Test-Path Env:PYTHONPATH
$PrevPythonPath = $env:PYTHONPATH

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Executable @Arguments
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        throw ("{0} {1} failed with exit code {2}" -f $Executable, ($Arguments -join " "), $code)
    }
}

Push-Location $RepoRoot
try {
    Write-Host "=== Wardline Test & Verification Matrix (Windows) ==="
    Invoke-NativeChecked -Executable "zig" -Arguments @("build", "common-tests")
    Invoke-NativeChecked -Executable "zig" -Arguments @("build", "test")
    Invoke-NativeChecked -Executable "cargo" -Arguments @("clippy", "--workspace", "--all-targets", "--", "-D", "warnings")
    Invoke-NativeChecked -Executable "cargo" -Arguments @("test", "--workspace", "--", "--test-threads=1")
    Invoke-NativeChecked -Executable "cargo" -Arguments @("test", "--manifest-path", "clients/rust/wardline-client/Cargo.toml", "--offline")
    $env:PYTHONPATH = Join-Path $RepoRoot "clients\python"
    Invoke-NativeChecked -Executable "python" -Arguments @("-m", "unittest", "discover", "-s", "clients/python/tests", "-v")
    Invoke-NativeChecked -Executable "node" -Arguments @("--experimental-strip-types", "--test", "clients/ts/tests/client.test.ts")
    $goCmd = Get-Command go -ErrorAction SilentlyContinue
    $goExe = if ($goCmd) { $goCmd.Source } elseif (Test-Path "C:\Program Files\Go\bin\go.exe") { "C:\Program Files\Go\bin\go.exe" } else { $null }
    if ($goExe) {
        Push-Location clients/go/wardline
        try {
            Invoke-NativeChecked -Executable $goExe -Arguments @("test", "-v", "./...")
        } finally {
            Pop-Location
        }
    }
    Write-Host "ALL VERIFICATION SUITES PASSED"
} finally {
    if ($HadPythonPath) {
        $env:PYTHONPATH = $PrevPythonPath
    } else {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    }
    Pop-Location
}
