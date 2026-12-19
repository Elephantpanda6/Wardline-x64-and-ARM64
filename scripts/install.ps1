<#
.SYNOPSIS
    Wardline fail-closed release installer for Windows (x64 & ARM64).
.DESCRIPTION
    Downloads the matching Windows release archive and SHA256SUMS from GitHub Releases,
    verifies the SHA-256 digest fail-closed via Get-FileHash, and installs all 5 Wardline
    binaries into $env:LOCALAPPDATA\Wardline\bin (or -InstallDir).
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = "",
    [switch]$DryRun,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

$RepoSlug = "Elephantpanda6/Wardline-x64-and-ARM64"
$Binaries = @(
    "wardline.exe",
    "wardline-guard.exe",
    "wardline-mcp.exe",
    "wardline-verify.exe",
    "wardline-guest-agent.exe"
)

function Show-Usage {
    @"
Usage: install.ps1 [options]

Options:
  -Version <tag>       Release tag to install (e.g. v1.0.0; default: latest)
  -InstallDir <dir>    Target binary directory (default: `$env:LOCALAPPDATA\Wardline\bin)
  -DryRun              Print detected architecture, URLs, and target paths without downloading
  -Help                Show this help message

Environment:
  WARDLINE_INSTALL_DIR       Override default install directory
  WARDLINE_RELEASE_BASE_URL  Optional mirror/base URL override for release assets
"@ | Write-Output
}

if ($Help) {
    Show-Usage
    exit 0
}

function Get-WardlineArch {
    $rawArch = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrWhiteSpace($rawArch)) {
        $rawArch = $env:PROCESSOR_ARCHITECTURE
    }
    if (-not [string]::IsNullOrWhiteSpace($rawArch)) {
        switch ($rawArch.ToUpperInvariant()) {
            "AMD64" { return "x64" }
            "X64"   { return "x64" }
            "ARM64" { return "arm64" }
        }
    }
    throw "[wardline-install] Unsupported Windows architecture: '$rawArch' (expected AMD64/x64 or ARM64)"
}

if ($Version -notmatch '^(latest|v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?)$' -or $Version.Contains('..')) {
    throw "[wardline-install] Fail-closed: invalid -Version '$Version' (expected 'latest' or semver tag like 'v1.0.0')"
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:WARDLINE_INSTALL_DIR)) {
        $InstallDir = $env:WARDLINE_INSTALL_DIR
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Wardline\bin"
    }
}

$ArchTag = Get-WardlineArch
$ArchiveName = "wardline-windows-$ArchTag.zip"

if (-not [string]::IsNullOrWhiteSpace($env:WARDLINE_RELEASE_BASE_URL)) {
    $BaseUrl = $env:WARDLINE_RELEASE_BASE_URL.TrimEnd("/")
} elseif ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$RepoSlug/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$RepoSlug/releases/download/$Version"
}

$ParsedBaseUri = $null
if (-not [Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$ParsedBaseUri) -or $ParsedBaseUri.Scheme -ne 'https') {
    throw "[wardline-install] Fail-closed: release base URL must be a valid https:// URI (got '$BaseUrl')"
}

$ArchiveUrl = "$BaseUrl/$ArchiveName"
$ChecksumsUrl = "$BaseUrl/SHA256SUMS"

if ($DryRun) {
    Write-Output "[wardline-install] Dry run:"
    Write-Output "  os:           windows"
    Write-Output "  arch:         $ArchTag"
    Write-Output "  version:      $Version"
    Write-Output "  archive_url:  $ArchiveUrl"
    Write-Output "  checksum_url: $ChecksumsUrl"
    Write-Output "  install_dir:  $InstallDir"
    Write-Output ("  binaries:     " + ($Binaries -join ", "))
    exit 0
}

if ([Enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

Add-Type -AssemblyName System.IO.Compression.FileSystem

function Invoke-WardlineHttpsDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile
    )
    $currentUri = $null
    if (-not [Uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$currentUri) -or $currentUri.Scheme -ne 'https') {
        throw "[wardline-install] Fail-closed: refusing non-HTTPS download URI '$Uri'"
    }

    $maxRedirects = 5
    for ($hop = 0; $hop -le $maxRedirects; $hop++) {
        $req = [System.Net.HttpWebRequest]::Create($currentUri)
        $req.Method = "GET"
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "wardline-installer/1.0"
        $req.Timeout = 60000
        $req.ReadWriteTimeout = 60000

        $resp = $null
        try {
            try {
                $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            } catch [System.Net.WebException] {
                if ($null -ne $_.Exception.Response) {
                    $resp = [System.Net.HttpWebResponse]$_.Exception.Response
                } else {
                    throw
                }
            }

            $statusCode = [int]$resp.StatusCode
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                $loc = $resp.Headers["Location"]
                if ([string]::IsNullOrWhiteSpace($loc)) {
                    throw "[wardline-install] Fail-closed: HTTP $statusCode redirect missing Location header"
                }
                $nextUri = $null
                if (-not [Uri]::TryCreate($currentUri, $loc, [ref]$nextUri) -or $nextUri.Scheme -ne 'https') {
                    throw "[wardline-install] Fail-closed: blocked insecure non-HTTPS redirect from '$currentUri' to '$loc'"
                }
                if ($hop -eq $maxRedirects) {
                    throw "[wardline-install] Fail-closed: exceeded maximum HTTPS redirects ($maxRedirects) for '$Uri'"
                }
                $currentUri = $nextUri
                continue
            }

            if ($statusCode -lt 200 -or $statusCode -ge 300) {
                throw "[wardline-install] Fail-closed: HTTP $statusCode downloading '$currentUri'"
            }

            $inStream = $resp.GetResponseStream()
            try {
                $outStream = [System.IO.File]::Create($OutFile)
                try {
                    $inStream.CopyTo($outStream)
                } finally {
                    $outStream.Dispose()
                }
            } finally {
                $inStream.Dispose()
            }
            return
        } finally {
            if ($null -ne $resp) {
                $resp.Dispose()
            }
        }
    }
}

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wardline-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempRoot $ArchiveName
    $ChecksumsPath = Join-Path $TempRoot "SHA256SUMS"
    $ExtractDir = Join-Path $TempRoot "extract"

    Write-Output "[wardline-install] Downloading $ArchiveName ($Version)..."
    Invoke-WardlineHttpsDownload -Uri $ArchiveUrl -OutFile $ArchivePath
    Invoke-WardlineHttpsDownload -Uri $ChecksumsUrl -OutFile $ChecksumsPath

    $ExpectedSha = ""
    $Lines = Get-Content -Path $ChecksumsPath -Encoding UTF8
    foreach ($Line in $Lines) {
        $Trimmed = $Line.Trim()
        if ([string]::IsNullOrWhiteSpace($Trimmed)) {
            continue
        }
        if ($Trimmed -match '^([0-9a-fA-F]{64})\s+\*?(\./)?(.+)$') {
            $HashPart = $Matches[1].ToLowerInvariant()
            $FilePart = $Matches[3].Trim()
            if ($FilePart -eq $ArchiveName) {
                $ExpectedSha = $HashPart
                break
            }
        }
    }

    if ($ExpectedSha -notmatch '^[0-9a-f]{64}$') {
        throw "[wardline-install] Fail-closed: no valid SHA-256 entry found for '$ArchiveName' in SHA256SUMS"
    }

    $ActualSha = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "[wardline-install] Fail-closed: SHA-256 mismatch for $ArchiveName (expected=$ExpectedSha actual=$ActualSha)"
    }
    Write-Output "[wardline-install] Verified SHA-256: $ActualSha"

    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    $ExtractRootFull = [System.IO.Path]::GetFullPath($ExtractDir)
    if (-not $ExtractRootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar.ToString())) {
        $ExtractRootFull += [System.IO.Path]::DirectorySeparatorChar
    }

    $AllowedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($AllowedBin in $Binaries) {
        [void]$AllowedSet.Add($AllowedBin)
    }
    $ExtractedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $ZipArchive = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($Entry in $ZipArchive.Entries) {
            $EntryName = $Entry.FullName
            if ([string]::IsNullOrEmpty($EntryName) -or $EntryName.Contains("/") -or $EntryName.Contains("\") -or $EntryName.Contains("..")) {
                continue
            }
            if (-not $AllowedSet.Contains($EntryName)) {
                continue
            }
            $TargetPath = [System.IO.Path]::GetFullPath((Join-Path $ExtractDir $EntryName))
            if (-not $TargetPath.StartsWith($ExtractRootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "[wardline-install] Fail-closed: archive entry '$EntryName' escapes extraction root"
            }
            if (-not $ExtractedSet.Add($EntryName)) {
                throw "[wardline-install] Fail-closed: duplicate archive entry '$EntryName'"
            }
            $EntryStream = $Entry.Open()
            try {
                $FileStream = [System.IO.File]::Create($TargetPath)
                try {
                    $EntryStream.CopyTo($FileStream)
                } finally {
                    $FileStream.Dispose()
                }
            } finally {
                $EntryStream.Dispose()
            }
        }
    } finally {
        $ZipArchive.Dispose()
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $InstallDirItem = Get-Item -Path $InstallDir -Force
    if (($InstallDirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "[wardline-install] Fail-closed: install directory '$InstallDir' is a reparse point/symlink"
    }

    foreach ($BinName in $Binaries) {
        $SrcPath = Join-Path $ExtractDir $BinName
        if (-not (Test-Path -Path $SrcPath -PathType Leaf)) {
            throw "[wardline-install] Fail-closed: expected binary '$BinName' missing from archive"
        }
        $Item = Get-Item -Path $SrcPath -Force
        if (($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "[wardline-install] Fail-closed: reparse point/symlink rejected for '$BinName'"
        }
        $DestPath = Join-Path $InstallDir $BinName
        if (Test-Path -Path $DestPath) {
            $DestItem = Get-Item -Path $DestPath -Force
            if (($DestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "[wardline-install] Fail-closed: destination '$DestPath' is a reparse point/symlink"
            }
            if ($DestItem.PSIsContainer) {
                throw "[wardline-install] Fail-closed: destination '$DestPath' is a directory"
            }
        }
        $StagedPath = Join-Path $InstallDir (".$BinName.install." + [System.Guid]::NewGuid().ToString("N"))
        try {
            Copy-Item -Path $SrcPath -Destination $StagedPath -Force
            Move-Item -Path $StagedPath -Destination $DestPath -Force
        } catch {
            if (Test-Path -Path $StagedPath) {
                Remove-Item -Path $StagedPath -Force -ErrorAction SilentlyContinue
            }
            throw
        }
    }

    Write-Output "[wardline-install] Installed 5 Wardline binaries into ${InstallDir}:"
    foreach ($BinName in $Binaries) {
        Write-Output ("  - " + (Join-Path $InstallDir $BinName))
    }

    $PathEntries = @($env:PATH -split ';') | ForEach-Object { $_.TrimEnd('\') }
    if ($PathEntries -notcontains $InstallDir.TrimEnd('\')) {
        Write-Output "[wardline-install] Add $InstallDir to your PATH:"
        Write-Output "  `$env:PATH = `"$InstallDir;`$env:PATH`""
    }

    Write-Output "[wardline-install] Verify installation with:"
    Write-Output ("  & `"" + (Join-Path $InstallDir "wardline.exe") + "`" doctor --json")
}
finally {
    if (Test-Path -Path $TempRoot) {
        Remove-Item -Path $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
