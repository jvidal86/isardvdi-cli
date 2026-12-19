# Installs isardvdi on Windows (native, no WSL) for the current user, no administrator needed:
#   irm https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.ps1 | iex
# It downloads the latest GitHub Release's isardvdi-windows-<arch>.exe, checks it against the
# release's SHA256SUMS, puts it in %LOCALAPPDATA%\Programs\isardvdi and adds that folder to your
# PATH. Later updates: isardvdi update.
# -SourceDir DIR installs from a folder holding the .exe and SHA256SUMS instead (CI, offline).
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$SourceDir = "",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\isardvdi")
)
$ErrorActionPreference = "Stop"
$repo = "jvidal86/isardvdi-cli"

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    "x86"   { if ($env:PROCESSOR_ARCHITEW6432 -eq "AMD64") { "amd64" } else { "386" } }
    default { throw "Unsupported processor: $env:PROCESSOR_ARCHITECTURE" }
}
$asset = "isardvdi-windows-$arch.exe"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("isardvdi-install-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    if ($SourceDir) {
        Copy-Item (Join-Path $SourceDir $asset) $tmp
        Copy-Item (Join-Path $SourceDir "SHA256SUMS") $tmp
        $tag = "local"
    } else {
        if ($Version -notmatch '^(latest|v[0-9][0-9A-Za-z.+-]{0,40})$') { throw "Invalid version: $Version" }
        $api = if ($Version -eq "latest") { "https://api.github.com/repos/$repo/releases/latest" }
               else { "https://api.github.com/repos/$repo/releases/tags/$Version" }
        $rel = Invoke-RestMethod -Uri $api -Headers @{ Accept = "application/vnd.github+json" }
        $tag = $rel.tag_name
        foreach ($name in @($asset, "SHA256SUMS")) {
            $a = $rel.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
            if (-not $a) { throw "Release $tag has no $name." }
            $u = [Uri]$a.browser_download_url
            if ($u.Scheme -ne "https" -or $u.Host -ne "github.com") { throw "Refusing to download from $u" }
            Invoke-WebRequest -Uri $u -OutFile (Join-Path $tmp $name) -UseBasicParsing
        }
    }
    $line = Get-Content (Join-Path $tmp "SHA256SUMS") | Where-Object { ($_ -split '\s+')[1] -eq $asset } | Select-Object -First 1
    if (-not $line) { throw "SHA256SUMS doesn't list $asset." }
    $want = ($line -split '\s+')[0].ToLower()
    $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
    if ($got -ne $want) { throw "The download doesn't match its SHA-256 checksum: nothing was installed." }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $dest = Join-Path $InstallDir "isardvdi.exe"
    if (Test-Path $dest) {                       # a running isardvdi.exe can be renamed, not overwritten
        Remove-Item "$dest.old" -ErrorAction SilentlyContinue
        Rename-Item $dest "$dest.old"
    }
    Move-Item (Join-Path $tmp $asset) $dest

    $path = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @($path -split ';' | Where-Object { $_ })
    if ($parts -notcontains $InstallDir) {
        [Environment]::SetEnvironmentVariable("Path", (($parts + $InstallDir) -join ';'), "User")
        Write-Host "Added $InstallDir to your PATH (open a new terminal to use it)."
    }
    Write-Host "isardvdi $tag installed: $dest"
    Write-Host "Next: run 'isardvdi init' in a new terminal."
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
