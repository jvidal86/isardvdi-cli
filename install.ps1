# Installs isardvdi on Windows (native, no WSL) for the current user, no administrator needed:
#   irm https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.ps1 | iex
# It downloads the latest GitHub Release's isardvdi-windows-<arch>.exe, checks it against the
# release's SHA256SUMS, puts it in %LOCALAPPDATA%\Programs\isardvdi and adds that folder to your
# PATH. Later updates: isardvdi update.
# -SourceDir DIR (or $env:ISARDVDI_INSTALL_SOURCE) installs from a folder holding the .exe and
# SHA256SUMS instead (CI, offline).
# Works in Windows PowerShell 5.1 (the one every Windows 10/11 has) and PowerShell 7.
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$SourceDir = $env:ISARDVDI_INSTALL_SOURCE,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\isardvdi")
)
# Everything runs in its own scope: with 'irm | iex' the settings below would otherwise stay set
# in the user's PowerShell window.
& {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"   # 5.1's progress bar makes big downloads crawl
    # Windows PowerShell 5.1 on older Windows 10 may not offer TLS 1.2, which GitHub requires.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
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
            $rel = Invoke-RestMethod -Uri $api -Headers @{ Accept = "application/vnd.github+json" } -UseBasicParsing
            $tag = $rel.tag_name
            foreach ($name in @($asset, "SHA256SUMS")) {
                $a = $rel.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
                if (-not $a) { throw "Release $tag has no $name." }
                $u = [Uri]$a.browser_download_url
                if ($u.Scheme -ne "https" -or $u.Host -ne "github.com") { throw "Refusing to download from $u" }
                Invoke-WebRequest -Uri $u -OutFile (Join-Path $tmp $name) -UseBasicParsing
            }
        }
        # sha256sum lines: "<hash>  <name>", or "<hash> *<name>" (binary mode).
        $line = Get-Content (Join-Path $tmp "SHA256SUMS") |
            Where-Object { (($_ -split '\s+', 2)[1] -replace '^\*', '') -eq $asset } | Select-Object -First 1
        if (-not $line) { throw "SHA256SUMS doesn't list $asset." }
        $want = ($line -split '\s+')[0].ToLower()
        $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
        if ($got -ne $want) { throw "The download doesn't match its SHA-256 checksum: nothing was installed." }

        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $dest = Join-Path $InstallDir "isardvdi.exe"
        # Older copies moved aside before; one still running (a long tunnel) can't go yet.
        Get-ChildItem -Path $InstallDir -Filter "isardvdi.exe.old*" -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
        $old = $null
        if (Test-Path $dest) {   # a running isardvdi.exe can be renamed, not overwritten
            $old = "$dest.old-" + [DateTime]::UtcNow.Ticks
            Rename-Item $dest (Split-Path $old -Leaf)
        }
        try {
            Move-Item (Join-Path $tmp $asset) $dest
        } catch {   # blocked (an antivirus?): put the old program back
            $why = $_
            if ($old) {
                Remove-Item -Force $dest -ErrorAction SilentlyContinue
                Rename-Item $old "isardvdi.exe"
            }
            throw "Can't put the new isardvdi.exe in place (is an antivirus blocking it?): $why"
        }

        # The user's PATH as stored (REG_EXPAND_SZ: %USERPROFILE%\... entries stay variables).
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
        try {
            $path = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $parts = @($path -split ';' | Where-Object { $_ })
            if ($parts -notcontains $InstallDir) {
                $key.SetValue("Path", (($parts + $InstallDir) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
                # Tell Explorer the environment changed (new terminals get the new PATH): setting a
                # variable through .NET broadcasts it; this one is set and removed at once.
                [Environment]::SetEnvironmentVariable("ISARDVDI_INSTALL_PING", "1", "User")
                [Environment]::SetEnvironmentVariable("ISARDVDI_INSTALL_PING", $null, "User")
                Write-Host "Added $InstallDir to your PATH (open a new terminal to use it)."
            }
        } finally {
            $key.Close()
        }
        Write-Host "isardvdi $tag installed: $dest"
        Write-Host "Next: run 'isardvdi init' in a new terminal."
        Write-Host ""
        Write-Host "Good to know:"
        Write-Host "  - The program is not signed yet, so your antivirus or Windows SmartScreen may warn"
        Write-Host "    about it the first time. It comes from github.com/jvidal86/isardvdi-cli."
        Write-Host "  - Sign in with your own IsardVDI account ('isardvdi init' asks for it)."
        Write-Host "  - 'isardvdi vpn up' needs administrator rights on this computer (Windows asks)."
        Write-Host "    Everything else works without them."
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
