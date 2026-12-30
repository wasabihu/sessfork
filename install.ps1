# One-line Windows installer for sessfork-mcp + Companion Extension + Moli (zero Python, zero Node.js, SHA-256 verified).
#
# Usage (download pinned release tag and verify SHA-256 against README.md / GitHub Releases before running):
#   [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
#   $f = Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"
#   Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f
#   # Check (Get-FileHash $f -Algorithm SHA256).Hash matches the published checksum, then run:
#   powershell -NoProfile -ExecutionPolicy Bypass -File $f
#
# Optional environment variables:
#   $env:SESSFORK_VERSION             = "v0.8.2"   # Pinned release by default; set "latest" to query GitHub latest
#   $env:SESSFORK_INSTALL_DIR         = "$env:USERPROFILE\.local\bin"
#   $env:SESSFORK_INSTALL_MOLI        = "1"        # Opt-in to install lexmount/moli if missing
#   $env:SESSFORK_MOLI_INSTALLER_SHA256 = "<sha256>" # Required SHA-256 checksum for moli-installer.ps1
#   $env:SESSFORK_SKIP_MOLI           = "1"        # Skip checking/installing lexmount/moli
#   $env:SESSFORK_SKIP_MCP_SETUP      = "1"        # Skip auto-wiring detected AI client MCP configs

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { $null = $_ }

$Repo = "wasabihu/sessfork"
$InstallDir = if ($env:SESSFORK_INSTALL_DIR) { $env:SESSFORK_INSTALL_DIR.Trim() } else { Join-Path $env:USERPROFILE ".local\bin" }
$ExtDir = Join-Path $env:USERPROFILE ".sessfork\extension"

if ([Environment]::Is64BitOperatingSystem -eq $false) {
    throw "sessfork-mcp requires 64-bit Windows."
}
if ([string]::IsNullOrWhiteSpace($InstallDir) -or $InstallDir.Contains(";")) {
    throw "Invalid SESSFORK_INSTALL_DIR: must be a non-empty path without ';'."
}

$PinnedDefaultVersion = "v0.8.2"
$Version = if ($env:SESSFORK_VERSION) { $env:SESSFORK_VERSION.Trim() } else { $PinnedDefaultVersion }
if ($Version -eq "latest") {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "sessfork-installer" }
    $Version = $Release.tag_name
}
if (-not $Version -or $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$') {
    throw "Invalid release tag '$Version' (expected semantic version tag like v0.8.2)."
}

$Asset = "sessfork-mcp-windows-x64.zip"
$ExtAsset = "sessfork-extension.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"

function Get-ExpectedChecksum {
    param([string]$SumsFile, [string]$AssetName)
    foreach ($Line in Get-Content -Path $SumsFile) {
        if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$' -and $Matches[2].Trim() -eq $AssetName) {
            return $Matches[1].ToLowerInvariant()
        }
    }
    return $null
}

function Add-UserPathDir {
    param([string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir) -or $Dir.Contains(";") -or -not (Test-Path $Dir)) {
        return
    }
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ } } else { @() }
    if ($PathParts -notcontains $Dir) {
        $NewPath = ($PathParts + $Dir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$Dir;$env:Path"
        Write-Host "  + Added $Dir to User PATH"
    }
}

function Find-LocalMoli {
    $cmd = Get-Command "moli.exe" -ErrorAction SilentlyContinue
    if ($cmd -and (Test-Path $cmd.Source)) { return $cmd.Source }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Moli\bin\moli.exe"),
        (Join-Path $env:USERPROFILE ".local\bin\moli.exe"),
        (Join-Path $env:USERPROFILE ".cargo\bin\moli.exe"),
        (Join-Path $env:LOCALAPPDATA "moli\moli.exe")
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    return $null
}

function Wire-OpenCodeFallback {
    param(
        [string]$ConfigPath,
        [string]$BinPath
    )
    $StatePath = Join-Path $env:USERPROFILE ".sessfork\state.json"
    $OutputDir = Join-Path $env:USERPROFILE ".sessfork\playwright-output"
    $ParentDir = Split-Path -Parent $ConfigPath
    if ($ParentDir -and -not (Test-Path $ParentDir)) {
        New-Item -ItemType Directory -Force -Path $ParentDir | Out-Null
    }
    $Doc = [ordered]@{}
    if (Test-Path $ConfigPath) {
        $Raw = Get-Content -Path $ConfigPath -Raw -Encoding UTF8
        if (-not [string]::IsNullOrWhiteSpace($Raw)) {
            $Parsed = $Raw | ConvertFrom-Json
            if ($null -eq $Parsed -or -not ($Parsed -is [System.Management.Automation.PSCustomObject])) {
                throw "Expected JSON object in $ConfigPath"
            }
            foreach ($Prop in $Parsed.PSObject.Properties) {
                $Doc[$Prop.Name] = $Prop.Value
            }
        }
    }
    if (-not $Doc.Contains('$schema')) {
        $Doc['$schema'] = "https://opencode.ai/config.json"
    }
    $McpMap = [ordered]@{}
    if ($Doc.Contains("mcp")) {
        $ExistingMcp = $Doc["mcp"]
        if ($null -eq $ExistingMcp -or -not ($ExistingMcp -is [System.Management.Automation.PSCustomObject])) {
            throw "'mcp' is not a JSON object in $ConfigPath"
        }
        foreach ($Prop in $ExistingMcp.PSObject.Properties) {
            $McpMap[$Prop.Name] = $Prop.Value
        }
    }
    $McpMap["sessfork-moli"] = [ordered]@{
        type    = "local"
        command = @(
            $BinPath,
            "--storage-state=$StatePath",
            "--output-dir=$OutputDir"
        )
        enabled = $true
    }
    $Doc["mcp"] = $McpMap
    $JsonOut = ($Doc | ConvertTo-Json -Depth 10) + "`n"
    $TmpFile = "$ConfigPath.sessfork.tmp"
    [System.IO.File]::WriteAllText($TmpFile, $JsonOut, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -Force $TmpFile $ConfigPath
    Write-Host "Wired MCP server 'sessfork-moli' -> $ConfigPath"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sessfork-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    Write-Host "[1/4] Downloading sessfork-mcp $Version (windows-x64)..."
    $ZipPath = Join-Path $TmpDir $Asset
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $Expected = Get-ExpectedChecksum -SumsFile $SumsPath -AssetName $Asset
    if (-not $Expected) {
        throw "Checksum for $Asset not found in SHA256SUMS.txt"
    }
    $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)"
    }

    $ExtractDir = Join-Path $TmpDir "bin"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DestBin = Join-Path $InstallDir "sessfork-mcp.exe"
    Copy-Item -Path (Join-Path $ExtractDir "sessfork-mcp.exe") -Destination $DestBin -Force
    Add-UserPathDir -Dir $InstallDir
    $VerOut = & $DestBin --version
    Write-Host "  OK: $VerOut -> $DestBin"

    # Download companion extension archive (HTTP 404 = not bundled; any other failure or checksum mismatch aborts).
    $ExtZip = Join-Path $TmpDir $ExtAsset
    $ExtDownloaded = $false
    try {
        Invoke-WebRequest -Uri "$BaseUrl/$ExtAsset" -OutFile $ExtZip -UseBasicParsing
        $ExtDownloaded = $true
    } catch {
        $StatusCode = $null
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
            $StatusCode = [int]$_.Exception.Response.StatusCode
        }
        if ($StatusCode -eq 404) {
            Write-Host "  Note: companion extension archive not bundled in $Version."
        } else {
            throw
        }
    }

    if ($ExtDownloaded) {
        $ExtExpected = Get-ExpectedChecksum -SumsFile $SumsPath -AssetName $ExtAsset
        if (-not $ExtExpected) {
            throw "Checksum for $ExtAsset missing in SHA256SUMS.txt (refusing unverified extension install)"
        }
        $ExtActual = (Get-FileHash -Path $ExtZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ExtActual -ne $ExtExpected) {
            throw "SHA-256 mismatch for $ExtAsset (expected $ExtExpected, got $ExtActual)"
        }
        if (Test-Path $ExtDir) { Remove-Item -Recurse -Force $ExtDir }
        New-Item -ItemType Directory -Force -Path $ExtDir | Out-Null
        Expand-Archive -Path $ExtZip -DestinationPath $ExtDir -Force
        Write-Host "  OK: Companion extension -> $ExtDir"
    }

    Write-Host "[2/4] Checking Moli headless browser engine..."
    $MoliPath = Find-LocalMoli
    if (-not $MoliPath -and $env:SESSFORK_SKIP_MOLI -ne "1") {
        if ($env:SESSFORK_INSTALL_MOLI -eq "1") {
            $MoliUrl = if ($env:SESSFORK_MOLI_INSTALLER_URL) { $env:SESSFORK_MOLI_INSTALLER_URL.Trim() } else { "https://github.com/lexmount/moli/releases/latest/download/moli-installer.ps1" }
            if ($MoliUrl -notmatch '^https://') {
                throw "Refusing non-HTTPS Moli installer URL: $MoliUrl"
            }
            $ExpectedMoliSha = if ($env:SESSFORK_MOLI_INSTALLER_SHA256) { $env:SESSFORK_MOLI_INSTALLER_SHA256.Trim().ToLowerInvariant() } else { "" }
            if (-not $ExpectedMoliSha -and $env:SESSFORK_ALLOW_UNVERIFIED_MOLI -ne "1") {
                throw "Refusing to execute unverified moli-installer.ps1. Provide `$env:SESSFORK_MOLI_INSTALLER_SHA256=<64-hex> (or set `$env:SESSFORK_ALLOW_UNVERIFIED_MOLI='1' explicitly)."
            }
            Write-Host "  Downloading lexmount/moli installer..."
            $MoliInstaller = Join-Path $TmpDir "moli-installer.ps1"
            Invoke-WebRequest -Uri $MoliUrl -OutFile $MoliInstaller -UseBasicParsing
            if ($ExpectedMoliSha) {
                if ($ExpectedMoliSha -notmatch '^[0-9a-f]{64}$') {
                    throw "Invalid SESSFORK_MOLI_INSTALLER_SHA256: expected 64 hex characters."
                }
                $ActualMoliSha = (Get-FileHash -Path $MoliInstaller -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($ActualMoliSha -ne $ExpectedMoliSha) {
                    throw "SHA-256 mismatch for moli-installer.ps1 (expected $ExpectedMoliSha, got $ActualMoliSha)"
                }
            } else {
                Write-Warning "Executing unverified moli-installer.ps1 because SESSFORK_ALLOW_UNVERIFIED_MOLI=1 was set."
            }
            & powershell -NoProfile -ExecutionPolicy RemoteSigned -File $MoliInstaller
            $MoliPath = Find-LocalMoli
        } else {
            Write-Host "  Note: moli.exe not found locally (skipping unverified auto-download of external installer)."
            Write-Host "  Install lexmount/moli manually from https://github.com/lexmount/moli/releases or pass SESSFORK_INSTALL_MOLI=1 + SESSFORK_MOLI_INSTALLER_SHA256=<sha256>."
        }
    }
    if ($MoliPath) {
        Add-UserPathDir -Dir (Split-Path -Parent $MoliPath)
        $MoliVer = & $MoliPath --version
        Write-Host "  OK: $MoliVer -> $MoliPath"
    } else {
        Write-Host "  Skipped Moli auto-install (run moli-installer.ps1 later if needed)."
    }

    Write-Host "[3/4] Registering Chrome/Edge/Brave Native Messaging host (fixed extension ID)..."
    & $DestBin register-host
    if ($LASTEXITCODE -ne 0) {
        throw "sessfork-mcp register-host exited with code $LASTEXITCODE"
    }

    Write-Host "[4/4] Auto-wiring detected AI coding clients..."
    $Wired = @()
    if ($env:SESSFORK_SKIP_MCP_SETUP -ne "1") {
        $ClientTargets = @(
            @{ Name = "Antigravity";        Path = (Join-Path $env:USERPROFILE ".gemini\config\mcp_config.json");      Dir = (Join-Path $env:USERPROFILE ".gemini\config");      Format = "standard"; Cmd = $null },
            @{ Name = "Antigravity Legacy"; Path = (Join-Path $env:USERPROFILE ".gemini\antigravity\mcp_config.json"); Dir = $null;                                             Format = "standard"; Cmd = $null },
            @{ Name = "Gemini CLI";         Path = (Join-Path $env:USERPROFILE ".gemini\settings.json");               Dir = $null;                                             Format = "standard"; Cmd = "gemini" },
            @{ Name = "Cursor";             Path = (Join-Path $env:USERPROFILE ".cursor\mcp.json");                    Dir = (Join-Path $env:USERPROFILE ".cursor");             Format = "standard"; Cmd = $null },
            @{ Name = "Claude Code";        Path = (Join-Path $env:USERPROFILE ".claude.json");                        Dir = $null;                                             Format = "standard"; Cmd = $null },
            @{ Name = "WorkBuddy";          Path = (Join-Path $env:USERPROFILE ".workbuddy\mcp.json");                 Dir = (Join-Path $env:USERPROFILE ".workbuddy");          Format = "standard"; Cmd = $null },
            @{ Name = "Windsurf";           Path = (Join-Path $env:USERPROFILE ".codeium\windsurf\mcp_config.json");   Dir = (Join-Path $env:USERPROFILE ".codeium\windsurf");   Format = "standard"; Cmd = $null },
            @{ Name = "OpenCode";           Path = (Join-Path $env:USERPROFILE ".config\opencode\opencode.json");      Dir = (Join-Path $env:USERPROFILE ".config\opencode");    Format = "opencode"; Cmd = "opencode" }
        )
        foreach ($T in $ClientTargets) {
            $HasCmd = $T.Cmd -and (Get-Command $T.Cmd -ErrorAction SilentlyContinue)
            $Exists = (Test-Path $T.Path) -or ($T.Dir -and (Test-Path $T.Dir)) -or $HasCmd
            if ($Exists) {
                if ($T.Format -eq "opencode") {
                    # Prefer native Rust `--format opencode`; fall back cleanly on pre-0.2.2 binaries without triggering PS 5.1 NativeCommandError.
                    $PrevEAP = $ErrorActionPreference
                    $SetupExit = 2
                    try {
                        $ErrorActionPreference = "Continue"
                        & $DestBin setup --format opencode --mcp-file $T.Path 2>&1 | Out-Null
                        $SetupExit = $LASTEXITCODE
                    } finally {
                        $ErrorActionPreference = $PrevEAP
                    }
                    if ($SetupExit -eq 0) {
                        Write-Host "Wired MCP server 'sessfork-moli' -> $($T.Path)"
                        $Wired += "$($T.Name) ($($T.Path))"
                    } elseif ($SetupExit -eq 2) {
                        try {
                            Wire-OpenCodeFallback -ConfigPath $T.Path -BinPath $DestBin
                            $Wired += "$($T.Name) ($($T.Path))"
                        } catch {
                            Write-Host "  Warning: skipped $($T.Name) ($($T.Path)): $($_.Exception.Message)"
                        }
                    } else {
                        Write-Host "  Warning: skipped $($T.Name) ($($T.Path)) due to setup exit code $SetupExit"
                    }
                } else {
                    & $DestBin setup --mcp-file $T.Path
                    if ($LASTEXITCODE -eq 0) {
                        $Wired += "$($T.Name) ($($T.Path))"
                    } else {
                        Write-Host "  Warning: skipped $($T.Name) ($($T.Path)) due to setup exit code $LASTEXITCODE"
                    }
                }
            }
        }
        $CodexCmd = Get-Command "codex" -ErrorAction SilentlyContinue
        if ($CodexCmd) {
            $CodexState = Join-Path $env:USERPROFILE ".sessfork\state.json"
            $CodexOutDir = Join-Path $env:USERPROFILE ".sessfork\playwright-output"
            $PrevEAP = $ErrorActionPreference
            $CodexExit = 1
            try {
                $ErrorActionPreference = "Continue"
                & $CodexCmd.Source mcp add sessfork-moli -- $DestBin "--storage-state=$CodexState" "--output-dir=$CodexOutDir" 2>&1 | Out-Null
                $CodexExit = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $PrevEAP
            }
            if ($CodexExit -eq 0) {
                Write-Host "Wired MCP server 'sessfork-moli' -> Codex CLI (codex mcp add)"
                $Wired += "Codex CLI"
            } else {
                Write-Host "  Warning: skipped Codex CLI due to codex mcp add exit code $CodexExit"
            }
        }
    }
    if ($Wired.Count -eq 0) {
        Write-Host '  No pre-existing MCP config detected. Wire manually anytime via:'
        Write-Host '    sessfork-mcp setup --mcp-file "$env:USERPROFILE\.cursor\mcp.json"'
        Write-Host '    sessfork-mcp setup --mcp-file "$env:USERPROFILE\.config\opencode\opencode.json"'
    }

    $ClipboardNote = ""
    if ($ExtDownloaded) {
        try {
            Set-Clipboard -Value $ExtDir
            $ClipboardNote = " (path copied to clipboard - just press Ctrl+V + Enter!)"
        } catch {
            $null = $_
        }
    }

    Write-Host ""
    Write-Host "All set! Only 1 quick browser step left:"
    Write-Host "  - Microsoft Edge (1-click Store, no Developer Mode needed):"
    Write-Host "      https://microsoftedge.microsoft.com/addons/detail/gfjpmefbcbenccjlmakaalgnmkpbageo"
    Write-Host "  - Chrome / Brave (Load unpacked):"
    Write-Host "      Open chrome://extensions, enable Developer mode, click 'Load unpacked' and select: $ExtDir$ClipboardNote"
    Write-Host "  Then click the sessfork icon on any logged-in site -> Fork This Site."
} finally {
    if (Test-Path $TmpDir) { Remove-Item -Recurse -Force $TmpDir }
}
