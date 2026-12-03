param([string]$Version = "")

& {
    param([string]$Version)

    $DownloadUrl = "https://github.com/sigp/secstant-cli-mcp/releases"

    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    function Get-File([string]$Url, [string]$Path) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path
        } catch {
            throw "downloading $Url failed: $($_.Exception.Message)"
        }
    }

    $base = if ($env:SECSTANT_DOWNLOAD_URL) { $env:SECSTANT_DOWNLOAD_URL } else { $DownloadUrl }
    $base = $base.TrimEnd("/")
    if (-not $base) { throw "no download address is set, set SECSTANT_DOWNLOAD_URL" }
    if ($base -notmatch '^(https://|http://(127\.0\.0\.1|localhost)([:/]|$))') { throw "$base is not an https address" }

    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if (@("AMD64", "ARM64") -notcontains $arch) { throw "no secstant build for Windows on $arch" }
    $asset = "secstant-windows-x64.zip"

    $custom = [bool]$env:SECSTANT_BIN_DIR
    $binDir = if ($custom) { $env:SECSTANT_BIN_DIR } else { Join-Path $HOME ".local\bin" }
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $binDir = (Resolve-Path $binDir).Path
    $target = Join-Path $binDir "secstant.exe"
    $tmp = Join-Path $binDir (".secstant-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null

    try {
        if (-not $Version) { $Version = "$env:SECSTANT_VERSION" }
        if (-not $Version) {
            Get-File "$base/latest/download/VERSION" (Join-Path $tmp "VERSION")
            $Version = "$(Get-Content (Join-Path $tmp "VERSION") -TotalCount 1)".Trim()
        }
        $Version = $Version -replace '^v', ''
        if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$') { throw "'$Version' is not a secstant version" }

        $release = "$base/download/v$Version"
        Get-File "$release/SHA256SUMS" (Join-Path $tmp "SHA256SUMS")
        $line = Get-Content (Join-Path $tmp "SHA256SUMS") | Where-Object { ($_ -split '\s+')[1] -eq $asset } | Select-Object -First 1
        if (-not $line) { throw "secstant $Version has no build for Windows" }
        $expected = ($line -split '\s+')[0]

        $archive = Join-Path $tmp $asset
        Get-File "$release/$asset" $archive
        $actual = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash
        if ($actual -ne $expected) { throw "the checksum of $asset is $($actual.ToLower()), expected $expected" }

        Expand-Archive -Path $archive -DestinationPath $tmp
        $candidate = Join-Path $tmp "secstant.exe"

        $installed = & $candidate --version
        if ($LASTEXITCODE -ne 0 -or -not $installed) { throw "the downloaded secstant does not start on this system" }

        if (@($installed).Count -ne 1 -or $installed -cne "secstant $Version") {
            throw "the downloaded executable does not report secstant $Version (got: $installed)"
        }

        try {
            if ([IO.File]::Exists($target)) {
                [IO.File]::Replace($candidate, $target, [NullString]::Value)
            } else {
                [IO.File]::Move($candidate, $target)
            }
        } catch {
            throw "$target could not be replaced, close the programs that run secstant and run this again: $($_.Exception.Message)"
        }
    } finally {
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Output "Installed $installed at $target"
    $name = "secstant"
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $onPath = ($userPath -split ";") -contains $binDir
    if (-not $onPath -and $custom) {
        Write-Warning "$binDir is not on PATH, add it to use secstant by name"
        $name = "& '" + $target.Replace("'", "''") + "'"
    } elseif (-not $onPath) {
        [Environment]::SetEnvironmentVariable("Path", (@($userPath -split ";" | Where-Object { $_ }) + $binDir) -join ";", "User")
        $env:Path = "$env:Path;$binDir"
        Write-Output "Added $binDir to your PATH, restart other terminals to use it"
    }
    Write-Output "Next, run:"
    Write-Output "  $name login          to sign in"
    Write-Output "  $name mcp install    to set up MCP clients"
} $Version
