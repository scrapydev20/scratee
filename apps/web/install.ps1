# Install the `scratee` and `scratee-mcp` binaries on Windows from GitHub Releases.
#
#   irm https://scratee.scrapydev20.com/install.ps1 | iex
#
# Environment variables:
#   SCRATEE_VERSION      Release tag to install, e.g. v0.2.0 (default: latest).
#   SCRATEE_INSTALL_DIR  Where to put the binaries (default: %LOCALAPPDATA%\scratee\bin).
#
# The script downloads one archive and SHA256SUMS.txt from
# https://github.com/scrapydev20/scratee/releases, refuses to install if the
# checksum does not match, and adds the install directory to your user PATH.
# Works in Windows PowerShell 5.1 and PowerShell 7+.

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is much faster without the progress bar
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = 'scrapydev20/scratee'
    $releases = "https://github.com/$repo/releases"
    $target = 'x86_64-pc-windows-msvc'
    $binaries = @('scratee.exe', 'scratee-mcp.exe')

    function Write-Step([string]$Message) { Write-Host "scratee-install: $Message" }

    # Windows on ARM runs the x64 build through emulation.
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if ($arch -notin @('AMD64', 'ARM64')) {
        throw "No prebuilt binary for $arch. Run: cargo install scratee scratee-mcp"
    }

    $tag = $env:SCRATEE_VERSION
    if (-not $tag) {
        try {
            $tag = (Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$repo/releases/latest").tag_name
        } catch {
            throw "Could not find a published release at $releases ($($_.Exception.Message))"
        }
    }
    if (-not $tag.StartsWith('v')) { $tag = "v$tag" }

    $installDir = $env:SCRATEE_INSTALL_DIR
    if (-not $installDir) { $installDir = Join-Path $env:LOCALAPPDATA 'scratee\bin' }

    $archive = "scratee-$target.zip"
    $base = "$releases/download/$tag"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("scratee-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null

    try {
        Write-Step "downloading scratee $tag for $target"
        $zip = Join-Path $tmp $archive
        $sums = Join-Path $tmp 'SHA256SUMS.txt'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $sums

        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sums) {
            $parts = $line -split '\s+', 2
            if ($parts.Count -eq 2 -and $parts[1].TrimStart('*').Trim() -eq $archive) {
                $expected = $parts[0].ToLowerInvariant()
            }
        }
        if (-not $expected) { throw "$archive is not listed in SHA256SUMS.txt for $tag" }
        $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Checksum mismatch for $archive (expected $expected, got $actual). Nothing was installed."
        }
        Write-Step "checksum verified (sha256 $actual)"

        Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        foreach ($bin in $binaries) {
            $src = Join-Path $tmp "scratee-$target\$bin"
            if (-not (Test-Path -LiteralPath $src)) { throw "$bin is missing from $archive" }
            Copy-Item -LiteralPath $src -Destination (Join-Path $installDir $bin) -Force
            Write-Step "installed $(Join-Path $installDir $bin)"
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ } }
    if ($entries -notcontains $installDir) {
        [Environment]::SetEnvironmentVariable('Path', (($entries + $installDir) -join ';'), 'User')
        Write-Step "added $installDir to your user PATH (open a new terminal to pick it up)"
    }
    if (($env:Path -split ';') -notcontains $installDir) { $env:Path = "$env:Path;$installDir" }

    Write-Step 'done. Try: scratee extract build.log --focus-failures --top-k 20 --pretty'
}
