# Downloads and verifies the official unmodified sing-box v1.14.11 Windows x64 binary.
# Placed under core/ and gitignored so the repository stays pure source.

[CmdletBinding()]
param(
    [string]$OutDir = "core",
    [string]$Version = "v1.14.11",
    [string]$ExpectedZipSha256 = "8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405",
    [string]$ExpectedExeSha256 = "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6",
    [string]$Proxy = ""
)

$ErrorActionPreference = "Stop"

$verNum = $Version.TrimStart("v")
$assetName = "sing-box-$verNum-windows-amd64.zip"
$officialUrl = "https://github.com/SagerNet/sing-box/releases/download/$Version/$assetName"
$candidateUrls = @(
    $officialUrl,
    "https://ghfast.top/$officialUrl",
    "https://gh-proxy.com/$officialUrl"
)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$destExe = Join-Path (Resolve-Path $OutDir).Path "sing-box.exe"

if (Test-Path $destExe) {
    $curHash = (Get-FileHash -Algorithm SHA256 $destExe).Hash.ToLowerInvariant()
    if ($curHash -eq $ExpectedExeSha256.ToLowerInvariant()) {
        Write-Host "OK: verified official sing-box $Version already present at $destExe"
        exit 0
    }
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("bypax-fetch-core-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$tmpZip = Join-Path $tmpDir $assetName

try {
    $downloaded = $false
    foreach ($url in $candidateUrls) {
        try {
            Write-Host "Fetching official sing-box $Version from $url ..."
            if ($Proxy) {
                $curlExe = Join-Path $env:SystemRoot "System32\curl.exe"
                if (Test-Path $curlExe) {
                    & $curlExe -fSL --max-time 60 --proxy $Proxy -o $tmpZip $url
                    if ($LASTEXITCODE -ne 0) {
                        throw "curl.exe failed with exit code $LASTEXITCODE"
                    }
                } else {
                    Invoke-WebRequest -Uri $url -OutFile $tmpZip -Proxy $Proxy -TimeoutSec 60 -UseBasicParsing
                }
            } else {
                Invoke-WebRequest -Uri $url -OutFile $tmpZip -TimeoutSec 60 -UseBasicParsing
            }

            $gotZipHash = (Get-FileHash -Algorithm SHA256 $tmpZip).Hash.ToLowerInvariant()
            if ($gotZipHash -ne $ExpectedZipSha256.ToLowerInvariant()) {
                Write-Warning "SHA-256 mismatch from $url (got $gotZipHash); rejecting and trying next source."
                Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue
                continue
            }
            $downloaded = $true
            break
        } catch {
            Write-Warning "Download failed from $url : $($_.Exception.Message)"
            Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue
        }
    }

    if (-not $downloaded) {
        throw "Failed to download and verify official sing-box $Version from all channels."
    }

    Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force
    $extractedExe = Get-ChildItem -Path $tmpDir -Recurse -Filter "sing-box.exe" | Select-Object -First 1
    if (-not $extractedExe) {
        throw "sing-box.exe not found inside $assetName"
    }

    $gotExeHash = (Get-FileHash -Algorithm SHA256 $extractedExe.FullName).Hash.ToLowerInvariant()
    if ($gotExeHash -ne $ExpectedExeSha256.ToLowerInvariant()) {
        throw "Extracted sing-box.exe SHA-256 mismatch: expected $ExpectedExeSha256, got $gotExeHash"
    }

    Copy-Item -Path $extractedExe.FullName -Destination $destExe -Force
    Write-Host "OK: installed verified official sing-box $Version -> $destExe (sha256: $gotExeHash)"
} finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}
