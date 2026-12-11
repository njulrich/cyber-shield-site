# Compares files already in this folder with Tools/SHA256SUMS.
# It does not download anything.
param()
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sums = Join-Path $root 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $sums)) {
    Write-Host 'Tools/SHA256SUMS is missing. Copy the scanner onto the USB stick, write its SHA256 into SHA256SUMS, and run this again.'
    exit 2
}
$failed = $false
foreach ($line in (Get-Content -LiteralPath $sums)) {
    $trim = $line.Trim()
    if (-not $trim -or $trim.StartsWith('#')) { continue }
    $parts = $trim -split '\s+', 2
    if ($parts.Count -lt 2) { continue }
    $expect = $parts[0].ToLower()
    $rel = $parts[1].Trim()
    $path = Join-Path $root $rel
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Host ('MISSING ' + $rel)
        $failed = $true
        continue
    }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
    if ($got -eq $expect) { Write-Host ('OK ' + $rel) }
    else {
        Write-Host ('HASH MISMATCH ' + $rel)
        $failed = $true
    }
}
if ($failed) { exit 1 }
Write-Host 'All listed tool hashes match.'
exit 0
