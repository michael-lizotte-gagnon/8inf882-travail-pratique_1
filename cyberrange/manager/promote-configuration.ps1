param(
    [string]$Snapshot,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$configurations = Join-Path $PSScriptRoot 'configurations'
$baseline = Join-Path $PSScriptRoot 'baseline'
$categories = @('abilities', 'adversaries', 'sources', 'objectives', 'planners', 'payloads')

if (-not (Test-Path -LiteralPath $configurations -PathType Container)) {
    throw 'No Caldera configuration snapshots found.'
}

if ($Snapshot) {
    if ($Snapshot -notmatch '^\d{8}-\d{6}-[0-9a-f]{8}$') {
        throw 'Snapshot must be a snapshot folder name under manager\configurations.'
    }
    $snapshotPath = Join-Path $configurations $Snapshot
    if (-not (Test-Path -LiteralPath $snapshotPath -PathType Container)) {
        throw "Snapshot not found: $Snapshot"
    }
}
else {
    $latest = Get-ChildItem -LiteralPath $configurations -Directory |
        Where-Object { $_.Name -match '^\d{8}-\d{6}-[0-9a-f]{8}$' } |
        Sort-Object CreationTimeUtc, Name -Descending |
        Select-Object -First 1
    if (-not $latest) {
        throw 'No completed Caldera configuration snapshots found.'
    }
    $snapshotPath = $latest.FullName
}

foreach ($category in $categories) {
    if (-not (Test-Path -LiteralPath (Join-Path $snapshotPath "data\$category") -PathType Container)) {
        throw "Snapshot is incomplete: missing data\$category in $snapshotPath."
    }
}

if ((Test-Path -LiteralPath $baseline) -and -not $Force) {
    throw 'A baseline already exists. Use -Force to replace it, including any local changes.'
}

$id = [guid]::NewGuid().ToString('N')
$staging = Join-Path $PSScriptRoot "baseline.$id.partial"
$backup = Join-Path $PSScriptRoot "baseline.$id.backup"
$backedUp = $false
try {
    Copy-Item -LiteralPath $snapshotPath -Destination $staging -Recurse -Force
    $emptyCategories = @(
        foreach ($category in $categories) {
            $files = Get-ChildItem -LiteralPath (Join-Path $staging "data\$category") -File -Recurse -Force
            if (-not $files) {
                $category
            }
        }
    )
    ConvertTo-Json -InputObject $emptyCategories |
        Set-Content -LiteralPath (Join-Path $staging 'empty-categories.json') -Encoding UTF8
    if (Test-Path -LiteralPath $baseline) {
        Move-Item -LiteralPath $baseline -Destination $backup
        $backedUp = $true
    }
    try {
        Move-Item -LiteralPath $staging -Destination $baseline
    }
    catch {
        if ($backedUp) {
            Move-Item -LiteralPath $backup -Destination $baseline
            $backedUp = $false
        }
        throw
    }
    if ($backedUp) {
        Remove-Item -LiteralPath $backup -Recurse -Force
        $backedUp = $false
    }
}
finally {
    if (Test-Path -LiteralPath $staging) {
        Remove-Item -LiteralPath $staging -Recurse -Force
    }
}

Write-Host "Promoted $([IO.Path]::GetFileName($snapshotPath)) to $baseline"
Write-Warning 'The baseline is not ignored by Git. Review all files for passwords and other sensitive data before committing.'
