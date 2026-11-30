[CmdletBinding(DefaultParameterSetName = 'Snapshot')]
param(
    [Parameter(ParameterSetName = 'Snapshot')]
    [string]$Snapshot,
    [Parameter(Mandatory, ParameterSetName = 'Baseline')]
    [switch]$Baseline
)

$ErrorActionPreference = 'Stop'

$rangeDirectory = Split-Path -Parent $PSScriptRoot
$configurations = '.\manager\configurations'
$categories = @('abilities', 'adversaries', 'sources', 'objectives', 'planners', 'payloads')

Push-Location $rangeDirectory
try {
    if ($Baseline) {
        $snapshotPath = '.\manager\baseline'
        if (-not (Test-Path -LiteralPath $snapshotPath -PathType Container)) {
            throw 'No Caldera baseline found.'
        }
    }
    elseif (-not (Test-Path -LiteralPath $configurations -PathType Container)) {
        throw 'No Caldera configuration snapshots found.'
    }
    elseif ($Snapshot) {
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
        $snapshotPath = Join-Path $configurations $latest.Name
    }

    $dataPath = Join-Path $snapshotPath 'data'
    $emptyCategories = @()
    $emptyCategoriesPath = Join-Path $snapshotPath 'empty-categories.json'
    if ($Baseline -and (Test-Path -LiteralPath $emptyCategoriesPath -PathType Leaf)) {
        $emptyCategories = @(Get-Content -LiteralPath $emptyCategoriesPath -Raw -Encoding UTF8 | ConvertFrom-Json)
    }
    foreach ($category in $categories) {
        if (-not (Test-Path -LiteralPath (Join-Path $dataPath $category) -PathType Container) -and
            -not ($Baseline -and $emptyCategories -contains $category)) {
            throw "Snapshot is incomplete: missing data\$category in $snapshotPath."
        }
    }

    podman compose exec -T caldera test -d /usr/src/app/data
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not access Caldera data. Make sure Caldera is running.'
    }

    $templatesPath = Join-Path $snapshotPath 'operations.json'
    $hasTemplates = Test-Path -LiteralPath $templatesPath -PathType Leaf
    if ($hasTemplates) {
        $helper = Get-Content -LiteralPath '.\manager\operation-templates.py' -Raw -Encoding UTF8
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($helper))
        $bootstrap = "exec(__import__('base64').b64decode('$encoded'))"
        Get-Content -LiteralPath $templatesPath -Raw -Encoding UTF8 |
            podman compose exec -T caldera python3 -c $bootstrap validate
        if ($LASTEXITCODE -ne 0) {
            throw 'Operation templates are invalid; no files were imported.'
        }
    }
    else {
        Write-Warning 'This snapshot has no operation templates; only scenario files will be imported.'
    }

    foreach ($category in $categories | Where-Object { $_ -ne 'payloads' }) {
        $source = Join-Path $dataPath $category
        if (-not (Test-Path -LiteralPath $source -PathType Container)) {
            continue
        }
        podman compose cp $source 'caldera:/usr/src/app/data/'
        if ($LASTEXITCODE -ne 0) {
            throw "Could not import data/$category; earlier files may already have been copied."
        }
    }

    $payloads = '.\manager\payloads'
    New-Item -ItemType Directory -Path $payloads -Force | Out-Null
    $sourcePayloads = Join-Path $dataPath 'payloads'
    if (Test-Path -LiteralPath $sourcePayloads -PathType Container) {
        Get-ChildItem -LiteralPath $sourcePayloads -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $payloads -Recurse -Force
        }
    }

    podman compose restart caldera
    if ($LASTEXITCODE -ne 0) {
        throw 'Files were imported, but Caldera could not be restarted.'
    }

    if ($hasTemplates) {
        Get-Content -LiteralPath $templatesPath -Raw -Encoding UTF8 |
            podman compose exec -T caldera python3 -c $bootstrap import
        if ($LASTEXITCODE -ne 0) {
            throw 'Scenario files were imported, but operation template import failed.'
        }
    }

    Write-Host "Caldera scenario import: $((Resolve-Path $snapshotPath).Path)"
}
finally {
    Pop-Location
}
