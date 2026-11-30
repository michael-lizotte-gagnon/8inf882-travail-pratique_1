$ErrorActionPreference = 'Stop'

$rangeDirectory = Split-Path -Parent $PSScriptRoot
$snapshotName = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
$snapshot = Join-Path '.\manager\configurations' $snapshotName
$staging = "$snapshot.partial"
$categories = @('abilities', 'adversaries', 'sources', 'objectives', 'planners', 'payloads')

Push-Location $rangeDirectory
try {
    $directories = @(podman compose exec -T caldera find data -maxdepth 1 -type d)
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not list Caldera scenario directories. Make sure Caldera is running.'
    }

    foreach ($category in $categories) {
        if ($directories -notcontains "data/$category") {
            throw "Caldera scenario directory data/$category was not found."
        }
    }

    New-Item -ItemType Directory -Path '.\manager\configurations' -Force | Out-Null
    New-Item -ItemType Directory -Path $staging | Out-Null
    $destination = Join-Path $staging 'data'
    New-Item -ItemType Directory -Path $destination | Out-Null
    foreach ($category in $categories) {
        podman compose cp "caldera:/usr/src/app/data/$category" $destination
        if ($LASTEXITCODE -ne 0) {
            throw "Could not export data/$category. The incomplete snapshot is at $staging."
        }
    }

    $helper = Get-Content -LiteralPath '.\manager\operation-templates.py' -Raw -Encoding UTF8
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($helper))
    $bootstrap = "exec(__import__('base64').b64decode('$encoded'))"
    $templates = @(podman compose exec -T caldera python3 -c $bootstrap export)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not export operation templates. The incomplete snapshot is at $staging."
    }
    Set-Content -LiteralPath (Join-Path $staging 'operations.json') -Value ($templates -join "`n") -Encoding UTF8

    Rename-Item -LiteralPath $staging -NewName $snapshotName
    Write-Host "Caldera scenario export: $((Resolve-Path $snapshot).Path)"
}
finally {
    Pop-Location
}
