param([string]$BaseUrl = "http://127.0.0.1:8080")
$ErrorActionPreference = 'Stop'
if ($BaseUrl -notmatch '^https://|^http://(localhost|127\.0\.0\.1)(:\d+)?$') {
    throw 'Use HTTPS or a loopback server'
}
$writer = $env:JINK_WRITER
$reader = $env:JINK_READER
$auditor = $env:JINK_AUDITOR
if (-not ($writer -and $reader -and $auditor)) {
    $config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '.env') -Raw | ConvertFrom-StringData
    $writer = $config.JINK_WRITER
    $reader = $config.JINK_READER
    $auditor = $config.JINK_AUDITOR
}
$key = 'demo-' + [guid]::NewGuid().ToString('N')
$url = "$BaseUrl/v1/cache/$key"
$writeHeaders = @{ Authorization = "Bearer $writer" }
$first = Invoke-RestMethod $url -Method Put -Headers $writeHeaders -ContentType application/json -Body '{"value":"hello","version":0,"mode":"static"}'
$change = @{version=$first.version;mode='dynamic';ttl_seconds=60} | ConvertTo-Json
$second = Invoke-RestMethod $url -Method Patch -Headers $writeHeaders -ContentType application/json -Body $change
$entry = Invoke-RestMethod $url -Headers @{ Authorization = "Bearer $reader" }
$check = "$BaseUrl/v1/audit/${key}?version=$($first.version)&signature=$($first.signature)"
$audit = Invoke-RestMethod $check -Headers @{ Authorization = "Bearer $auditor" }
if ($entry.value -ne 'hello' -or $entry.mode -ne 'dynamic' -or $entry.version -ne 2 -or -not $audit.verified -or $audit.events.Count -ne 2 -or $audit.events[1].signature -ne $second.signature) {
    throw 'Cache or checkpoint verification failed'
}
[pscustomobject]@{ Key=$key; Mode=$entry.mode; Version=$entry.version; Verified=$audit.verified; Events=$audit.events.Count }
