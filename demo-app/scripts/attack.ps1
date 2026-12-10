# Demo attack scenarios against a running demo app (Windows PowerShell 5.1). Prints status-code tallies.
#   powershell -ExecutionPolicy Bypass -File demo-app\scripts\attack.ps1 [-BaseUrl http://localhost:8080]
param([string]$BaseUrl = "http://localhost:8080")

$ErrorActionPreference = "Stop"
$runId = "{0}{1}" -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), (Get-Random -Maximum 99999)
$appUa = "DemoApp/1.0 okhttp/4.12"

function Get-Status([string]$Url, [hashtable]$Headers) {
    try {
        $r = Invoke-WebRequest -Uri $Url -Headers $Headers -UseBasicParsing -UserAgent $Headers["User-Agent"]
        return [int]$r.StatusCode
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode }
        return 0
    }
}

function Wait-NextSecond {
    $ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $target = ([math]::Floor($ms / 1000) + 1) * 1000 + 50
    Start-Sleep -Milliseconds ($target - $ms)
}

function Show-Tally($codes) {
    $codes | Group-Object | Sort-Object Name | ForEach-Object { "  HTTP {0} : {1}" -f $_.Name, $_.Count }
}

function New-AppHeaders([string]$Device, [string]$Ci) {
    $h = @{
        "X-App-Version" = "1.0.0"; "X-Device-Os" = "ANDROID"; "X-Os-Version" = "14"
        "X-Device-Id" = $Device; "User-Agent" = $appUa
    }
    if ($Ci) { $h["X-Test-Encrypted-Ci"] = $Ci }
    return $h
}

Write-Host "== 1) legitimate app headers, 15 requests in one second, 4 rounds (R01: 10 per second)"
$headers = New-AppHeaders "attack-burst-$runId" $null
$all = @()
foreach ($round in 1..4) {
    Wait-NextSecond
    $codes = foreach ($i in 1..15) { Get-Status "$BaseUrl/api/accounts" $headers }
    Write-Host ("  round {0}: {1}" -f $round, ($codes -join " "))
    $all += $codes
}
Show-Tally $all

Write-Host "== 2) no app headers, curl user agent (R07)"
$codes = foreach ($i in 1..5) { Get-Status "$BaseUrl/api/accounts" @{ "User-Agent" = "curl/8.5.0" } }
Show-Tally $codes

Write-Host "== 3) account enumeration /api/accounts/1..150 at ~8 req/s, ~20s (stays under R01; R05 is MONITOR in the demo, so 200 + events)"
$headers3 = New-AppHeaders "attack-enum-$runId" "attack-ci-$runId"
$codes = foreach ($i in 1..150) { Get-Status "$BaseUrl/api/accounts/$i" $headers3; Start-Sleep -Milliseconds 120 }
Show-Tally $codes

Write-Host ""
Write-Host "Events:  curl.exe -H 'X-Admin-Api-Key: demo-admin-key' -H 'X-Operator-Id: tester' $BaseUrl/internal/detection/events"
