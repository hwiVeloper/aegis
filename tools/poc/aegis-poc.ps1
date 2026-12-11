# aegis POC 공격 점검 도구 (Windows PowerShell 5.1 이상). aegis-poc.sh 와 같은 시나리오를 curl.exe 로 실행합니다.
# 사용법: powershell -ExecutionPolicy Bypass -File aegis-poc.ps1 [-Config 파일] [-Yes] [시나리오...]  (또는 aegis-poc.bat)
# 이 파일은 PowerShell 5.1 이 한글을 읽을 수 있도록 UTF-8(BOM 포함)으로 저장합니다.
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Config = '',
    [switch]$Yes,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Scenario
)
$ErrorActionPreference = 'Stop'
# PowerShell 5.1 은 param 기본값에서 $PSScriptRoot 를 비워 두므로 여기서 정한다
if (-not $Config) { $Config = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'poc.env' }
$AllScenarios = @('normal', 'r07', 'r01', 'r05', 'r06', 'r02', 'r03', 'r04', 'r01u', 'esc')
$Titles = [ordered]@{
    normal = '정상 사용자 오탐 확인 (1~4초 간격, 15건)'
    r07    = 'R07 필수 헤더 누락, curl, 헤드리스 User-Agent'
    r01    = 'R01 1초 버스트 - 디바이스 기준 (4라운드)'
    r01u   = 'R01 1초 버스트 - 고객 기준 (2라운드, 토큰 필요)'
    r02    = 'R02 1분 지속 호출 - 디바이스 기준 (약 40초)'
    r03    = 'R03 같은 IP, 디바이스를 바꿔 가며 호출 (약 40초)'
    r04    = 'R04 조회 API 대량 호출 - 고객 기준 (토큰 필요)'
    r05    = 'R05 순차 열거 + 서로 다른 ID 대량 조회 (약 20초)'
    r06    = 'R06 일정한 간격의 기계적 호출 (0.5초 간격, 약 13초)'
    esc    = '단계 상승: 경고 -> 429 -> 임시 차단 -> 장기 차단'
}

function Show-Usage {
    Write-Host '사용법: aegis-poc.bat [-Config 설정파일] [-Yes] [시나리오...]'
    Write-Host ''
    Write-Host '  시나리오  all(기본) | normal r07 r01 r05 r06 r02 r03 r04 r01u esc 중 여러 개'
    Write-Host '  list      시나리오 목록'
    Write-Host '  -Config   설정 파일(기본: 스크립트 옆 poc.env)'
    Write-Host '  -Yes      시작 전 확인을 묻지 않음'
}

$selected = New-Object System.Collections.Generic.List[string]
foreach ($a in @($Scenario)) {
    if (-not $a) { continue }
    switch ($a) {
        { $_ -in '-h', '--help', 'help' } { Show-Usage; exit 0 }
        'list' { foreach ($k in $Titles.Keys) { Write-Host ('  {0,-7} {1}' -f $k, $Titles[$k]) }; exit 0 }
        'all' { $AllScenarios | ForEach-Object { $selected.Add($_) } }
        default {
            if ($Titles.Contains($a)) { $selected.Add($a) }
            else { Write-Host "알 수 없는 시나리오: $a"; Show-Usage; exit 2 }
        }
    }
}
if ($selected.Count -eq 0) { $AllScenarios | ForEach-Object { $selected.Add($_) } }

# ---------------------------------------------------------------- 설정
$cfg = [ordered]@{
    TARGET_URL = 'http://localhost:8080'; API_PATH = '/api/accounts'; R04_PATH = '/api/transactions'
    ENUM_PATH_TEMPLATE = '/api/accounts/{id}'; ENUM_START = '1000'; APP_HEADERS = ''
    DEVICE_ID_HEADER = 'X-Device-Id'; APP_USER_AGENT = 'PocApp/1.0 okhttp/4.12'
    AUTH_HEADER_NAME = 'Authorization'; AUTH_HEADER_VALUE = ''
    R01_THRESHOLD = '10'; R02_THRESHOLD = '300'; R03_THRESHOLD = '600'; R04_THRESHOLD = '2000'
    R04_MAX_REQUESTS = '500'; R05_THRESHOLD = '100'; R05_SEQ_THRESHOLD = '20'; R06_SAMPLES = '20'
    ESC_ROUNDS = '8'; ESC_MAX_WAIT = '30'; APP_LOG_FILE = ''
}
$numeric = @('ENUM_START', 'R01_THRESHOLD', 'R02_THRESHOLD', 'R03_THRESHOLD', 'R04_THRESHOLD', 'R04_MAX_REQUESTS',
    'R05_THRESHOLD', 'R05_SEQ_THRESHOLD', 'R06_SAMPLES', 'ESC_ROUNDS', 'ESC_MAX_WAIT')
if (-not (Test-Path -LiteralPath $Config)) {
    Write-Host "설정 파일이 없습니다: $Config (poc.env.example 을 poc.env 로 복사해 고치세요)"; exit 2
}
foreach ($line in (Get-Content -LiteralPath $Config -Encoding UTF8)) {
    $t = $line.Trim()
    if ($t -eq '' -or $t.StartsWith('#')) { continue }
    $i = $t.IndexOf('=')
    if ($i -lt 1) { continue }
    $key = $t.Substring(0, $i).Trim(); $val = $t.Substring($i + 1).Trim()
    if (-not $cfg.Contains($key)) { Write-Host "알 수 없는 설정을 무시합니다: $key"; continue }
    if ($numeric -contains $key -and $val -notmatch '^\d+$') { Write-Host "$key 는 0 이상의 정수여야 합니다: $val"; exit 2 }
    $cfg[$key] = $val
}
foreach ($k in $numeric) { $cfg[$k] = [int]$cfg[$k] }
$cfg.TARGET_URL = $cfg.TARGET_URL.TrimEnd('/')
$HasAuth = ($cfg.AUTH_HEADER_VALUE -ne '' -and $cfg.AUTH_HEADER_NAME -ne '')

# ---------------------------------------------------------------- 준비
$Curl = Join-Path $env:SystemRoot 'System32\curl.exe'
if (-not (Test-Path -LiteralPath $Curl)) {
    $c = Get-Command curl.exe -ErrorAction SilentlyContinue
    if (-not $c) { Write-Host 'curl.exe 가 필요합니다(Windows 10 1803 이상에 기본 포함).'; exit 2 }
    $Curl = $c.Source
}
$verLine = (& $Curl --version | Select-Object -First 1)
$ver = [version](($verLine -split ' ')[1] -replace '[^0-9.].*$', '')
if ($ver -lt [version]'7.84') { Write-Host "curl $ver 은 너무 오래됐습니다. 7.84 이상이 필요합니다(--rate, --parallel)."; exit 2 }

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ('aegis-poc-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp | Out-Null
$Utf8 = New-Object System.Text.UTF8Encoding $false
$AppH = Join-Path $Tmp 'app.h'
$appLines = @($cfg.APP_HEADERS -split '\|' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
[IO.File]::WriteAllLines($AppH, [string[]]$appLines, $Utf8)
$AuthH = Join-Path $Tmp 'auth.h'
[IO.File]::WriteAllLines($AuthH, [string[]]@("$($cfg.AUTH_HEADER_NAME): $($cfg.AUTH_HEADER_VALUE)"), $Utf8)
$Body = Join-Path $Tmp 'body'

$RunId = (Get-Date).ToString('yyyyMMddHHmmss')
$Rand = New-Object System.Random
function Get-NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Wait-Ms([long]$ms) { if ($ms -gt 0) { Start-Sleep -Milliseconds $ms } }
# 다음 초 경계 + 50ms 까지 기다린다(1초 창이 버스트 중간에 바뀌지 않게)
function Wait-Second { $t = Get-NowMs; Wait-Ms (1050 - $t % 1000) }
# 길이 w초인 고정 창 안에 need초가 더 남아 있지 않으면 다음 창 시작까지 기다린다(이 PC 시계 기준)
function Wait-Window([long]$w, [long]$need) {
    $t = Get-NowMs; $left = $w - [math]::Floor($t / 1000) % $w
    if ($left -lt $need + 3) {
        Write-Host "  ${w}초 창 경계까지 ${left}초 기다립니다"
        Wait-Ms ($w * 1000 - $t % ($w * 1000) + 1000)
    }
}
function Get-Tag([string]$s) { "aegis-poc/$RunId-$s" }
function Get-AppUa([string]$s) { "$($cfg.APP_USER_AGENT) $(Get-Tag $s)" }
function Get-EnumUrl([long]$id) { $cfg.TARGET_URL + $cfg.ENUM_PATH_TEMPLATE.Replace('{id}', [string]$id) }

# 요청 옵션: UA, 디바이스 ID(없으면 $null), 토큰 사용, 앱 헤더 사용
function New-Opts([string]$ua, [string]$dev, [bool]$auth, [bool]$app) {
    $o = @('-s', '--max-time', '15', '-A', $ua)
    if ($app -and $appLines.Count -gt 0) { $o += @('-H', "@$AppH") }
    if ($dev) { $o += @('-H', "$($cfg.DEVICE_ID_HEADER): $dev") }
    if ($auth) { $o += @('-H', "@$AuthH") }
    , $o
}
function Invoke-Curl([string[]]$a) { @(& $Curl @a | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' }) }
# URL 들을 동시에 보낸다
function Send-BurstUrls([string[]]$o, [string[]]$urls) {
    $a = $o + @('--parallel', '--parallel-immediate', '--parallel-max', '50', '-w', '%{http_code}\n')
    foreach ($u in $urls) { $a += @('-o', 'NUL', $u) }
    Invoke-Curl $a
}
# 같은 URL n건을 동시에 보낸다
function Send-Burst([string[]]$o, [int]$n, [string]$url) { Send-BurstUrls $o @(1..$n | ForEach-Object { $url }) }
# 디바이스 ID 를 바꿔 가며 n건을 동시에 보낸다(R03)
function Send-BurstDevices([int]$n, [string]$url, [string]$prefix, [string]$ua) {
    $a = @('--parallel', '--parallel-immediate', '--parallel-max', '50')
    for ($i = 0; $i -lt $n; $i++) {
        if ($i -gt 0) { $a += '--next' }
        $a += @('-s', '--max-time', '15', '-A', $ua, '-o', 'NUL', '-w', '%{http_code}\n')
        if ($appLines.Count -gt 0) { $a += @('-H', "@$AppH") }
        $a += @('-H', "$($cfg.DEVICE_ID_HEADER): $prefix-$i", $url)
    }
    Invoke-Curl $a
}
# 정해진 속도(예: 2/s)로 URL 들을 차례로 보낸다
function Send-Paced([string[]]$o, [string]$rate, [string[]]$urls) {
    $a = $o + @('--rate', $rate, '-w', '%{http_code}\n')
    foreach ($u in $urls) { $a += @('-o', 'NUL', $u) }
    Invoke-Curl $a
}
function Get-Tally($codes) {
    $g = @($codes | Where-Object { $_ } | Group-Object | Sort-Object Name)
    if ($g.Count -eq 0) { return '' }
    ($g | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '  '
}

# ---------------------------------------------------------------- 결과 기록
$Results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$s, [string]$codes, [string]$mon, [string]$enf) {
    $Results.Add([pscustomobject]@{ S = $s; Codes = $codes; Mon = $mon; Enf = $enf })
}
function Get-Evidence([string]$s) {
    $tag = Get-Tag $s
    # 증적 줄에서 User-Agent 바로 뒤가 ", method=" 이므로 r01 이 r01u 를 잡지 않는다
    $needle = "$tag, method="
    if (-not $cfg.APP_LOG_FILE) { return "(APP_LOG_FILE 미지정) findstr /C:`"$tag`" <앱 로그>" }
    if (-not (Test-Path -LiteralPath $cfg.APP_LOG_FILE)) { return "(로그 파일을 읽을 수 없음: $($cfg.APP_LOG_FILE))" }
    $hits = @(Get-Content -LiteralPath $cfg.APP_LOG_FILE -Encoding UTF8 |
            Where-Object { $_.Contains('detection event (no evidence DB)') -and $_.Contains($needle) } |
            ForEach-Object { if ($_ -match 'dimension=([A-Z]+),.*ruleId=(R0[1-7]),') { "$($Matches[2])/$($Matches[1])" } })
    if ($hits.Count -eq 0) { return '없음' }
    Get-Tally $hits
}

# ---------------------------------------------------------------- 시나리오
function Invoke-Normal {
    $o = New-Opts (Get-AppUa 'normal') "poc-$RunId-normal" $HasAuth $true
    $codes = @(); $id = $cfg.ENUM_START
    for ($i = 1; $i -le 15; $i++) {
        switch ($i % 3) {
            0 { $url = $cfg.TARGET_URL + $cfg.API_PATH }
            1 { $url = $cfg.TARGET_URL + $cfg.R04_PATH }
            2 { $id += 7 + $Rand.Next(40); $url = Get-EnumUrl $id }
        }
        $codes += Invoke-Curl ($o + @('-o', 'NUL', '-w', '%{http_code}', $url))
        Write-Host -NoNewline '.'
        Wait-Ms (1000 + $Rand.Next(3000))
    }
    Write-Host ''
    Add-Result 'normal' (Get-Tally $codes) '앱 응답 그대로, 증적 없음' '앱 응답 그대로, 증적 없음(있으면 오탐)'
}

function Invoke-R07 {
    $url = $cfg.TARGET_URL + $cfg.API_PATH
    $o = New-Opts (Get-AppUa 'r07') $null $false $false
    $c1 = @(1..3 | ForEach-Object { Invoke-Curl ($o + @('-o', 'NUL', '-w', '%{http_code}', $url)) })
    Write-Host "  필수 헤더 없음 : $(Get-Tally $c1)"
    $o = New-Opts "curl/8.5.0 $(Get-Tag 'r07')" "poc-$RunId-r07-curl" $false $true
    $c2 = @(1..3 | ForEach-Object { Invoke-Curl ($o + @('-o', 'NUL', '-w', '%{http_code}', $url)) })
    Write-Host "  curl UA        : $(Get-Tally $c2)"
    $o = New-Opts "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/126.0.0.0 Safari/537.36 $(Get-Tag 'r07')" `
        "poc-$RunId-r07-headless" $false $true
    $c3 = @(1..3 | ForEach-Object { Invoke-Curl ($o + @('-o', 'NUL', '-w', '%{http_code}', $url)) })
    Write-Host "  HeadlessChrome : $(Get-Tally $c3)"
    Add-Result 'r07' (Get-Tally ($c1 + $c2 + $c3)) `
        '앱 응답 그대로, 증적 R07/IP 1건(헤더 누락) + R07/DEVICE 2건(curl, 헤드리스)' `
        '주체마다 첫 위반은 경고(응답 그대로), 1시간 안에 다시 위반하면 429'
}

function Invoke-R01([string]$s) {
    $rounds = 4; $auth = $false
    if ($s -eq 'r01u') { $rounds = 2; $auth = $true }
    $o = New-Opts (Get-AppUa $s) "poc-$RunId-$s" $auth $true
    $n = $cfg.R01_THRESHOLD + 5; $all = @()
    for ($r = 1; $r -le $rounds; $r++) {
        Wait-Second
        $codes = Send-Burst $o $n ($cfg.TARGET_URL + $cfg.API_PATH)
        Write-Host "  라운드 ${r}: $(Get-Tally $codes)"
        $all += $codes
    }
    if ($s -eq 'r01') {
        Add-Result 'r01' (Get-Tally $all) '앱 응답 그대로, 증적 R01/DEVICE 라운드마다 1건(4건)' `
            '1라운드 경고(응답 그대로), 2라운드부터 라운드마다 초과분 약 5건 429. 디바이스는 429까지만'
    } else {
        Add-Result 'r01u' (Get-Tally $all) '앱 응답 그대로, 증적 R01/USER 와 R01/DEVICE 각 2건' `
            '1라운드 경고, 2라운드 초과분 429(같은 고객의 1시간 내 위반이 더 있으면 더 일찍)'
    }
}

function Invoke-R02 {
    $b = [math]::Max(1, [math]::Min(8, $cfg.R01_THRESHOLD - 2))
    $total = $cfg.R02_THRESHOLD + 20; $secs = [math]::Ceiling($total / $b)
    if ($secs -gt 55) { Write-Host "  주의: 초당 ${b}건으로 ${total}건을 60초 창 안에 다 보내지 못합니다(R01 을 피하려고 속도를 제한)." }
    Write-Host "  초당 ${b}건 x ${secs}초 = 약 ${total}건"
    Wait-Window 60 $secs
    $o = New-Opts (Get-AppUa 'r02') "poc-$RunId-r02" $false $true
    $all = @()
    for ($i = 1; $i -le $secs; $i++) {
        Wait-Second
        $all += Send-Burst $o $b ($cfg.TARGET_URL + $cfg.API_PATH)
        Write-Host -NoNewline '.'
    }
    Write-Host ''
    Add-Result 'r02' (Get-Tally $all) '앱 응답 그대로, 증적 R02/DEVICE 1건' `
        '이 디바이스의 첫 위반이면 경고(응답 그대로), 이미 위반이 있었다면 초과분 429'
}

function Invoke-R03 {
    $total = $cfg.R03_THRESHOLD + 20; $b = 16
    if ([math]::Ceiling($total / $b) -gt 45) { $b = [math]::Ceiling($total / 45) }
    $secs = [math]::Ceiling($total / $b)
    Write-Host "  초당 ${b}건(요청마다 다른 디바이스) x ${secs}초 = 약 ${total}건"
    Wait-Window 60 $secs
    $all = @()
    for ($i = 1; $i -le $secs; $i++) {
        Wait-Second
        $all += Send-BurstDevices $b ($cfg.TARGET_URL + $cfg.API_PATH) "poc-$RunId-r03-$i" (Get-AppUa 'r03')
        Write-Host -NoNewline '.'
    }
    Write-Host ''
    Add-Result 'r03' (Get-Tally $all) '앱 응답 그대로, 증적 R03/IP 1건' `
        '이 IP 의 첫 위반이면 경고, 반복하면 429 와 IP 임시 차단(시험 PC 의 IP 가 실제로 막힘)'
}

function Invoke-R04 {
    $total = $cfg.R04_THRESHOLD + 5
    if ($total -gt $cfg.R04_MAX_REQUESTS) {
        Write-Host "  건너뜀: ${total}건이 R04_MAX_REQUESTS($($cfg.R04_MAX_REQUESTS))보다 많습니다."
        Write-Host '  테스트 환경에서 aegis.rules.R04.threshold 를 30 처럼 낮추고 poc.env 의 R04_THRESHOLD 도 같게 두세요.'
        Add-Result 'r04' '건너뜀' '-' '-'
        return
    }
    $rate = [math]::Max(1, [math]::Min(8, $cfg.R01_THRESHOLD - 2))
    $secs = [math]::Ceiling($total / $rate)
    Write-Host "  초당 ${rate}건 x ${secs}초 = ${total}건 ($($cfg.R04_PATH))"
    Wait-Window 86400 $secs
    $o = New-Opts (Get-AppUa 'r04') "poc-$RunId-r04" $true $true
    # 1초마다 몰아 보낸다: 일정한 간격으로 보내면 R06 까지 함께 걸린다
    $codes = @()
    for ($i = 0; $i -lt $total; $i += $rate) {
        Wait-Second
        $codes += Send-Burst $o ([math]::Min($rate, $total - $i)) ($cfg.TARGET_URL + $cfg.R04_PATH)
    }
    Add-Result 'r04' (Get-Tally $codes) '앱 응답 그대로, 증적 R04/USER 1건(하루 창마다 한 번. 창은 한국 시간 09시에 바뀌므로 같은 계정으로 다시 돌리면 없을 수 있음)' `
        '이 고객의 첫 위반이면 경고, 이미 위반이 있었다면 초과분 429(Retry-After 최대 86400)'
}

function Invoke-R05 {
    $seq = $cfg.R05_SEQ_THRESHOLD + 5; $dist = $cfg.R05_THRESHOLD + 10
    Write-Host "  순차 ${seq}건(0.15~0.4초 간격) 다음 서로 다른 ID ${dist}건(1초에 8건씩), 같은 디바이스"
    Wait-Window 600 ([math]::Floor($seq * 3 / 10) + [math]::Floor($dist / 8) + 2)
    $o = New-Opts (Get-AppUa 'r05') "poc-$RunId-r05" $false $true
    # 간격을 흔든다: 일정한 간격이면 R06 까지 함께 걸린다
    $c1 = @()
    for ($i = 0; $i -lt $seq; $i++) {
        $c1 += Invoke-Curl ($o + @('-o', 'NUL', '-w', '%{http_code}', (Get-EnumUrl ($cfg.ENUM_START + $i))))
        Wait-Ms (150 + $Rand.Next(250))
    }
    Write-Host "  순차 열거     : $(Get-Tally $c1)"
    $id = $cfg.ENUM_START + $seq + 1000
    $c2 = @()
    for ($i = 0; $i -lt $dist; $i += 8) {
        $urls = @(1..([math]::Min(8, $dist - $i)) | ForEach-Object { $id += 2 + $Rand.Next(8); Get-EnumUrl $id })
        Wait-Second
        $c2 += Send-BurstUrls $o $urls
    }
    Write-Host "  서로 다른 ID  : $(Get-Tally $c2)"
    Add-Result 'r05' (Get-Tally ($c1 + $c2)) '앱 응답 그대로, 증적 R05/DEVICE 2건(순차 1, 대량 1)' `
        '순차 위반은 경고, 같은 디바이스의 두 번째 위반(대량 조회)부터 위반 요청 429'
}

function Invoke-R06 {
    $n = $cfg.R06_SAMPLES + 5
    $urls = @(1..$n | ForEach-Object { $cfg.TARGET_URL + $cfg.API_PATH })
    $o = New-Opts (Get-AppUa 'r06') "poc-$RunId-r06" $false $true
    $codes = Send-Paced $o '2/s' $urls
    Add-Result 'r06' (Get-Tally $codes) '앱 응답 그대로, 증적 R06/DEVICE 1건' `
        '이 디바이스의 첫 위반이면 경고(응답 그대로), 이미 위반이 있었다면 429'
}

function Invoke-Esc {
    $who = if ($HasAuth) { '고객(USER)' } else { '디바이스(DEVICE, 토큰이 없어 429 까지만)' }
    $n = $cfg.R01_THRESHOLD + 5
    Write-Host "  기준: $who. 1초 버스트 ${n}건 + 확인 요청 1건을 라운드마다 반복"
    $o = New-Opts (Get-AppUa 'esc') "poc-$RunId-esc" $HasAuth $true
    $url = $cfg.TARGET_URL + $cfg.API_PATH
    $all = @()
    for ($r = 1; $r -le $cfg.ESC_ROUNDS; $r++) {
        Wait-Second
        $codes = Send-Burst $o $n $url
        $all += $codes
        if (Test-Path -LiteralPath $Body) { Remove-Item -LiteralPath $Body }
        $probe = (Invoke-Curl ($o + @('-o', $Body, '-w', '%{http_code} %header{retry-after}', $url))) -join ' '
        $parts = $probe -split '\s+'
        $st = $parts[0]; $ra = if ($parts.Count -gt 1 -and $parts[1]) { [int]$parts[1] } else { 0 }
        $code = '-'
        if (Test-Path -LiteralPath $Body) {
            $m = [regex]::Match([IO.File]::ReadAllText($Body), '"code":"([A-Z_]+)"')
            if ($m.Success) { $code = $m.Groups[1].Value }
        }
        $raText = if ($ra -gt 0) { " Retry-After=$ra" } else { '' }
        Write-Host "  라운드 ${r}: $(Get-Tally $codes) | 확인 요청: $st $code$raText"
        if ($st -eq '403' -and $code -eq 'BLOCKED') { Write-Host '  장기 차단에 도달했습니다.'; break }
        if ($code -eq 'TEMPORARILY_BLOCKED') {
            if ($ra -gt $cfg.ESC_MAX_WAIT) {
                Write-Host "  임시 차단이 ${ra}초 남아 여기서 멈춥니다(ESC_MAX_WAIT=$($cfg.ESC_MAX_WAIT))."
                Write-Host '  테스트 환경에서 aegis.escalation.temp-block-seconds: 10 처럼 줄이면 장기 차단까지 확인할 수 있습니다.'
                break
            }
            Write-Host "  임시 차단이 풀리길 ${ra}초 기다립니다"
            Wait-Ms (($ra + 1) * 1000)
        }
    }
    Add-Result 'esc' (Get-Tally $all) '앱 응답 그대로(단계는 오르지 않음), 증적 R01 라운드마다 1건' `
        '1라운드 경고 -> 2,3라운드 초과분 429 -> 4라운드 429 TEMPORARILY_BLOCKED -> 임시 차단 3번째에 403 BLOCKED'
}

# ---------------------------------------------------------------- 실행
try {
    Write-Host "aegis POC 점검 - 실행 ID $RunId"
    Write-Host "  대상      : $($cfg.TARGET_URL)"
    Write-Host "  시나리오  : $($selected -join ' ')"
    $authText = if ($HasAuth) { "있음($($cfg.AUTH_HEADER_NAME), 값은 출력하지 않음)" } else { '없음 - r01u, r04 는 건너뜀' }
    Write-Host "  고객 토큰 : $authText"
    if ($cfg.TARGET_URL -notmatch '^https?://(localhost|127\.0\.0\.1)([:/]|$)') {
        Write-Host '  주의: 운영 환경에는 쓰지 마세요. ENFORCE 룰이 있으면 이 PC 의 IP 와 테스트 계정이 실제로 차단됩니다.'
    }
    if (-not $Yes) {
        $answer = Read-Host '계속할까요? [y/N]'
        if ($answer -notin @('y', 'Y', 'yes')) { Write-Host '취소했습니다'; exit 1 }
    }

    foreach ($s in $selected) {
        Write-Host ''
        Write-Host "== [$s] $($Titles[$s])"
        if ($s -in @('r01u', 'r04') -and -not $HasAuth) {
            Write-Host '  건너뜀: AUTH_HEADER_VALUE 가 비어 있습니다'
            Add-Result $s '건너뜀' '-' '-'
            continue
        }
        switch ($s) {
            'normal' { Invoke-Normal } 'r07' { Invoke-R07 } 'r01' { Invoke-R01 'r01' } 'r01u' { Invoke-R01 'r01u' }
            'r02' { Invoke-R02 } 'r03' { Invoke-R03 } 'r04' { Invoke-R04 } 'r05' { Invoke-R05 } 'r06' { Invoke-R06 }
            'esc' { Invoke-Esc }
        }
    }

    Write-Host ''
    Write-Host "================================================================ 결과 (실행 ID $RunId)"
    if ($cfg.APP_LOG_FILE) { Start-Sleep -Seconds 2 }
    foreach ($r in $Results) {
        Write-Host "[$($r.S)] $($Titles[$r.S])"
        $codesText = if ($r.Codes) { $r.Codes } else { '없음' }
        Write-Host "  응답           : $codesText"
        Write-Host "  기대(MONITOR)  : $($r.Mon)"
        Write-Host "  기대(ENFORCE)  : $($r.Enf)"
        if ($r.Codes -ne '건너뜀') { Write-Host "  증적 로그      : $(Get-Evidence $r.S)" }
    }
    Write-Host ''
    Write-Host "응답 000 은 연결 실패입니다. 기대(ENFORCE)의 '첫 위반'은 같은 주체가 1시간 안에 다른 위반이 없을 때입니다."
    Write-Host '증적 건수: 쓰기 Redis 가 두 대면 동시에 들어온 요청이 노드마다 다른 순서로 세어져 창 하나에 2건이 남을 수 있습니다.'

    Write-Host "DB 없는 모드의 증적 로그 줄: findstr /C:`"detection event (no evidence DB)`" <앱 로그> | findstr /C:`"aegis-poc/$RunId`""
    Write-Host '  (ruleId, dimension, ruleMode, wouldBeAction 을 보면 ENFORCE 였다면 어떻게 됐을지 알 수 있습니다)'
}
finally {
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
