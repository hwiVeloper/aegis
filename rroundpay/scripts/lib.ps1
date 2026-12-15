# rroundpay aegis POC 공격 스크립트 공통 라이브러리 (PowerShell 판). 각 스크립트가 dot-source 합니다(직접 실행하지 않음).
#
# lib.sh 와 같은 설정 파일(rroundpay.env), 같은 케이스, 같은 판정, 같은 로그 형식입니다. Git Bash 가 없는 PC 용입니다.
#
# 담당:
#   - 설정(rroundpay.env) 읽기, 운영 호스트 차단, 허용 호스트 확인
#   - 실행 가드: STOP 파일, 최대 실행 시간, 최대 요청 수, 허용 시간대, 5xx/타임아웃 연속, WAF 차단 페이지
#   - 요청 보내기: 한 요청, 동시 버스트, 일정 속도, 초당 분산 (curl.exe 설정 파일 방식, lib.sh 와 같음)
#   - 탐지 확인: 운영 API(/events) 또는 앱 로그 파일에서 이 실행의 태그로 이벤트를 찾기
#   - 케이스 실행과 결과 표
#
# Windows PowerShell 5.1 이상(PowerShell 7 도 됨). curl.exe 7.84 이상(--parallel, --rate):
#   Windows 10/11 기본 C:\Windows\System32\curl.exe, 또는 Git 의 curl. 환경 변수 RR_CURL 로 직접 지정할 수 있습니다.
#
# PowerShell 주의(스크립트를 고칠 때):
#   - 상태는 해시테이블 $C(설정) $G(실행) $Req(요청 프로필) $Case(케이스)의 항목으로만 바꿉니다. 함수 안에서
#     "$x = 값" 처럼 변수 자체에 대입하면 그 함수의 지역 변수가 되어 밖에 반영되지 않습니다.
#   - 화면 출력은 Write-Host(rr_info 등)로만 합니다. 값을 돌려주는 함수에서 다른 것이 출력되면 반환값에 섞입니다.
#   - 정수 나눗셈은 rr_div 를 씁니다(PowerShell 의 / 는 소수를 돌려줌).
#   - "-" 로 시작하는 인자는 따옴표로 감쌉니다('-empty'). 안 그러면 매개변수 이름으로 해석됩니다.
#   - 변수 이름은 대소문자를 가리지 않고, 호출한 함수의 지역 변수가 불린 함수에도 보입니다. 지역 변수 이름으로
#     c, g, req, case, cases, rules 를 쓰지 마세요($C, $G 등을 가립니다).
#   - 배열 @( ) 안에서 쉼표는 + 보다 먼저 묶입니다. 'a' + $x, 'b' 가 아니라 ('a' + $x), 'b' 로 씁니다.
#   - 문자열 안에서 변수 바로 뒤에 한글·콜론이 오면 ${이름} 또는 $(...) 로 감쌉니다("$n건" 은 n건 이라는 변수).

$ErrorActionPreference = 'Continue'
$RR_DIR = $PSScriptRoot
$RR_ROOT = Split-Path -Parent $RR_DIR
$RR_UTF8 = New-Object System.Text.UTF8Encoding($false)

# ================================================================ 설정 기본값 (rroundpay.env 로 덮어씀)
$C = @{
  TARGET_URL = ''; ALLOWED_HOSTS = ''; PENTEST_ID = 'AEGIS-POC'; API_PATH = ''; R04_PATH = ''
  ENUM_PATH_TEMPLATE = ''; ENUM_START = [long]100000; R07_EXEMPT_PATH = ''; APP_HEADERS = ''
  DEVICE_ID_HEADER = 'X-Device-Id'; REQUIRED_HEADERS = ''; APP_USER_AGENT = 'RRPayApp/1.0 okhttp/4.12'
  BROWSER_USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
  AUTH_HEADER_NAME = 'X-HF-Pay-Token'; AUTH_TOKEN_A = ''; AUTH_TOKEN_B = ''
  ADMIN_URL = ''; ADMIN_BASE_PATH = '/internal/detection'; ADMIN_API_KEY = ''; ADMIN_OPERATOR_ID = 'aegis-poc'
  APP_LOG_FILE = ''; EXCLUDED_PATH = '/actuator/health'
  R01_THRESHOLD = [long]10; R02_THRESHOLD = [long]300; R03_THRESHOLD = [long]600; R04_THRESHOLD = [long]2000
  R05_THRESHOLD = [long]100; R05_SEQ_THRESHOLD = [long]20; R06_SAMPLES = [long]20; R06_MAX_MEAN_MS = [long]2000
  R04_MAX_REQUESTS = [long]300; MAX_RUNTIME_MIN = [long]40; MAX_REQUESTS = [long]8000
  WORK_HOURS = ''; WORK_DAYS = ''; REQUEST_TIMEOUT = [long]10; EVENT_WAIT_SEC = [long]3; CURL_EXTRA = ''
}
$RR_STR_KEYS = @('TARGET_URL','ALLOWED_HOSTS','PENTEST_ID','API_PATH','R04_PATH','ENUM_PATH_TEMPLATE','R07_EXEMPT_PATH',
  'APP_HEADERS','DEVICE_ID_HEADER','REQUIRED_HEADERS','APP_USER_AGENT','BROWSER_USER_AGENT','AUTH_HEADER_NAME',
  'AUTH_TOKEN_A','AUTH_TOKEN_B','ADMIN_URL','ADMIN_BASE_PATH','ADMIN_API_KEY','ADMIN_OPERATOR_ID','APP_LOG_FILE',
  'EXCLUDED_PATH','WORK_HOURS','WORK_DAYS','CURL_EXTRA')
$RR_NUM_KEYS = @('ENUM_START','R01_THRESHOLD','R02_THRESHOLD','R03_THRESHOLD','R04_THRESHOLD','R05_THRESHOLD',
  'R05_SEQ_THRESHOLD','R06_SAMPLES','R06_MAX_MEAN_MS','R04_MAX_REQUESTS','MAX_RUNTIME_MIN','MAX_REQUESTS',
  'REQUEST_TIMEOUT','EVENT_WAIT_SEC')

# 실행 상태
$G = @{
  StopFile = (Join-Path $RR_ROOT 'STOP'); Config = (Join-Path $RR_DIR 'rroundpay.env')
  AssumeYes = $false; ListOnly = $false; Filter = @(); Suite = ''; RunId = ''; LogDir = ''; Since = ''
  Tmp = ''; Curl = ''; XN = 0; SendSeq = 0; XBuf = (New-Object 'System.Collections.Generic.List[string]')
  XPath = @{}; XMethod = @{}; ReqTotal = 0; ConsecFail = 0; StartEpoch = 0; AdminOk = $false; AdminCode = ''
  VerifySrc = 'none'; Codes = @(); Blocked = 0; BodyCodes = ''; LastBody = ''; Code = ''; BodyCode = ''
  Results = (New-Object 'System.Collections.Generic.List[string]'); Rng = (New-Object System.Random)
}
# 룰 설정(운영 API 에서 읽음)
$Rules = @{}
foreach ($id in 'R01','R02','R03','R04','R05','R06','R07') { $Rules[$id] = @{ Mode = '?'; Enabled = '?'; Window = '' } }
# 요청 프로필(케이스 시작마다 rr_profile_default 로 초기화)
$Req = @{}
# 케이스 상태
$Case = @{ Id = ''; Tag = ''; Device = ''; Sent = 0; Events = (New-Object 'System.Collections.Generic.List[object]') }
$Cases = New-Object 'System.Collections.Generic.List[object]'

function rr_div([long]$a, [long]$b) { return [long][Math]::Floor($a / $b) }
function rr_die([string]$msg) { Write-Host "[중단] $msg"; exit 2 }
function rr_info([string]$msg) { Write-Host "  $msg" }
function rr_warn([string]$msg) { Write-Host "  [주의] $msg" }
function rr_split_list([string]$s, [string]$sep) { @($s.Split($sep) | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }
function rr_append([string]$file, [string]$text) { [IO.File]::AppendAllText($file, $text, $RR_UTF8) }
function rr_read_text([string]$file) { if (Test-Path -LiteralPath $file -PathType Leaf) { [IO.File]::ReadAllText($file, $RR_UTF8) } else { '' } }
function rr_interactive { return ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) }

function rr_load_config {
  if (-not (Test-Path -LiteralPath $G.Config -PathType Leaf)) {
    rr_die "설정 파일이 없습니다: $($G.Config) (rroundpay.env.example 을 rroundpay.env 로 복사해 고치세요)"
  }
  foreach ($line in [IO.File]::ReadAllLines($G.Config, $RR_UTF8)) {
    $t = $line.Trim()
    if ($t -eq '' -or $t.StartsWith('#')) { continue }
    $eq = $line.IndexOf('=')
    if ($eq -lt 0) { rr_warn "알 수 없는 설정을 무시합니다: $t"; continue }
    $key = $line.Substring(0, $eq).Trim(); $val = $line.Substring($eq + 1).Trim()
    if ($RR_STR_KEYS -contains $key) { $C[$key] = $val }
    elseif ($RR_NUM_KEYS -contains $key) {
      if ($val -notmatch '^\d+$') { rr_die "$key 는 0 이상의 정수여야 합니다: $val" }
      $C[$key] = [long]$val
    } else { rr_warn "알 수 없는 설정을 무시합니다: $key" }
  }
  $C.TARGET_URL = $C.TARGET_URL.TrimEnd('/')
  if ($C.TARGET_URL -eq '') { rr_die 'TARGET_URL 이 비어 있습니다' }
  if ($C.API_PATH -eq '') { rr_die 'API_PATH 가 비어 있습니다' }
  if ($C.ADMIN_URL -eq '') { $C.ADMIN_URL = $C.TARGET_URL }
  $C.ADMIN_URL = $C.ADMIN_URL.TrimEnd('/')
  $C.ADMIN_BASE_PATH = ('/' + $C.ADMIN_BASE_PATH.TrimStart('/')).TrimEnd('/')
  if ($C.REQUIRED_HEADERS -eq '') {
    # 기본: APP_HEADERS 의 이름들 + 디바이스 헤더
    $names = @(rr_split_list $C.APP_HEADERS '|' | ForEach-Object { $_.Split(':')[0].Trim() } | Where-Object { $_ -ne '' })
    $C.REQUIRED_HEADERS = (@($names) + @($C.DEVICE_ID_HEADER) | Where-Object { $_ -ne '' }) -join ','
  }
  # APP_HEADERS 를 미리 나눠 둔다(요청마다 다시 자르지 않음)
  $G.AppHeaderLines = @(rr_split_list $C.APP_HEADERS '|')
  $G.AppHeaderNames = @($G.AppHeaderLines | ForEach-Object { $_.Split(':')[0].Trim() })
}

function rr_host_of([string]$u) {
  $h = $u -replace '^[A-Za-z][A-Za-z0-9+.-]*://', ''
  $h = $h.Split('/')[0].Split(':')[0]
  return $h.ToLowerInvariant()
}

# 운영(PRD) 호스트는 어떤 경우에도 보내지 않는다. 대상 호스트는 ALLOWED_HOSTS 에 명시돼 있어야 한다.
function rr_check_target {
  $allowed = @(rr_split_list $C.ALLOWED_HOSTS ',' | ForEach-Object { $_.ToLowerInvariant() })
  foreach ($u in @($C.TARGET_URL, $C.ADMIN_URL)) {
    $h = rr_host_of $u
    if ($h -eq 'rroundpay.com' -or $h.EndsWith('.rroundpay.com')) { rr_die "운영 호스트($h)로는 보내지 않습니다. 테스트 환경 주소를 쓰세요." }
    if ($allowed -notcontains $h) { rr_die "대상 호스트 $h 가 ALLOWED_HOSTS 에 없습니다. 승인된 대상이면 rroundpay.env 의 ALLOWED_HOSTS 에 적으세요." }
  }
}

# curl.exe 찾기: RR_CURL, Windows 기본, Git 의 curl 순으로 7.84 이상인 것
function rr_find_curl {
  $cands = @()
  if ($env:RR_CURL) { $cands += $env:RR_CURL }
  $cands += (Join-Path $env:SystemRoot 'System32\curl.exe')
  $cands += 'C:\Program Files\Git\mingw64\bin\curl.exe'
  $gc = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($gc) { $cands += $gc.Source }
  $seen = ''
  foreach ($cand in $cands) {
    if (-not (Test-Path -LiteralPath $cand -PathType Leaf)) { continue }
    $line = @(& $cand --version 2>$null)[0]
    if ($line -match '^curl (\d+)\.(\d+)') {
      $maj = [int]$Matches[1]; $min = [int]$Matches[2]; $seen += " $cand=$maj.$min"
      if ($maj -gt 7 -or ($maj -eq 7 -and $min -ge 84)) { return $cand }
    }
  }
  rr_die "curl.exe 7.84 이상이 필요합니다(찾은 것:$seen). 환경 변수 RR_CURL 에 경로를 지정할 수 있습니다"
}

# ================================================================ 시간
function rr_now_ms { return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function rr_epoch { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function rr_sleep_ms([long]$ms) { if ($ms -gt 0) { Start-Sleep -Milliseconds ([int]$ms) } }
function rr_iso_utc([long]$sec) { return [DateTimeOffset]::FromUnixTimeSeconds($sec).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
# 한국 시각(KST = UTC+9, 서머타임 없음). 시스템 시간대와 무관
function rr_kst_dt { return [DateTime]::UtcNow.AddHours(9) }
function rr_kst { return (rr_kst_dt).ToString('yyyy-MM-dd HH:mm:ss') }
# 다음 초 경계 + off ms 까지 기다린다
function rr_align_second([long]$off = 50) { $t = rr_now_ms; rr_sleep_ms (1000 - $t % 1000 + $off) }
# 길이 w초 고정 창에 need초가 남아 있지 않으면 다음 창 시작(+1초)까지 기다린다(이 PC 시계 기준)
function rr_align_window([long]$w, [long]$need) {
  $t = rr_now_ms
  $left = $w - (rr_div $t 1000) % $w
  if ($left -lt ($need + 3)) {
    rr_info "${w}초 창 경계까지 ${left}초 기다립니다"
    rr_sleep_ms ($w * 1000 - $t % ($w * 1000) + 1000)
  }
}
# 다음 w초 창 시작 + off ms 까지 무조건 기다린다
function rr_wait_next_window([long]$w, [long]$off = 1000) { $t = rr_now_ms; rr_sleep_ms ($w * 1000 - $t % ($w * 1000) + $off) }

# ================================================================ 실행 가드
$G.StartEpoch = rr_epoch

function rr_guard([long]$n = 1) {
  if (Test-Path -LiteralPath $G.StopFile) { rr_abort "STOP 파일 발견: $($G.StopFile)" }
  $now = rr_epoch
  if (($now - $G.StartEpoch) -gt ($C.MAX_RUNTIME_MIN * 60)) { rr_abort "최대 실행 시간 $($C.MAX_RUNTIME_MIN)분 초과" }
  if (($G.ReqTotal + $n) -gt $C.MAX_REQUESTS) { rr_abort "최대 요청 수 $($C.MAX_REQUESTS) 초과 예정(현재 $($G.ReqTotal), 이번 $n)" }
  $k = rr_kst_dt
  if ($C.WORK_HOURS -ne '') {
    $parts = $C.WORK_HOURS.Split('-')
    $from = [int]($parts[0].Split(':')[0]) * 100; $to = [int]($parts[-1].Split(':')[0]) * 100
    $hm = $k.Hour * 100 + $k.Minute
    if ($hm -lt $from -or $hm -ge $to) { rr_abort "허용 시간대($($C.WORK_HOURS) KST) 밖" }
  }
  if ($C.WORK_DAYS -ne '') {
    $dow = [int]$k.DayOfWeek; if ($dow -eq 0) { $dow = 7 }
    if ((rr_split_list $C.WORK_DAYS ',') -notcontains "$dow") { rr_abort "허용 요일($($C.WORK_DAYS), 1=월) 아님" }
  }
}

function rr_abort([string]$msg) {
  $k = rr_kst
  Write-Host "[중단] $msg ($k KST)"
  if ($G.LogDir) { rr_append (Join-Path $G.LogDir 'stop_events.log') "$k`t$msg`n" }
  rr_summary
  exit 3
}

# ================================================================ 요청 구성
# 임시 폴더. curl 설정 파일 안에 경로를 쓰므로 한글 등 ASCII 밖 글자가 없어야 한다(Windows curl 이 그런 경로에 파일을 못 씀).
# 후보를 차례로 시험한다. 토큰이 든 설정 파일이 잠깐 놓이므로 끝나면 지운다.
function rr_pick_tmp {
  foreach ($base in @($env:TEMP, $env:TMP, (Join-Path $RR_ROOT '.tmp'), 'C:\Users\Public\aegis-rr-tmp')) {
    if (-not $base) { continue }
    $d = Join-Path $base ('aegis-rr.' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    if ($d -notmatch '^[\x20-\x7E]+$') { continue }
    try { $null = New-Item -ItemType Directory -Path $d -Force -ErrorAction Stop } catch { continue }
    return ($d -replace '\\', '/')
  }
  rr_die '임시 폴더를 만들 수 없습니다(ASCII 경로 필요)'
}
function rr_cleanup_tmp {
  if ($G.Tmp -and (Test-Path -LiteralPath $G.Tmp)) { Remove-Item -LiteralPath $G.Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

# 현재 요청 프로필. 케이스 시작마다 초기화된다.
function rr_profile_default {
  $Req.UA = "$($C.APP_USER_AGENT) $($Case.Tag)"
  $Req.Device = $Case.Device
  $Req.Token = ''         # '' | A | B
  $Req.AppHeaders = $true # APP_HEADERS 를 보낼지
  $Req.Omit = ''          # 보내지 않을 헤더 이름(쉼표). 디바이스 헤더 이름도 됨
  $Req.Extra = @()        # 추가 헤더 "이름: 값"
  $Req.Method = 'GET'
  $Req.PathAsIs = $false
  $Req.DeviceEach = $false # 요청마다 새 디바이스 ID
  $Req.TokenAlt = $false   # 요청마다 토큰 A/B 번갈아
  $Req.VaryFn = $null      # 요청마다 부를 스크립트 블록(인자 i). 프로필($Req)을 바꿀 때 쓴다
}

# 새 디바이스 ID 를 $Req.Device 에(케이스·순번별로 겹치지 않음)
function rr_new_device([string]$sub) { $Req.Device = "rr-$($G.RunId)-$sub-$($G.Rng.Next(32768))" }

# i 번째 요청의 프로필 변화(디바이스 회전, 토큰 교대, 사용자 블록)
function rr_vary([long]$i) {
  if ($Req.DeviceEach) { rr_new_device "$($Case.Id)-$i" }
  if ($Req.TokenAlt) { if ($i % 2 -eq 0) { $Req.Token = 'A' } else { $Req.Token = 'B' } }
  if ($Req.VaryFn) { $null = & $Req.VaryFn $i }
}
# 경로 지정: 고정 문자열이거나, 경로를 돌려주는 스크립트 블록(인자 i)
function rr_path_of($spec, [long]$i) { if ($spec -is [scriptblock]) { return [string](& $spec $i) } else { return [string]$spec } }
function rr_enum_path($id) { return $C.ENUM_PATH_TEMPLATE.Replace('{id}', [string]$id) }

# curl 설정 파일용 따옴표
function rr_q([string]$s) { return '"' + $s.Replace('\', '\\').Replace('"', '\"') + '"' }
function rr_omitted([string]$name) { return ((rr_split_list $Req.Omit ',') -contains $name) }

# 요청 하나를 전송 목록에 추가한다(현재 프로필 사용). 인자: 경로(쿼리 포함 가능)
function rr_add([string]$path) {
  $G.XN = $G.XN + 1; $n = $G.XN; $b = $G.XBuf
  if ($n -gt 1) { $b.Add('next') }
  $b.Add('url = ' + (rr_q ($C.TARGET_URL + $path)))
  $b.Add('output = ' + (rr_q "$($G.Tmp)/b$($G.SendSeq)_$n"))
  $b.Add("request = $($Req.Method)")
  if ($Req.Method -eq 'HEAD') { $b.Add('head') }
  if ($Req.PathAsIs) { $b.Add('path-as-is') }
  $b.Add("max-time = $($C.REQUEST_TIMEOUT)"); $b.Add('silent')
  $b.Add('write-out = "%{http_code} %{time_total} ' + $n + '\n"')
  if ($Req.UA -ne '') { $b.Add('user-agent = ' + (rr_q $Req.UA)) } else { $b.Add('header = "User-Agent:"') }
  $b.Add('header = ' + (rr_q "X-Pentest-Id: $($C.PENTEST_ID)"))
  $b.Add('header = ' + (rr_q "X-Pentest-Scenario: AEGIS-$($Case.Id)"))
  if ($Req.AppHeaders) {
    for ($k = 0; $k -lt $G.AppHeaderLines.Count; $k++) {
      if (rr_omitted $G.AppHeaderNames[$k]) { continue }
      $b.Add('header = ' + (rr_q $G.AppHeaderLines[$k]))
    }
  }
  if ($Req.Device -ne '' -and -not (rr_omitted $C.DEVICE_ID_HEADER)) { $b.Add('header = ' + (rr_q "$($C.DEVICE_ID_HEADER): $($Req.Device)")) }
  if ($Req.Token -eq 'A') { $b.Add('header = ' + (rr_q "$($C.AUTH_HEADER_NAME): $($C.AUTH_TOKEN_A)")) }
  elseif ($Req.Token -eq 'B') { $b.Add('header = ' + (rr_q "$($C.AUTH_HEADER_NAME): $($C.AUTH_TOKEN_B)")) }
  foreach ($h in @($Req.Extra)) { if ($null -ne $h) { $b.Add('header = ' + (rr_q $h)) } }
  $G.XPath[$n] = $path; $G.XMethod[$n] = $Req.Method
}

function rr_curl_extra { return @(rr_split_list $C.CURL_EXTRA ' ') }

# 전송 목록을 보낸다. 방식: par N(동시 N개) | rate R(예: 120/m, 일정 간격 직렬) | serial
# 결과: $G.Codes(상태 코드 배열, 보낸 순서), $G.Blocked(429/403 수)
function rr_send([string]$mode = 'serial', [string]$arg = '') {
  $n = $G.XN
  if ($n -le 0) { return }
  rr_guard $n
  $opts = @()
  if ($mode -eq 'par') { $opts = @('--parallel', '--parallel-immediate', '--parallel-max', $arg) }
  elseif ($mode -eq 'rate') { $opts = @('--rate', $arg) }
  $xfer = "$($G.Tmp)/xfer.cfg"
  [IO.File]::WriteAllText($xfer, (($G.XBuf -join "`n") + "`n"), $RR_UTF8)
  $extra = @(rr_curl_extra)
  $t0 = rr_now_ms
  $out = @(& $G.Curl -K $xfer @opts @extra 2>$null)
  $G.LastSendMs = (rr_now_ms) - $t0   # 이 묶음을 다 보내고 응답까지 받는 데 걸린 시간(초 경계 맞추기용)
  Remove-Item -LiteralPath $xfer -Force -ErrorAction SilentlyContinue
  $G.ReqTotal = $G.ReqTotal + $n
  $byidx = @{}; $tbyidx = @{}
  foreach ($line in $out) {
    if ("$line" -match '^\s*(\d{3})\s+(\S+)\s+(\d+)\s*$') { $byidx[[int]$Matches[3]] = $Matches[1]; $tbyidx[[int]$Matches[3]] = $Matches[2] }
  }
  $k0 = rr_kst
  $codes = New-Object 'System.Collections.Generic.List[string]'
  $fails = 0; $blocked = 0; $log = ''
  for ($k = 1; $k -le $n; $k++) {
    $code = '000'; if ($byidx.ContainsKey($k)) { $code = $byidx[$k] }
    $t = '-'; if ($tbyidx.ContainsKey($k)) { $t = $tbyidx[$k] }
    $codes.Add($code)
    if ($code -like '5*' -or $code -eq '000') { $fails++ } elseif ($code -eq '429' -or $code -eq '403') { $blocked++ }
    $log += "$k0`t$($Case.Id)`t$code`t$t`t$($G.XMethod[$k])`t$($G.XPath[$k])`n"
  }
  rr_append (Join-Path $G.LogDir 'requests.log') $log
  # 본문: 차단 코드(RATE_LIMITED 등)와 WAF 차단 페이지를 한 번에 찾는다
  $bodyCodes = ''; $waf = 0
  foreach ($f in @(Get-ChildItem -LiteralPath $G.Tmp -Filter "b$($G.SendSeq)_*" -File -ErrorAction SilentlyContinue)) {
    $txt = rr_read_text $f.FullName
    foreach ($m in [regex]::Matches($txt, '"code":"([A-Z_]+)"')) { $bodyCodes += $m.Groups[1].Value + ' ' }
    $waf += [regex]::Matches($txt, '(?i)The requested URL was rejected|support ID').Count
  }
  $G.Codes = $codes.ToArray(); $G.Blocked = $blocked; $G.BodyCodes = $bodyCodes
  $Case.Sent = $Case.Sent + $n
  foreach ($code in $G.Codes) { $Case.Hist.Add($code) }
  $Case.BodyCodes = $Case.BodyCodes + ' ' + $bodyCodes
  $G.LastBody = "$($G.Tmp)/b$($G.SendSeq)_1"   # 이번 묶음 첫 요청의 응답 본문
  $G.XN = 0; $G.XBuf.Clear(); $G.XPath = @{}; $G.XMethod = @{}
  $G.SendSeq = $G.SendSeq + 1
  if ($G.SendSeq % 200 -eq 0) { Get-ChildItem -LiteralPath $G.Tmp -Filter 'b*_*' -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }
  if ($waf -gt 0) {
    rr_append (Join-Path $G.LogDir 'waf_blocks.log') "$k0`t$($Case.Id)`tWAF 차단 페이지 $waf 건`n"
    rr_abort "WAF 차단 응답 감지($waf 건) - 애플리케이션 판정 불가(INCONCLUSIVE). 보안팀 예외 등록 확인 후 재수행"
  }
  if ($fails -ge 3 -and $fails -ge (rr_div $n 2)) { rr_abort "5xx/타임아웃 $fails 건 (보낸 $n 건) - 서비스 상태 확인" }
  if ($fails -gt 0) { $G.ConsecFail = $G.ConsecFail + $fails } else { $G.ConsecFail = 0 }
  if ($G.ConsecFail -ge 3) { rr_abort "5xx/타임아웃 연속 $($G.ConsecFail) 건 - 서비스 상태 확인" }
}

# 한 요청 → $G.Code
function rr_one([string]$path) { rr_add $path; rr_send 'serial'; $G.Code = '000'; if ($G.Codes.Count -gt 0) { $G.Code = $G.Codes[0] } }

# n 개를 동시에(한 초 안에) 보낸다. 경로는 고정 문자열 또는 스크립트 블록(인자 i)
function rr_burst([long]$n, $spec) {
  for ($i = 0; $i -lt $n; $i++) { rr_vary $i; rr_add (rr_path_of $spec $i) }
  rr_send 'par' "$n"
}

# n 개를 초당 per 개씩 나눠 보낸다(초마다 동시 묶음). 정규 간격이 아니라 R06 을 건드리지 않는다.
function rr_spread([long]$n, [long]$per, $spec) {
  $i = 0
  while ($i -lt $n) {
    $t0 = rr_now_ms
    for ($k = 0; $k -lt $per -and $i -lt $n; $k++) { rr_vary $i; rr_add (rr_path_of $spec $i); $i++ }
    rr_send 'par' "$per"
    if ($i -lt $n) { rr_sleep_ms (1000 - ((rr_now_ms) - $t0)) }
  }
}

# 직렬 전송(평균 interval ms, 지터 ±jitter%). 지터 0 이면 curl --rate 로 한 프로세스에서 일정 간격으로 보낸다.
function rr_paced([long]$n, [long]$interval, [long]$jitter, $spec) {
  if ($jitter -eq 0) {
    for ($i = 0; $i -lt $n; $i++) { rr_vary $i; rr_add (rr_path_of $spec $i) }
    rr_send 'rate' "$(rr_div 60000 $interval)/m"
    return
  }
  $spread = rr_div ($interval * $jitter) 100
  for ($i = 0; $i -lt $n; $i++) {
    $t0 = rr_now_ms
    rr_vary $i; rr_add (rr_path_of $spec $i); rr_send 'serial'
    $d = $interval - $spread + $G.Rng.Next([int](2 * $spread + 1))
    if ($i -lt ($n - 1)) { rr_sleep_ms ($d - ((rr_now_ms) - $t0)) }
  }
}

# ================================================================ 운영 API / 탐지 확인
# rr_admin METHOD 경로(베이스 이하, 쿼리 포함) [본문] → $G.AdminCode, 본문은 $G.Tmp/admin.json
function rr_admin([string]$method, [string]$path, [string]$body = '') {
  $cfg = "$($G.Tmp)/admin.cfg"; $outf = "$($G.Tmp)/admin.json"
  Remove-Item -LiteralPath $outf -Force -ErrorAction SilentlyContinue
  $l = @(
    ('url = ' + (rr_q ($C.ADMIN_URL + $C.ADMIN_BASE_PATH + $path))), "request = $method", 'silent', 'max-time = 15',
    ('output = ' + (rr_q $outf)), 'write-out = "%{http_code}"',
    ('header = ' + (rr_q "X-Admin-Api-Key: $($C.ADMIN_API_KEY)")),
    ('header = ' + (rr_q "X-Operator-Id: $($C.ADMIN_OPERATOR_ID)")),
    ('header = ' + (rr_q "X-Pentest-Id: $($C.PENTEST_ID)")))
  if ($body -ne '') { $l += 'header = "Content-Type: application/json"'; $l += 'data-binary = ' + (rr_q $body) }
  [IO.File]::WriteAllText($cfg, (($l -join "`n") + "`n"), $RR_UTF8)
  $extra = @(rr_curl_extra)
  $G.AdminCode = (@(& $G.Curl -K $cfg @extra 2>$null) -join '').Trim()
  Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
}
function rr_admin_text { return (rr_read_text "$($G.Tmp)/admin.json") }
function rr_admin_json { $t = rr_admin_text; if ($t -eq '') { return $null }; try { return ($t | ConvertFrom-Json) } catch { return $null } }

# 운영 API 경로를 직접 두드린다(접근 통제 시험용). 키·운영자 ID 는 인자로만 준다.
# rr_admin_raw 경로(ADMIN_URL 이하 전체, 쿼리 포함) [헤더 "이름: 값" ...] → $G.Code, $G.BodyCode(본문 code)
function rr_admin_raw {
  param([string]$path)
  $hdrs = @($args)
  rr_guard 1
  $cfg = "$($G.Tmp)/adminraw.cfg"; $outf = "$($G.Tmp)/adminraw.json"
  Remove-Item -LiteralPath $outf -Force -ErrorAction SilentlyContinue
  $l = @(
    ('url = ' + (rr_q ($C.ADMIN_URL + $path))), 'path-as-is', 'silent', 'max-time = 15',
    ('output = ' + (rr_q $outf)), 'write-out = "%{http_code}"',
    ('user-agent = ' + (rr_q "$($C.APP_USER_AGENT) $($Case.Tag)")),
    ('header = ' + (rr_q "X-Pentest-Id: $($C.PENTEST_ID)")),
    ('header = ' + (rr_q "X-Pentest-Scenario: AEGIS-$($Case.Id)")))
  foreach ($h in $hdrs) { $l += 'header = ' + (rr_q $h) }
  [IO.File]::WriteAllText($cfg, (($l -join "`n") + "`n"), $RR_UTF8)
  $extra = @(rr_curl_extra)
  $G.Code = (@(& $G.Curl -K $cfg @extra 2>$null) -join '').Trim()
  Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
  $G.BodyCode = ''
  $m = [regex]::Match((rr_read_text $outf), '"code":"([A-Z_]*)"')
  if ($m.Success) { $G.BodyCode = $m.Groups[1].Value }
  $G.ReqTotal = $G.ReqTotal + 1; $Case.Sent = $Case.Sent + 1; $Case.Hist.Add($G.Code)
  rr_append (Join-Path $G.LogDir 'requests.log') "$(rr_kst)`t$($Case.Id)`t$($G.Code)`t-`tADMIN`t$path`n"
}

# 룰 설정을 운영 API 에서 읽어 기준값을 맞춘다. $Rules[ID].Mode / Enabled / Window 를 채운다.
function rr_load_rules {
  if ($C.ADMIN_API_KEY -eq '') { rr_info '운영 API 키가 없어 룰 설정을 읽지 않습니다(설정 파일의 기준값 사용)'; return }
  rr_admin 'GET' '/rules'
  if ($G.AdminCode -ne '200') {
    $via = '응답 코드'; if ($C.APP_LOG_FILE -ne '') { $via = '로그 파일' }
    rr_warn "운영 API /rules 응답 $($G.AdminCode) - 탐지 확인은 ${via}로만 합니다"
    $t = rr_admin_text; if ($t.Length -gt 300) { $t = $t.Substring(0, 300) }
    if ($t -ne '') { Write-Host "    $t" }
    return
  }
  $G.AdminOk = $true
  foreach ($r in @(rr_admin_json)) {
    if ($null -eq $r -or "$($r.id)" -notmatch '^R0[1-7]$') { continue }
    $id = "$($r.id)"
    $Rules[$id].Mode = "$($r.mode)"; $Rules[$id].Enabled = "$($r.enabled)".ToLowerInvariant(); $Rules[$id].Window = "$($r.windowSeconds)"
    $th = [long]$r.threshold
    switch ($id) {
      'R01' { $C.R01_THRESHOLD = $th } 'R02' { $C.R02_THRESHOLD = $th } 'R03' { $C.R03_THRESHOLD = $th } 'R04' { $C.R04_THRESHOLD = $th }
      'R05' { $C.R05_THRESHOLD = $th; if ($null -ne $r.params -and $null -ne $r.params.seqThreshold) { $C.R05_SEQ_THRESHOLD = [long]$r.params.seqThreshold } }
      'R06' {
        if ($null -ne $r.params -and $null -ne $r.params.samples) { $C.R06_SAMPLES = [long]$r.params.samples }
        if ($null -ne $r.params -and $null -ne $r.params.maxMeanMs) { $C.R06_MAX_MEAN_MS = [long]$r.params.maxMeanMs }
      }
    }
  }
  $s = '  룰(운영 API):'
  foreach ($id in 'R01','R02','R03','R04','R05','R06','R07') {
    if ($Rules[$id].Enabled -eq 'false') { $s += " $id=꺼짐" } else { $s += " $id=$($Rules[$id].Mode)" }
  }
  Write-Host $s
  Write-Host ("  기준값: R01={0} R02={1} R03={2} R04={3} R05={4}(연속 {5}) R06 표본={6} 평균상한={7}ms" -f `
    $C.R01_THRESHOLD, $C.R02_THRESHOLD, $C.R03_THRESHOLD, $C.R04_THRESHOLD, $C.R05_THRESHOLD, $C.R05_SEQ_THRESHOLD, `
    $C.R06_SAMPLES, $C.R06_MAX_MEAN_MS)
}

function rr_rule_enabled([string]$id) { return ($Rules[$id].Enabled -ne 'false') }
function rr_rule_mode([string]$id) { if ($Rules.ContainsKey($id)) { return $Rules[$id].Mode } else { return '?' } }

# 이 케이스 태그로 찍힌 이벤트를 모아 $Case.Events 에 넣는다.
# 한 건 = Rule, Dim, Action, Would, Ip, Sub(UA 에서 태그 뒤에 붙인 -v1 같은 꼬리, 없으면 -), Detail, Raw(원 레코드)
function rr_subtag([string]$text, [string]$tag) {
  $p = $text.IndexOf($tag)
  if ($p -lt 0) { return '-' }
  $rest = $text.Substring($p + $tag.Length)
  $m = [regex]::Match($rest, '^[^" ]*')
  if ($m.Value -eq '') { return '-' } else { return $m.Value }
}
function rr_collect_events([string]$tag, [string]$from = '') {
  if ($from -eq '') { $from = $G.Since }
  $Case.Events.Clear()
  $pat = [regex]::Escape($tag)
  if ($G.AdminOk) {
    $page = 0
    while ($true) {
      rr_admin 'GET' "/events?from=$from&size=200&page=$page"
      if ($G.AdminCode -ne '200') { rr_warn "이벤트 조회 실패($($G.AdminCode))"; break }
      $o = rr_admin_json
      foreach ($e in @($o.items)) {
        if ($null -eq $e) { continue }
        $ua = "$($e.userAgent)"
        if ($ua -notmatch "$pat(`$|[`"\s-])") { continue }
        $Case.Events.Add([pscustomobject]@{
          Rule = "$($e.ruleId)"; Dim = "$($e.dimension)"; Action = "$($e.action)"; Would = "$($e.wouldBeAction)"
          Ip = "$($e.clientIp)"; Sub = (rr_subtag $ua $tag); Detail = "$($e.detail)"; Raw = $e })
      }
      $total = [long]$o.total
      if ((($page + 1) * 200) -lt $total -and $page -lt 9) { $page++ } else { break }
    }
    $G.VerifySrc = 'api'
  } elseif ($C.APP_LOG_FILE -ne '' -and (Test-Path -LiteralPath $C.APP_LOG_FILE -PathType Leaf)) {
    # 앱이 쓰는 중인 파일이라 공유 모드로 읽는다
    $fs = New-Object IO.FileStream($C.APP_LOG_FILE, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $sr = New-Object IO.StreamReader($fs, $RR_UTF8)
    try {
      while ($null -ne ($rec = $sr.ReadLine())) {
        if ($rec -notmatch "$pat(-[^,]*)?, method=") { continue }
        $grab = { param($re) $m = [regex]::Match($rec, $re); if ($m.Success) { $m.Groups[1].Value } else { '' } }
        $Case.Events.Add([pscustomobject]@{
          Rule = (& $grab 'ruleId=(R0[1-7])'); Dim = (& $grab 'dimension=([A-Z]*)'); Action = (& $grab ' action=([A-Z_]*)')
          Would = (& $grab 'wouldBeAction=([A-Z_]*)'); Ip = (& $grab 'clientIp=([^,]*)'); Sub = (rr_subtag $rec $tag)
          Detail = (& $grab 'detail=([^,\]]*)'); Raw = $rec })
      }
    } finally { $sr.Close() }
    $G.VerifySrc = 'log'
  } else {
    $G.VerifySrc = 'none'
  }
}

# 수집한 이벤트에서 룰(·차원·부태그) 수
function rr_ev_count([string]$rule, [string]$dim = '', [string]$sub = '') {
  return @($Case.Events | Where-Object { $_.Rule -eq $rule -and ($dim -eq '' -or $_.Dim -eq $dim) -and ($sub -eq '' -or $_.Sub -eq $sub) }).Count
}
function rr_ev_has_detail([string]$d) { return (@($Case.Events | Where-Object { $_.Detail -eq $d }).Count -gt 0) }
function rr_count_text($items) {
  $s = ''
  foreach ($grp in @($items | Where-Object { "$_" -ne '' } | Group-Object | Sort-Object Name)) { $s += "$($grp.Name)×$($grp.Count) " }
  return $s
}
function rr_ev_summary { return (rr_count_text @($Case.Events | ForEach-Object { "$($_.Rule)/$($_.Dim)" })) }

# ================================================================ 케이스 등록·실행
# rr_case ID 룰 "설명" 기대 함수이름 [필요조건]
#  기대: DETECT:R01[:DEVICE] | NONE:R01 | EVADE:R01 (알려진 한계 - 탐지 안 되는 것이 정상) | CUSTOM (함수가 $Case.Verdict 지정)
#  필요조건: token | token2 | admin | enforce:R01 | r04 | enum | exempt (쉼표 가능)
function rr_case([string]$id, [string]$rule, [string]$title, [string]$expect, [string]$fn, [string]$needs = '') {
  $Cases.Add([pscustomobject]@{ Id = $id; Rule = $rule; Title = $title; Expect = $expect; Fn = $fn; Needs = $needs })
}

function rr_usage([string]$self) {
  Write-Host "사용법: .\$self [-c 설정파일] [-y] [-l] [케이스ID...]"
  Write-Host '  -c FILE  설정 파일 (기본: scripts\rroundpay.env)'
  Write-Host '  -y       시작 확인을 묻지 않음'
  Write-Host '  -l       케이스 목록만 보기'
  Write-Host '  케이스ID 를 주면 그 케이스만 실행 (예: R01-01 R01-03)'
  Write-Host "중단: $($G.StopFile) 파일을 만들면 다음 요청 전에 멈춥니다."
}

function rr_parse_args([object[]]$argv, [string]$self) {
  $f = @()
  for ($i = 0; $i -lt $argv.Count; $i++) {
    $a = "$($argv[$i])"
    switch -Regex ($a) {
      '^(-c|--config|-Config)$' { $i++; $G.Config = (Resolve-Path -LiteralPath "$($argv[$i])" -ErrorAction SilentlyContinue).Path
                                 if (-not $G.Config) { $G.Config = "$($argv[$i])" }; break }
      '^(-y|--yes|-Yes)$' { $G.AssumeYes = $true; break }
      '^(-l|--list|-List)$' { $G.ListOnly = $true; break }
      '^(-h|--help|-Help|-\?)$' { rr_usage $self; exit 0 }
      '^-' { Write-Host "알 수 없는 옵션: $a"; rr_usage $self; exit 2 }
      default { $f += $a }
    }
  }
  $G.Filter = $f
}

function rr_needs_ok([string]$needs) { # 필요조건 확인. 안 되면 이유, 되면 ''
  foreach ($n in (rr_split_list $needs ',')) {
    switch -Regex ($n) {
      '^token$' { if ($C.AUTH_TOKEN_A -eq '') { return 'AUTH_TOKEN_A 없음' } }
      '^token2$' { if ($C.AUTH_TOKEN_A -eq '' -or $C.AUTH_TOKEN_B -eq '') { return 'AUTH_TOKEN_A/B 필요' } }
      '^admin$' { if (-not $G.AdminOk) { return '운영 API 필요' } }
      '^enum$' { if ($C.ENUM_PATH_TEMPLATE -eq '') { return 'ENUM_PATH_TEMPLATE 없음' } }
      '^r04$' { if ($C.R04_PATH -eq '') { return 'R04_PATH 없음' } }
      '^exempt$' { if ($C.R07_EXEMPT_PATH -eq '') { return 'R07_EXEMPT_PATH 없음' } }
      '^enforce:' { $r = $n.Substring(8); if ((rr_rule_mode $r) -ne 'ENFORCE') { return "$r 가 ENFORCE 아님($(rr_rule_mode $r))" } }
    }
  }
  return ''
}

function rr_init([string]$suite, [object[]]$argv, [string]$self) {
  $G.Suite = $suite
  rr_parse_args $argv $self
  if ($G.ListOnly) {
    Write-Host "[$suite]"
    foreach ($cs in $Cases) { Write-Host ('  {0,-8} {1,-4} {2,-14} {3}' -f $cs.Id, $cs.Rule, $cs.Expect, $cs.Title) }
    exit 0
  }
  rr_load_config
  rr_check_target
  $G.Curl = rr_find_curl
  if (Test-Path -LiteralPath $G.StopFile) { rr_die "STOP 파일이 있습니다: $($G.StopFile) (지우고 다시 실행)" }
  $G.RunId = $env:RR_RUN_ID; if (-not $G.RunId) { $G.RunId = (Get-Date).ToString('MMddHHmmss') }
  $G.Since = rr_iso_utc ((rr_epoch) - 300)
  $G.LogDir = Join-Path $RR_ROOT ("logs\" + (Get-Date).ToString('yyyy-MM-dd') + "\" + $G.RunId)
  $null = New-Item -ItemType Directory -Path $G.LogDir -Force
  $G.Tmp = rr_pick_tmp
  Write-Host "== aegis POC [$suite] 실행 $($G.RunId) ($(rr_kst) KST)"
  rr_info "대상 $($C.TARGET_URL)  /  식별 X-Pentest-Id: $($C.PENTEST_ID)  /  로그 $($G.LogDir)"
  $ta = '없음'; if ($C.AUTH_TOKEN_A -ne '') { $ta = '있음' }; $tb = '없음'; if ($C.AUTH_TOKEN_B -ne '') { $tb = '있음' }
  rr_info "인증 토큰: A=$ta B=$tb (값은 출력하지 않음)  /  curl $($G.Curl)"
  rr_load_rules
  if (-not $G.AdminOk) {
    if ($C.APP_LOG_FILE -ne '' -and (Test-Path -LiteralPath $C.APP_LOG_FILE -PathType Leaf)) { rr_info "탐지 확인: 앱 로그 $($C.APP_LOG_FILE)" }
    else { rr_warn '탐지 확인 수단이 없습니다(운영 API, 앱 로그). ENFORCE 룰만 응답 코드로 판정합니다' }
  } else {
    rr_info "탐지 확인: 운영 API $($C.ADMIN_URL)$($C.ADMIN_BASE_PATH)/events"
  }
  $gd = "가드: 최대 $($C.MAX_RUNTIME_MIN)분, 최대 $($C.MAX_REQUESTS)건"
  if ($C.WORK_HOURS -ne '') { $gd += ", 시간대 $($C.WORK_HOURS)" }
  if ($C.WORK_DAYS -ne '') { $gd += ", 요일 $($C.WORK_DAYS)" }
  rr_info "$gd, STOP=$($G.StopFile)"
  if (-not $G.AssumeYes) {
    if (rr_interactive) {
      $a = Read-Host '  계속할까요? [y/N]'
      if ($a -notmatch '^(y|Y|yes)$') { Write-Host '취소'; exit 1 }
    } else { rr_die '대화형 터미널이 아닙니다. 확인 없이 돌리려면 -y 를 주세요' }
  }
  $tsv = Join-Path $G.LogDir 'results.tsv'
  if (-not (Test-Path -LiteralPath $tsv)) { rr_append $tsv "case`trule`texpect`tverdict`tsent`tcodes`tevents`tnote`n" }
}

# 스위트 진입점: 설정·확인 → (before 블록) → 케이스 실행 → (after 블록). 끝나면 임시 폴더를 지우고 종료 코드 0.
function rr_main([string]$suite, [object[]]$argv, [string]$self, [scriptblock]$before = $null, [scriptblock]$after = $null) {
  try {
    rr_init $suite $argv $self
    if ($before) { & $before }
    rr_run
    if ($after) { & $after }
  } finally { rr_cleanup_tmp }
  exit 0
}

function rr_selected([string]$id) {
  if ($G.Filter.Count -eq 0) { return $true }
  foreach ($f in $G.Filter) { if ($id -eq $f -or $id.StartsWith($f)) { return $true } }
  return $false
}

function rr_run {
  for ($i = 0; $i -lt $Cases.Count; $i++) {
    if (-not (rr_selected $Cases[$i].Id)) { continue }
    rr_run_case $Cases[$i]
  }
  rr_summary
}

function rr_run_case($cs) {
  $Case.Id = $cs.Id
  Write-Host ''
  Write-Host "-- $($cs.Id)  $($cs.Title)"
  Write-Host "   기대: $(rr_expect_text $cs.Expect)"
  $why = rr_needs_ok $cs.Needs
  if ($why -ne '') { Write-Host "   건너뜀: $why"; rr_record $cs.Id $cs.Rule $cs.Expect 'SKIP' 0 '' '' $why; return }
  $er = ''
  if ($cs.Expect -match '^[A-Z]+:(R0[1-7])') { $er = $Matches[1] }
  if ($er -ne '' -and -not (rr_rule_enabled $er)) {
    Write-Host "   건너뜀: $er 꺼짐"; rr_record $cs.Id $cs.Rule $cs.Expect 'SKIP' 0 '' '' "$er 꺼짐"; return
  }
  $Case.Tag = "aegis-rr/$($G.RunId)-$($cs.Id)"
  rr_new_device $cs.Id; $Case.Device = $Req.Device
  $Case.Sent = 0; $Case.Hist = (New-Object 'System.Collections.Generic.List[string]'); $Case.BodyCodes = ''
  $Case.Verdict = ''; $Case.Note = ''; $Case.Custom = ''; $Case.Hint = ''
  $Case.NoEvents = $false   # $true 면 이벤트를 찾지 않음(운영 API 접근 통제 시험 등)
  $Case.Events.Clear()
  $Case.StartIso = rr_iso_utc ((rr_epoch) - 5)
  rr_profile_default
  & $cs.Fn
  if ($Case.NoEvents) { $G.VerifySrc = '-'; $Case.Events.Clear() }
  else { Start-Sleep -Seconds ([int]$C.EVENT_WAIT_SEC); rr_collect_events $Case.Tag }
  $hist = rr_count_text $Case.Hist
  $events = rr_ev_summary
  if ($Case.Custom -ne '') { & $Case.Custom } elseif ($Case.Verdict -eq '') { rr_judge $cs.Expect }
  if ($Case.Verdict -eq '') { $Case.Verdict = 'INFO' }
  $bc = $Case.BodyCodes.Trim() -replace '\s+', ' '
  $line = "   보냄 $($Case.Sent) 건, 응답 "; if ($hist -ne '') { $line += $hist } else { $line += '없음' }
  if ($bc -ne '') { $line += " (차단 본문 $bc)" }
  Write-Host $line
  $ev = '없음'; if ($events -ne '') { $ev = $events }
  Write-Host "   이벤트($($G.VerifySrc)): $ev"
  $v = "   판정: $($Case.Verdict)"; if ($Case.Note -ne '') { $v += " - $($Case.Note)" }
  Write-Host $v
  if ($Case.Hint -ne '') { Write-Host "   참고: $($Case.Hint)" }
  rr_record $cs.Id $cs.Rule $cs.Expect $Case.Verdict $Case.Sent $hist $events $Case.Note
}

function rr_expect_text([string]$e) {
  if ($e.StartsWith('DETECT:')) { return "탐지 ($($e.Substring(7).Replace(':', ' ')))" }
  if ($e.StartsWith('NONE:')) { return "탐지 안 됨 ($($e.Substring(5)) 오탐 없어야 함)" }
  if ($e.StartsWith('EVADE:')) { return "알려진 한계 - $($e.Substring(6)) 로는 못 잡는 패턴 (다른 룰·운영으로 보완)" }
  if ($e -eq 'CUSTOM') { return '케이스별 판정' }
  return $e
}

# 기대값과 수집 결과로 판정
function rr_judge([string]$expect) {
  $p = $expect.Split(':')
  $kind = $p[0]; $rule = ''; $dim = ''
  if ($p.Count -gt 1) { $rule = $p[1] }
  if ($p.Count -gt 2) { $dim = $p[2] }
  $n = rr_ev_count $rule $dim
  $blocked = @($Case.Hist | Where-Object { $_ -eq '429' -or $_ -eq '403' }).Count
  $ds = $rule; if ($dim -ne '') { $ds = "$rule/$dim" }
  switch ($kind) {
    'DETECT' {
      if ($n -gt 0) { $Case.Verdict = 'PASS' }
      elseif ($G.VerifySrc -eq 'none') {
        if ((rr_rule_mode $rule) -eq 'ENFORCE' -and $blocked -gt 0) { $Case.Verdict = 'PASS'; $Case.Note = '응답 코드(429/403)로 판정' }
        else { $Case.Verdict = 'UNVERIFIED'; $Case.Note = '탐지 확인 수단 없음' }
      } else { $Case.Verdict = 'FAIL'; $Case.Note = "$ds 이벤트 없음" }
    }
    'NONE' {
      if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED' }
      elseif ($n -eq 0) { $Case.Verdict = 'PASS' }
      else { $Case.Verdict = 'FAIL'; $Case.Note = "오탐: $rule 이벤트 $n 건" }
    }
    'EVADE' {
      if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED' }
      elseif ($n -eq 0) { $Case.Verdict = 'LIMIT'; $Case.Note = '우회됨(예상된 한계)' }
      else { $Case.Verdict = 'PASS'; $Case.Note = "한계로 예상했지만 $rule 로 탐지됨" }
    }
    default { $Case.Verdict = 'INFO' }
  }
}

function rr_record($id, $rule, $expect, $verdict, $sent, $codes, $events, $note) {
  rr_append (Join-Path $G.LogDir 'results.tsv') "$id`t$rule`t$expect`t$verdict`t$sent`t$codes`t$events`t$note`n"
  $G.Results.Add("$id|$verdict|$note")
}

function rr_summary {
  if (-not $G.LogDir -or $G.Results.Count -eq 0) { return }
  Write-Host ''
  Write-Host "== 결과 [$($G.Suite)] 실행 $($G.RunId) - 요청 $($G.ReqTotal) 건"
  foreach ($r in $G.Results) {
    $p = $r.Split([char]'|', 3)
    Write-Host ('  {0,-8} {1,-10} {2}' -f $p[0], $p[1], $p[2])
  }
  Write-Host '  PASS=정상 / FAIL=기대와 다름(확인 필요) / LIMIT=알려진 한계로 우회됨 / FINDING=취약 의심 / SKIP·UNVERIFIED=판정 못 함'
  Write-Host "  결과 표: $(Join-Path $G.LogDir 'results.tsv')  요청 기록: $(Join-Path $G.LogDir 'requests.log')"
  $G.Results.Clear()
}

# ================================================================ 운영 도구(release-blocks, tune-rules) 공통 시작
# 케이스 없이 설정·대상 확인·운영 API 확인만 한다.
function rr_tool_init([string]$suite) {
  $G.Suite = $suite
  rr_load_config
  rr_check_target
  if ($C.ADMIN_API_KEY -eq '') { rr_die 'ADMIN_API_KEY 가 없습니다(rroundpay.env)' }
  $G.Curl = rr_find_curl
  $G.RunId = $env:RR_RUN_ID; if (-not $G.RunId) { $G.RunId = (Get-Date).ToString('MMddHHmmss') }
  $G.LogDir = Join-Path $RR_ROOT ("logs\" + (Get-Date).ToString('yyyy-MM-dd') + "\tools")
  $null = New-Item -ItemType Directory -Path $G.LogDir -Force
  $G.Tmp = rr_pick_tmp
  $Case.Id = 'TOOL'; $Case.Tag = "aegis-rr/$($G.RunId)-tool"; $Case.Hist = (New-Object 'System.Collections.Generic.List[string]')
  Write-Host "== aegis POC [$suite] ($(rr_kst) KST) 운영 API $($C.ADMIN_URL)$($C.ADMIN_BASE_PATH)"
}
# 사용자 확인. -y 면 묻지 않음
function rr_confirm([string]$msg) {
  if ($G.AssumeYes) { return $true }
  if (-not (rr_interactive)) { rr_die '대화형 터미널이 아닙니다. 확인 없이 하려면 -y 를 주세요' }
  $a = Read-Host "  $msg [y/N]"
  return ($a -match '^(y|Y|yes)$')
}
# 날짜 값을 ISO 문자열로(PowerShell 7 의 ConvertFrom-Json 은 날짜 문자열을 DateTime 으로 바꿈)
function rr_ts($v) {
  if ($v -is [DateTime]) { return $v.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
  return "$v"
}
