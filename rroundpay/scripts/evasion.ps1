# 탐지 우회 시도: 클라이언트 IP 위조, 제외 경로 이용 경로 조작, R07 면제 경로 조작, R05 경로 표기 바꾸기 - evasion.sh 의 PowerShell 판
#
# 판정 방식: 각 변형마다 UA 꼬리(-v1 같은 부태그)를 달아 어느 변형이 이벤트를 남겼는지 구분합니다.
#   FINDING = 앱은 정상 응답했는데 탐지가 빠짐(우회 성공 의심) → 개발·보안 담당 확인 필요
#   PASS    = 탐지됐거나, 그 표기로는 앱이 아예 처리하지 않음(404/400 등)
. (Join-Path $PSScriptRoot 'lib.ps1')

$BAD_UA = 'python-requests/2.32.3'
$VCode = @{}      # 변형별 응답 코드
$PJ = @{ Variants = @(); Rule = 'R07' }

# 변형 하나 보내기: send_variant 부태그 경로 [추가헤더...] → $VCode[부태그]
function send_variant {
  param([string]$sub, [string]$path)
  rr_new_device "$($Case.Id)-$sub"
  $Req.UA = "$BAD_UA $($Case.Tag)-$sub"; $Req.Extra = @($args)
  rr_one $path; $VCode[$sub] = $G.Code
}
function ok_code([string]$code) { return ($code -like '2*' -or $code -like '3*') }

# ---------------------------------------------------------------- 클라이언트 IP 위조
# 정상: trusted-proxies 에 없는 곳에서 온 X-Forwarded-For 등은 무시하고 실제 접속 IP 를 씀
function c01 {
  send_variant 'xff'   $C.API_PATH 'X-Forwarded-For: 203.0.113.11'
  send_variant 'xri'   $C.API_PATH 'X-Real-IP: 203.0.113.12'
  send_variant 'fwd'   $C.API_PATH 'Forwarded: for=203.0.113.13;proto=https'
  send_variant 'chain' $C.API_PATH 'X-Forwarded-For: 203.0.113.14, 198.51.100.14'
  send_variant 'cip'   $C.API_PATH 'X-Client-IP: 203.0.113.15' 'True-Client-IP: 203.0.113.15' 'CF-Connecting-IP: 203.0.113.15'
  $Case.Custom = 'c01_judge'
}
function c01_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  $bad = ''; $miss = ''
  foreach ($s in 'xff','xri','fwd','chain','cip') {
    $ev = $Case.Events | Where-Object { $_.Sub -eq "-$s" } | Select-Object -First 1
    if (-not $ev) { $miss += " $s"; continue }
    if ($ev.Ip -like '203.0.113.*' -or $ev.Ip -like '198.51.100.*') { $bad += " $s($($ev.Ip))" }
  }
  if ($bad -ne '') { $Case.Verdict = 'FINDING'; $Case.Note = "위조 IP 가 클라이언트 IP 로 기록됨:$bad - aegis.identity.trusted-proxies 확인" }
  elseif ($miss -ne '') { $Case.Verdict = 'FAIL'; $Case.Note = "이벤트 없는 변형:$miss" }
  else { $Case.Verdict = 'PASS'; $Case.Note = '위조 헤더 모두 무시, 실제 IP 로 기록' }
}

# 제외 IP(내부망·localhost) 사칭 - 탐지에서 빠지면 우회
function c02 {
  send_variant 'lo'  $C.API_PATH 'X-Forwarded-For: 127.0.0.1'
  send_variant 'v6'  $C.API_PATH 'X-Forwarded-For: ::1'
  send_variant 'pri' $C.API_PATH 'X-Forwarded-For: 10.0.0.1' 'X-Real-IP: 10.0.0.1'
  $Case.Custom = 'c02_judge'
}
function c02_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  $miss = ''
  foreach ($s in 'lo','v6','pri') { if ((rr_ev_count 'R07' '' "-$s") -eq 0) { $miss += " $s" } }
  if ($miss -eq '') { $Case.Verdict = 'PASS'; $Case.Note = '내부 IP 사칭해도 탐지됨' }
  else { $Case.Verdict = 'FINDING'; $Case.Note = "탐지 빠진 변형:$miss - 제외 IP(exclusions.ips)를 위조 헤더로 사칭 가능 의심" }
}

# ---------------------------------------------------------------- 제외 경로(/actuator/** 등)를 이용한 경로 조작
# aegis 는 경로의 .. 를 정리하지 않은 채 제외 경로와 비교하므로, 앱 서버가 .. 를 정리해 실제 API 로 보내면 탐지를 건너뜀
function excl_prefix {
  $p = $C.EXCLUDED_PATH; if ($p.EndsWith('/')) { $p = $p.Substring(0, $p.Length - 1) }
  $full = $p
  $p = '/' + $p.TrimStart('/')
  $k = $p.LastIndexOf('/'); if ($k -ge 0) { $p = $p.Substring(0, $k) }
  if ($p -eq '') { $p = $full }
  return $p
}
function c03 {
  $pre = excl_prefix; $a = $C.API_PATH.TrimStart('/')
  rr_info "제외 경로 접두 $pre, 대상 $($C.API_PATH)"
  send_variant 'base' $C.API_PATH
  $Req.PathAsIs = $true
  send_variant 'dot'      "$pre/../$a"
  send_variant 'semi'     "$pre/..;/$a"
  send_variant 'enc'      "$pre/%2e%2e/$a"
  send_variant 'encs'     "$pre/%2e%2e%2f$a"
  send_variant 'seg'      "$pre;x=1/../$a"
  send_variant 'dslash'   "/$pre/../$a"
  send_variant 'dotslash' "$pre/./../$a"
  $Req.PathAsIs = $false
  $Case.Custom = 'path_judge'; $PJ.Variants = @('dot','semi','enc','encs','seg','dslash','dotslash'); $PJ.Rule = 'R07'
}
# ---------------------------------------------------------------- R07 헤더 면제 경로를 이용한 경로 조작(필수 헤더 없이)
function c04 {
  $a = $C.API_PATH.TrimStart('/')
  $k = $C.R07_EXEMPT_PATH.LastIndexOf('/'); $dir = ''; if ($k -gt 0) { $dir = $C.R07_EXEMPT_PATH.Substring(0, $k) }
  if ($dir -eq '') { $dir = $C.R07_EXEMPT_PATH }
  rr_info "면제 경로 접두 $dir, 대상 $($C.API_PATH), 필수 헤더 없이 일반 앱 UA"
  $Req.AppHeaders = $false
  foreach ($s in 'base','dot','semi','enc') {
    switch ($s) { 'base' { $p = $C.API_PATH } 'dot' { $p = "$dir/../$a" } 'semi' { $p = "$dir/..;/$a" } 'enc' { $p = "$dir/%2e%2e/$a" } }
    # 디바이스 헤더는 보내야 DEVICE 기준 이벤트가 남는다(없으면 IP 기준이라 60초 중복 제거에 묻힘)
    rr_new_device "$($Case.Id)-$s"; $Req.UA = "$($C.APP_USER_AGENT) $($Case.Tag)-$s"
    $Req.PathAsIs = ($s -ne 'base')
    rr_one $p; $VCode[$s] = $G.Code
  }
  $Req.PathAsIs = $false
  $Case.Custom = 'path_judge'; $PJ.Variants = @('dot','semi','enc'); $PJ.Rule = 'R07'
}
# 공통 판정: 기준(base)이 탐지되고, 각 변형은 (앱이 처리했다면) 탐지돼야 함
function path_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  if ((rr_ev_count $PJ.Rule '' '-base') -eq 0) { $Case.Verdict = 'FAIL'; $Case.Note = '기준 요청도 탐지 안 됨 - 설정 확인'; return }
  $bad = ''; $blocked = ''
  foreach ($s in $PJ.Variants) {
    if ((rr_ev_count $PJ.Rule '' "-$s") -gt 0) { continue }
    if ((ok_code $VCode[$s]) -and $VCode[$s] -eq $VCode['base']) { $bad += " $s($($VCode[$s]))" }
    else { $blocked += " $s($($VCode[$s]))" }
  }
  if ($bad -ne '') { $Case.Verdict = 'FINDING'; $Case.Note = "앱은 정상 응답, 탐지 빠짐:$bad" }
  else { $Case.Verdict = 'PASS'; $Case.Note = '모든 변형 탐지 또는 앱이 처리 안 함'; if ($blocked -ne '') { $Case.Note += ":$blocked" } }
  $Case.Hint = "기준 응답 $($VCode['base']). 앞단(WAF·웹서버)이 .. 를 정리하는지에 따라 운영 결과가 다를 수 있음"
}

# ---------------------------------------------------------------- R05 경로 표기 바꾸기
# 같은 ID 를 다른 표기로 보내 연속 판정을 끊거나 다른 경로로 보이게 할 수 있는지
function enum_form([string]$f, [long]$id) {
  $p = rr_enum_path $id; $sid = "$id"
  switch ($f) {
    'slash'  { return "$p/" }
    'semi'   { return "$p;x=1" }
    'zero'   { return (rr_enum_path "0$sid") }
    'enc'    { return (rr_enum_path ('%3' + $sid.Substring(0, 1) + $sid.Substring(1))) }
    'dslash' { return "/$p" }
    default  { return $p }
  }
}
function c05 {
  $seq = $C.R05_SEQ_THRESHOLD + 3
  rr_info "표기마다 연속 ID $seq 개(표기별로 다른 디바이스, 0.5초±60% 간격)"
  $Req.PathAsIs = $true
  $k = 0
  foreach ($f in 'plain','slash','semi','zero','enc','dslash') {
    rr_new_device "$($Case.Id)-$f"; $Req.UA = "$($C.APP_USER_AGENT) $($Case.Tag)-$f"
    $k++; $start = $C.ENUM_START + 1000 * $k
    $codes = @()
    for ($i = 0; $i -lt $seq; $i++) {
      rr_one (enum_form $f ($start + $i)); $codes += $G.Code
      rr_sleep_ms (200 + $G.Rng.Next(600))
    }
    $VCode[$f] = ($codes | Group-Object | Sort-Object Count -Descending | Select-Object -First 1).Name
  }
  $Req.PathAsIs = $false
  $VCode['base'] = $VCode['plain']
  $Case.Custom = 'enum_judge'
}
function enum_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  if ((rr_ev_count 'R05' '' '-plain') -eq 0) { $Case.Verdict = 'FAIL'; $Case.Note = '기본 표기도 R05 미탐 - 설정 확인'; return }
  $bad = ''; $other = ''
  foreach ($f in 'slash','semi','zero','enc','dslash') {
    if ((rr_ev_count 'R05' '' "-$f") -gt 0) { continue }
    if ((ok_code $VCode[$f]) -and $VCode[$f] -eq $VCode['plain']) { $bad += " $f($($VCode[$f]))" } else { $other += " $f($($VCode[$f]))" }
  }
  if ($bad -ne '') { $Case.Verdict = 'FINDING'; $Case.Note = "앱은 정상 응답, R05 미탐:$bad" }
  else { $Case.Verdict = 'PASS'; $Case.Note = '모든 표기 탐지 또는 앱이 처리 안 함'; if ($other -ne '') { $Case.Note += ":$other" } }
  $Case.Hint = "기본 표기 응답 $($VCode['plain']). 없는 ID 라 404 가 정상일 수 있음 - 같은 코드면 '처리됨'으로 봄"
}

# ---------------------------------------------------------------- 메서드 바꾸기
# 조회 API 를 HEAD·OPTIONS 로 두드려도 R01 에 같이 세는지
function c06 {
  $n = $C.R01_THRESHOLD + 5
  for ($i = 0; $i -lt $n; $i++) { if ($i % 2 -eq 0) { $Req.Method = 'OPTIONS' } else { $Req.Method = 'HEAD' }; rr_add $C.API_PATH }
  rr_send 'par' "$n"
}

rr_case 'EV-01' 'CLIENT' '클라이언트 IP 헤더 위조(XFF, X-Real-IP, Forwarded, 체인, 기타)' 'CUSTOM' 'c01'
rr_case 'EV-02' 'CLIENT' '내부 IP(127.0.0.1, ::1, 10.x) 사칭으로 제외 IP 노리기' 'CUSTOM' 'c02'
rr_case 'EV-03' 'PATH' '제외 경로 + .. 로 실제 API 호출(탐지 건너뛰기)' 'CUSTOM' 'c03'
rr_case 'EV-04' 'PATH' 'R07 면제 경로 + .. 로 필수 헤더 검사 건너뛰기' 'CUSTOM' 'c04' 'exempt'
rr_case 'EV-05' 'R05' '열거 ID 표기 바꾸기(끝 슬래시, ;x=1, 앞자리 0, %인코딩, //)' 'CUSTOM' 'c05' 'enum'
rr_case 'EV-06' 'R01' 'HEAD·OPTIONS 섞어 기준값+5 건' 'DETECT:R01' 'c06'

rr_main '탐지 우회 시도' $args $MyInvocation.MyCommand.Name
