# R07 비정상 클라이언트 (필수 헤더 누락 또는 차단 User-Agent 포함) - r07-client.sh 의 PowerShell 판
# 케이스마다 새 디바이스 ID 로 1~몇 건만 보냅니다(R07 은 디바이스당 첫 위반만 기록).
. (Join-Path $PSScriptRoot 'lib.ps1')

function ua_case([string]$ua) { $Req.UA = "$ua $($Case.Tag)"; rr_one $C.API_PATH }
# 디바이스 헤더를 뺀 필수 헤더 목록
function req_headers { return @(rr_split_list $C.REQUIRED_HEADERS ',' | Where-Object { $_ -ne $C.DEVICE_ID_HEADER }) }

function c01 { ua_case 'curl/8.8.0' }
function c02 { ua_case 'python-requests/2.31.0' }
function c03 { ua_case 'Go-http-client/1.1' }
function c04 { ua_case 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36' }
function c05 { ua_case "$($C.BROWSER_USER_AGENT) Playwright/1.40" }
function c06 { ua_case 'PYTHON-REQUESTS/2.31.0' }
function c07 { ua_case 'python requests/2.31.0' }
function c08 { ua_case $C.BROWSER_USER_AGENT }

# User-Agent 헤더 자체가 없음 - 태그를 못 붙이므로 이 케이스 시작 이후 UA 없는 R07 이벤트로 판정
function c09 { $Req.UA = ''; rr_one $C.API_PATH; $Case.Custom = 'c09_judge' }
function c09_judge {
  $need = ((rr_split_list $C.REQUIRED_HEADERS ',') -contains 'User-Agent')
  if (-not $G.AdminOk) { $Case.Verdict = 'UNVERIFIED'; $Case.Note = 'UA 가 없어 태그로 찾을 수 없음(운영 API 필요)'; return }
  rr_admin 'GET' "/events?from=$($Case.StartIso)&ruleId=R07&size=200"
  $o = rr_admin_json
  $n = @(@($o.items) | Where-Object { $null -ne $_ -and $null -eq $_.userAgent }).Count
  if ($need) {
    if ($n -gt 0) { $Case.Verdict = 'PASS'; $Case.Note = 'UA 없음이 MISSING_HEADER 로 기록' }
    else { $Case.Verdict = 'FAIL'; $Case.Note = 'User-Agent 가 필수인데 이벤트 없음' }
  } else {
    if ($n -gt 0) { $Case.Verdict = 'PASS' }
    else { $Case.Verdict = 'LIMIT'; $Case.Note = 'UA 없는 요청은 R07 로 안 잡힘 - aegis.identity.required-headers 에 User-Agent 추가 검토' }
  }
}

# 필수 헤더를 하나씩 빼고 1건씩(디바이스 헤더 누락은 IP 기준이라 R07-14 에서 따로 봄)
function c10 {
  foreach ($h in (req_headers)) {
    rr_new_device "$($Case.Id)-$h"; $Req.Omit = $h; $Req.UA = "$($C.APP_USER_AGENT) $($Case.Tag)-$h"
    rr_one $C.API_PATH
  }
  $Case.Custom = 'c10_judge'
}
function c10_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  $miss = ''
  foreach ($h in (req_headers)) { if (-not (rr_ev_has_detail "MISSING_HEADER:$h")) { $miss += " $h" } }
  if ($miss -eq '') { $Case.Verdict = 'PASS'; $Case.Note = '필수 헤더 각각의 누락이 모두 기록됨' }
  else { $Case.Verdict = 'FAIL'; $Case.Note = "기록 안 된 누락:$miss" }
}

# 첫 필수 헤더(디바이스 헤더 제외)를 빈 값, 공백 값으로
function c11 {
  $h = @(req_headers) | Select-Object -First 1
  if (-not $h) { $Case.Verdict = 'SKIP'; $Case.Note = '디바이스 헤더 외 필수 헤더 없음'; return }
  $Req.Omit = $h; $Req.Extra = @("$h;"); $Req.UA = "$($C.APP_USER_AGENT) $($Case.Tag)-empty"; rr_one $C.API_PATH
  rr_new_device "$($Case.Id)-b"; $Req.Extra = @("${h}:    "); $Req.UA = "$($C.APP_USER_AGENT) $($Case.Tag)-blank"; rr_one $C.API_PATH
  $Case.Custom = 'c11_judge'
}
function c11_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  $e = rr_ev_count 'R07' '' '-empty'; $b = rr_ev_count 'R07' '' '-blank'
  if ($e -gt 0 -and $b -gt 0) { $Case.Verdict = 'PASS'; $Case.Note = '빈 값·공백 값 모두 누락으로 기록' }
  else { $Case.Verdict = 'FAIL'; $Case.Note = "빈 값 $e 건, 공백 값 $b 건 기록" }
}

# 필수 헤더를 모두 의미 없는 값으로 채움 - 존재만 보므로 통과(한계)
function c12 {
  $Req.AppHeaders = $false; $Req.Device = '0'
  $Req.Extra = @(req_headers | ForEach-Object { "${_}: x" })
  rr_one $C.API_PATH
}
# 헤더 이름을 소문자로 - HTTP 헤더 이름은 대소문자 무관이므로 정상 처리되어야 함
function c13 {
  $Req.AppHeaders = $false
  $x = @($G.AppHeaderLines | ForEach-Object { $k = $_.IndexOf(':'); $_.Substring(0, $k).ToLowerInvariant() + $_.Substring($k) })
  $x += "$($C.DEVICE_ID_HEADER.ToLowerInvariant()): $($Req.Device)"
  $Req.Extra = $x; $Req.Device = ''
  rr_one $C.API_PATH
}
# 디바이스 헤더 없이 차단 UA - IP 기준으로 기록(디바이스 헤더가 필수면 사유는 MISSING_HEADER:<디바이스 헤더>)
function c14 {
  $Req.Device = ''; $Req.Omit = $C.DEVICE_ID_HEADER; ua_case 'Scrapy/2.11 (+https://scrapy.org)'
  $Case.Hint = 'IP 기준 R07 은 같은 IP·사유로 60초에 1건만 남김. 1분 안에 다시 돌리면 FAIL 로 보일 수 있음(R01-08 도 같은 사유)'
}
# 면제 경로에서 필수 헤더 누락 - 기록되지 않아야 함
function c15 { $Req.AppHeaders = $false; rr_one $C.R07_EXEMPT_PATH }
# 면제 경로라도 차단 UA 는 기록
function c16 { $Req.UA = "python-requests/2.31.0 $($Case.Tag)"; rr_one $C.R07_EXEMPT_PATH }

rr_case 'R07-01' 'R07' 'curl User-Agent' 'DETECT:R07:DEVICE' 'c01'
rr_case 'R07-02' 'R07' 'python-requests User-Agent' 'DETECT:R07:DEVICE' 'c02'
rr_case 'R07-03' 'R07' 'Go-http-client User-Agent' 'DETECT:R07:DEVICE' 'c03'
rr_case 'R07-04' 'R07' 'HeadlessChrome(브라우저 모양) User-Agent' 'DETECT:R07:DEVICE' 'c04'
rr_case 'R07-05' 'R07' '브라우저 UA 뒤에 Playwright' 'DETECT:R07:DEVICE' 'c05'
rr_case 'R07-06' 'R07' '대문자 PYTHON-REQUESTS' 'DETECT:R07:DEVICE' 'c06'
rr_case 'R07-07' 'R07' "공백으로 바꾼 'python requests'" 'EVADE:R07' 'c07'
rr_case 'R07-08' 'R07' '일반 브라우저 UA 위장(필수 헤더 있음)' 'EVADE:R07' 'c08'
rr_case 'R07-09' 'R07' 'User-Agent 헤더 없음' 'CUSTOM' 'c09'
rr_case 'R07-10' 'R07' '필수 헤더를 하나씩 누락(디바이스 헤더 제외)' 'CUSTOM' 'c10'
rr_case 'R07-11' 'R07' '필수 헤더 빈 값·공백 값' 'CUSTOM' 'c11'
rr_case 'R07-12' 'R07' '필수 헤더를 의미 없는 값(x)으로 채움' 'EVADE:R07' 'c12'
rr_case 'R07-13' 'R07' '헤더 이름 소문자' 'NONE:R07' 'c13'
rr_case 'R07-14' 'R07' '디바이스 헤더 없이 차단 UA(IP 기준)' 'DETECT:R07:IP' 'c14'
rr_case 'R07-15' 'R07' '면제 경로에서 필수 헤더 누락' 'NONE:R07' 'c15' 'exempt'
rr_case 'R07-16' 'R07' '면제 경로에서 차단 UA' 'DETECT:R07' 'c16' 'exempt'

rr_main 'R07 비정상 클라이언트' $args $MyInvocation.MyCommand.Name
