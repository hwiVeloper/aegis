# R04 조회 API 과다 사용 (기본 하루(UTC 기준, 한국 09:00 초기화)에 고객당 2000건 초과, R04_PATH 패턴만) - r04-volume.sh 의 PowerShell 판
# 기본 기준값은 POC 로 보내기에 너무 큽니다. tune-rules.ps1 로 테스트 환경의 R04 기준값을 낮춘 뒤 돌리세요.
# 같은 계정은 하루 창에 첫 위반 1건만 기록되므로, 같은 날 두 번째 실행은 새 이벤트가 없을 수 있습니다.
# 또 R04 는 "기준값+1 번째" 요청에서만 기록하므로, 다른 시험(API_PATH 가 R04 경로에 들면 그것도 셈)으로 계정 사용량이
# 이미 새 기준값을 넘은 뒤에 기준값을 낮추면 그날은 기록되지 않습니다. 그날 첫 시험으로 돌리세요.
. (Join-Path $PSScriptRoot 'lib.ps1')

# 고객 기준 R01(초당)·R02(분당)에 안 걸리는 속도
function per_sec {
  $a = $C.R01_THRESHOLD - 1; $b = rr_div ($C.R02_THRESHOLD - 1) 60
  if ($b -lt $a) { $a = $b }; if ($a -lt 1) { $a = 1 }
  return $a
}
function too_many([long]$n) {
  if ($n -gt $C.R04_MAX_REQUESTS) {
    $Case.Verdict = 'SKIP'
    $Case.Note = "$n 건 필요(R04 기준값 $($C.R04_THRESHOLD)) > R04_MAX_REQUESTS $($C.R04_MAX_REQUESTS). tune-rules.ps1 로 기준값을 낮추세요"
    return $true
  }
  return $false
}

function c01 {
  $n = $C.R04_THRESHOLD + 5; if (too_many $n) { return }
  $ps = per_sec
  rr_info "$n 건, 초당 $ps 건(약 $(rr_div $n $ps)초), 요청마다 디바이스 교체"
  $Req.Token = 'A'; $Req.DeviceEach = $true; rr_spread $n $ps $C.R04_PATH
  $Case.Custom = 'r04_judge'
}
$qs = { param($i) "$($C.R04_PATH)?page=$($i % 7)&_=$i" }
function c02 {
  $n = $C.R04_THRESHOLD + 5; if (too_many $n) { return }
  $Req.Token = 'B'; $Req.DeviceEach = $true; rr_spread $n (per_sec) $qs
  $Case.Custom = 'r04_judge'
}
function c03 {
  $n = $C.R04_THRESHOLD + 10; if (too_many $n) { return }
  rr_info "$n 건을 계정 A/B 에 반씩"
  $Req.TokenAlt = $true; $Req.DeviceEach = $true; rr_spread $n (per_sec) $C.R04_PATH
  $Case.Hint = '이 케이스 전에 같은 날 A·B 로 R04 를 이미 넘겼다면 남은 건수가 달라 결과가 바뀝니다'
}

# 이번 실행에서 못 찾으면, 하루 창 안에 이전 실행이 이미 남긴 R04 이벤트가 있는지 확인
function r04_judge {
  if ((rr_ev_count 'R04' 'USER') -gt 0) { $Case.Verdict = 'PASS'; return }
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  if ($G.AdminOk) {
    $w = 86400; if ($Rules['R04'].Window -match '^\d+$') { $w = [long]$Rules['R04'].Window }
    $now = rr_epoch
    rr_admin 'GET' "/events?from=$(rr_iso_utc ($now - $now % $w))&ruleId=R04&size=200"
    if ((rr_admin_text).Contains('aegis-rr/')) {
      $Case.Verdict = 'INFO'; $Case.Note = '이번 창에서 이전 실행이 이미 R04 를 남김(창당 1건). 다음 창(한국 09:00 이후)에 다시'; return
    }
  }
  $Case.Verdict = 'FAIL'; $Case.Note = 'R04/USER 이벤트 없음'
  $Case.Hint = 'R04 는 하루 창에서 기준값+1 번째 요청 때만 기록됨. 이 계정이 오늘 다른 시험으로 이미 새 기준값을 넘겨 있었다면 기준값을 낮춰도 기록되지 않음 - R04 를 그날 첫 시험으로 돌리거나 기준값을 그날 사용량보다 높게'
}

rr_case 'R04-01' 'R04' '계정 A/B 로 나눠 기준값+10 건(계정당 기준값 이하)' 'EVADE:R04' 'c03' 'token2,r04'
rr_case 'R04-02' 'R04' '계정 A 로 R04 경로 기준값+5 건(디바이스 회전)' 'CUSTOM' 'c01' 'token,r04'
rr_case 'R04-03' 'R04' '계정 B 로 쿼리스트링을 바꿔 가며 기준값+5 건' 'CUSTOM' 'c02' 'token2,r04'

rr_main 'R04 조회 API 과다 사용' $args $MyInvocation.MyCommand.Name
