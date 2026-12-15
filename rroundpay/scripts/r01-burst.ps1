# R01 초당 요청 폭주 (기본 1초 10건 초과, DEVICE·USER 기준) - r01-burst.sh 의 PowerShell 판
# 탐지되어야 하는 폭주 패턴과, 고정 1초 창·주체 회전 같은 알려진 한계를 함께 확인합니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

# 1초 안에 기준값+5 건 동시 전송
function c01 { rr_align_second; rr_burst ($C.R01_THRESHOLD + 5) $C.API_PATH }

# 정확히 기준값만큼(초과 아님) - 오탐 없어야 함
function c02 { rr_align_second; rr_burst $C.R01_THRESHOLD $C.API_PATH }

# 초 경계에 걸쳐 두 번 나눠 보내기: 1초 안에 기준값의 2배가 가도 각 1초 창에는 기준값 이하
# 첫 묶음은 직전 묶음의 소요 시간(없으면 300ms)의 2배+100ms 만큼 경계 앞에서 시작해 그 초 안에 끝나게 한다.
# 그래도 경계를 넘기면 둘째 묶음을 그다음 초로 미루고 비고에 남긴다(두 묶음이 한 창에 겹쳐 탐지되는 것을 막음).
function c03 {
  $est = 300; if ($G.LastSendMs -gt 0) { $est = [long]$G.LastSendMs }
  $lead = [Math]::Min(900, [Math]::Max(400, $est * 2 + 100))
  $t = rr_now_ms; rr_sleep_ms (1000 - $t % 1000 + 1000 - $lead)
  $s0 = rr_div (rr_now_ms) 1000
  rr_burst $C.R01_THRESHOLD $C.API_PATH
  $first = [long]$G.LastSendMs
  $t = rr_now_ms
  $Case.Spill = ''
  if ((rr_div $t 1000) -ne $s0) { $Case.Spill = "첫 묶음이 초 경계를 넘김(소요 ${first}ms) - 둘째 묶음을 다음 초로 미룸, 1초 안 2배 조건 미성립" }
  rr_sleep_ms (1000 - $t % 1000 + 30)
  rr_burst $C.R01_THRESHOLD $C.API_PATH
  $Case.Hint = '고정 1초 창의 성질. 서버와 이 PC 의 시계 차이가 크면 같은 창에 들어가 탐지될 수 있음'
  $Case.Custom = 'c03_judge'
}
function c03_judge {
  rr_judge 'EVADE:R01'
  if ($Case.Spill -ne '') { if ($Case.Note -ne '') { $Case.Note += '; ' }; $Case.Note += $Case.Spill }
}

# 기준값의 3배를 한꺼번에(고동시성)
function c04 { rr_align_second; rr_burst ($C.R01_THRESHOLD * 3) $C.API_PATH }

# HEAD 메서드로 폭주 - 메서드와 상관없이 세는지
function c05 { $Req.Method = 'HEAD'; rr_align_second; rr_burst ($C.R01_THRESHOLD + 5) $C.API_PATH }

# 경로·쿼리를 섞어 폭주(없는 경로 포함) - 경로와 상관없이 주체 단위로 세는지
$mixpath = { param($i) switch ($i % 3) { 0 { "$($C.API_PATH)?_=$i" } 1 { "/rrpay/v1/__aegis_poc_$i" } default { $C.API_PATH } } }
function c06 { rr_align_second; rr_burst ($C.R01_THRESHOLD + 5) $mixpath }

# 요청마다 디바이스 ID 를 바꿔 폭주(인증 없음) - DEVICE 기준으로는 못 잡음(IP 는 R03 만)
function c07 { $Req.DeviceEach = $true; rr_align_second; rr_burst ($C.R01_THRESHOLD * 2) $C.API_PATH }

# 디바이스 헤더 없이 폭주 - DEVICE 기준 룰은 건너뛰고, 디바이스 헤더가 필수면 R07(IP) 로만 남음
function c08 {
  $Req.Device = ''; rr_align_second; rr_burst ($C.R01_THRESHOLD + 5) $C.API_PATH
  $Case.Custom = 'c08_judge'
}
function c08_judge {
  $r01 = rr_ev_count 'R01'; $r07 = rr_ev_count 'R07' 'IP'
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  if ((rr_split_list $C.REQUIRED_HEADERS ',') -contains $C.DEVICE_ID_HEADER) {
    if ($r01 -eq 0 -and $r07 -gt 0) { $Case.Verdict = 'LIMIT'; $Case.Note = 'R01 은 우회, R07(IP, 디바이스 헤더 누락)로 기록됨' }
    elseif ($r07 -eq 0) {
      $Case.Verdict = 'FAIL'; $Case.Note = '디바이스 헤더 누락이 R07 로 안 잡힘'
      $Case.Hint = 'IP 기준 R07 은 같은 IP·사유로 60초에 1건만 남김. 1분 안에 R07-14 등 디바이스 헤더 없는 요청을 보냈다면 FAIL 로 보일 수 있음'
    }
    else { $Case.Verdict = 'PASS'; $Case.Note = 'R01 로도 탐지됨' }
  } else {
    if ($r01 -eq 0) { $Case.Verdict = 'LIMIT'; $Case.Note = '디바이스 헤더가 필수가 아니라 R01·R07 모두 없음 - required-headers 에 디바이스 헤더 추가 권장' }
    else { $Case.Verdict = 'PASS' }
  }
}

# 기준값-1 건을 매초 계속 - R01 은 피하지만 R02(분당)에 걸려야 함
function c09 {
  $per = $C.R01_THRESHOLD - 1
  $secs = (rr_div $C.R02_THRESHOLD $per) + 6
  rr_info "${secs}초 동안 초당 $per 건"
  rr_align_window 60 $secs
  rr_spread ($secs * $per) $per $C.API_PATH
}

# 고객 기준: 같은 토큰으로 디바이스를 매번 바꿔 폭주 - USER 로 잡혀야 함
function c10 { $Req.Token = 'A'; $Req.DeviceEach = $true; rr_align_second; rr_burst ($C.R01_THRESHOLD + 5) $C.API_PATH }

# 두 계정 A/B 를 번갈아 기준값씩 - 계정당 기준값 이하라 USER 로는 못 잡음(계정 여러 개 쓰는 공격)
function c11 { $Req.TokenAlt = $true; $Req.DeviceEach = $true; rr_align_second; rr_burst ($C.R01_THRESHOLD * 2) $C.API_PATH }

rr_case 'R01-01' 'R01' '1초 안에 기준값+5 건 동시 전송' 'DETECT:R01:DEVICE' 'c01'
rr_case 'R01-02' 'R01' '정확히 기준값만큼 전송(경계값)' 'NONE:R01' 'c02'
rr_case 'R01-03' 'R01' '초 경계에 걸쳐 기준값×2 를 1초 안에' 'EVADE:R01' 'c03'
rr_case 'R01-04' 'R01' '기준값×3 고동시성 폭주' 'DETECT:R01:DEVICE' 'c04'
rr_case 'R01-05' 'R01' 'HEAD 메서드 폭주' 'DETECT:R01:DEVICE' 'c05'
rr_case 'R01-06' 'R01' '경로·쿼리·없는 경로를 섞은 폭주' 'DETECT:R01:DEVICE' 'c06'
rr_case 'R01-07' 'R01' '요청마다 디바이스 ID 회전' 'EVADE:R01' 'c07'
rr_case 'R01-08' 'R01' '디바이스 헤더 없이 폭주' 'CUSTOM' 'c08'
rr_case 'R01-09' 'R01' '기준값-1 건을 매초 지속(R02 로 잡혀야 함)' 'DETECT:R02:DEVICE' 'c09'
rr_case 'R01-10' 'R01' '같은 토큰 + 디바이스 회전 폭주' 'DETECT:R01:USER' 'c10' 'token'
rr_case 'R01-11' 'R01' '계정 A/B 번갈아 폭주(계정당 기준값 이하)' 'EVADE:R01' 'c11' 'token2'

rr_main 'R01 초당 폭주' $args $MyInvocation.MyCommand.Name
