# R02 분당 과다 호출 (기본 60초 고정 창에 300건 초과, DEVICE·USER 기준) - r02-sustained.sh 의 PowerShell 판
# 케이스 하나가 1~2분 걸립니다. 초당 묶음은 R01 기준값보다 작게, 묶음 전송이라 R06 도 건드리지 않습니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

# 초당 묶음 크기(R01 에 안 걸리게)
function safe_per { return ($C.R01_THRESHOLD - 2) }
# n 건을 55초 이내에: 필요한 초당 수
function per_for([long]$n) { $p = rr_div ($n + 54) 55; $sp = safe_per; if ($p -gt $sp) { $p = $sp }; return $p }

function c01 {
  $n = $C.R02_THRESHOLD + 20; $p = per_for $n
  if ((rr_div ($n + $p - 1) $p) -gt 57) { $Case.Verdict = 'SKIP'; $Case.Note = "R01 기준값 안에서 60초에 $n 건을 못 보냄"; return }
  rr_info "$n 건, 초당 $p 건"; rr_wait_next_window 60; rr_spread $n $p $C.API_PATH
}
function c02 {
  $n = $C.R02_THRESHOLD - 10; $p = per_for $n
  rr_info "$n 건, 초당 $p 건"; rr_wait_next_window 60; rr_spread $n $p $C.API_PATH
}
# 창 경계 걸치기: 창 N 의 마지막 29초 + 창 N+1 의 처음 29초에 각각 기준값 미만 → 60초 안에 기준값 초과지만 창마다는 미만
function c03 {
  $p = safe_per; $half = $p * 28; if ($half -ge $C.R02_THRESHOLD) { $half = $C.R02_THRESHOLD - 1 }
  rr_info "창 경계 앞뒤로 $half 건씩(초당 $p 건), 합계 $($half * 2) 건"
  $t = rr_now_ms
  if (((rr_div $t 1000) % 60) -gt 30) { rr_wait_next_window 60 0 }
  $t = rr_now_ms; rr_sleep_ms ((31 - (rr_div $t 1000) % 60) * 1000 - $t % 1000)
  rr_spread $half $p $C.API_PATH
  $t = rr_now_ms
  if (((rr_div $t 1000) % 60) -gt 30) { rr_sleep_ms ((60 - (rr_div $t 1000) % 60) * 1000 - $t % 1000 + 200) }
  rr_spread $half $p $C.API_PATH
  $Case.Hint = '고정 60초 창의 성질. 서버·PC 시계 차이가 크면 한 창에 몰려 탐지될 수 있음'
}
# 50건마다 디바이스 교체(인증 없음)
$dev50 = { param($i) if ($i % 50 -eq 0) { rr_new_device "$($Case.Id)-$i" } }
function c04 {
  $n = $C.R02_THRESHOLD + 50; $p = per_for $n
  rr_info "$n 건, 초당 $p 건, 50건마다 디바이스 교체"; rr_wait_next_window 60; $Req.VaryFn = $dev50; rr_spread $n $p $C.API_PATH
}
function c05 {
  $n = $C.R02_THRESHOLD + 50; $p = per_for $n
  rr_info "$n 건, 초당 $p 건, 같은 토큰 + 50건마다 디바이스 교체"; rr_wait_next_window 60
  $Req.Token = 'A'; $Req.VaryFn = $dev50; rr_spread $n $p $C.API_PATH
}

rr_case 'R02-01' 'R02' '1분 안에 기준값+20 건' 'DETECT:R02:DEVICE' 'c01'
rr_case 'R02-02' 'R02' '1분 안에 기준값-10 건(경계값)' 'NONE:R02' 'c02'
rr_case 'R02-03' 'R02' '60초 창 경계에 걸쳐 나눠 보내기' 'EVADE:R02' 'c03'
rr_case 'R02-04' 'R02' '50건마다 디바이스 교체(인증 없음)' 'EVADE:R02' 'c04'
rr_case 'R02-05' 'R02' '같은 토큰 + 50건마다 디바이스 교체' 'DETECT:R02:USER' 'c05' 'token'

rr_main 'R02 분당 과다 호출' $args $MyInvocation.MyCommand.Name
