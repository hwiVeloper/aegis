# R03 같은 IP 대량 호출 (기본 60초 고정 창에 IP 당 600건 초과) - r03-ip.sh 의 PowerShell 판
# 디바이스를 요청마다 바꿔 DEVICE 기준을 피하는 공격을 IP 기준으로 잡는지 봅니다.
#
# 주의: R03 이 ENFORCE 면 반복 위반 시 이 PC 의 IP(사무실 공인/NAT IP 라면 같은 IP 를 쓰는 모든 사람)가
#       임시 차단될 수 있습니다. MONITOR 에서 돌리기를 권합니다. 이 스크립트는 ENFORCE 면 한 번 더 묻습니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

function per_for([long]$n) { return (rr_div ($n + 52) 53) }
function xff_rand { return "203.0.113.$($G.Rng.Next(250) + 1)" }

function c01 {
  $n = $C.R03_THRESHOLD + 30; $p = per_for $n
  rr_info "$n 건, 초당 $p 건, 요청마다 디바이스 교체"; rr_wait_next_window 60
  $Req.DeviceEach = $true; rr_spread $n $p $C.API_PATH
}
function c02 {
  $n = $C.R03_THRESHOLD - 20; $p = per_for $n
  rr_info "$n 건, 초당 $p 건, 요청마다 디바이스 교체"; rr_wait_next_window 60
  $Req.DeviceEach = $true; rr_spread $n $p $C.API_PATH
}
# 요청마다 X-Forwarded-For·X-Real-IP 를 무작위로 위조 - trusted-proxies 가 맞으면 위조 IP 는 무시되고 R03 로 잡혀야 함
$xff_vary = { param($i) $Req.Extra = @("X-Forwarded-For: $(xff_rand)", "X-Real-IP: $(xff_rand)") }
function c03 {
  $n = $C.R03_THRESHOLD + 30; $p = per_for $n
  rr_info "$n 건, 초당 $p 건, 디바이스 교체 + IP 헤더 위조"; rr_wait_next_window 60
  $Req.DeviceEach = $true; $Req.VaryFn = $xff_vary; rr_spread $n $p $C.API_PATH
  $Case.Custom = 'c03_judge'
}
function c03_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  $n = rr_ev_count 'R03' 'IP'
  $spoofed = @($Case.Events | Where-Object { $_.Rule -eq 'R03' -and $_.Ip -like '203.0.113.*' }).Count
  if ($spoofed -gt 0) { $Case.Verdict = 'FINDING'; $Case.Note = '위조한 IP(203.0.113.x)가 클라이언트 IP 로 쓰임 - trusted-proxies 확인' }
  elseif ($n -gt 0) { $Case.Verdict = 'PASS'; $Case.Note = '위조 헤더 무시, 실제 IP 로 탐지' }
  else { $Case.Verdict = 'FAIL'; $Case.Note = 'R03 이벤트 없음' }
}

$confirm_enforce = {
  if ((rr_rule_mode 'R03') -eq 'ENFORCE' -and -not $G.AssumeYes -and (rr_interactive)) {
    $a = Read-Host '  R03 이 ENFORCE 입니다. 이 PC 의 IP 가 제한·임시 차단될 수 있습니다. 계속하려면 ENFORCE 라고 입력'
    if ($a -cne 'ENFORCE') { Write-Host '  취소'; exit 1 }
  }
}

rr_case 'R03-01' 'R03' '같은 IP, 디바이스 회전으로 기준값+30 건' 'DETECT:R03:IP' 'c01'
rr_case 'R03-02' 'R03' '같은 IP, 기준값-20 건(경계값)' 'NONE:R03' 'c02'
rr_case 'R03-03' 'R03' '디바이스 회전 + X-Forwarded-For·X-Real-IP 위조' 'CUSTOM' 'c03'

rr_main 'R03 같은 IP 대량 호출' $args $MyInvocation.MyCommand.Name $confirm_enforce
