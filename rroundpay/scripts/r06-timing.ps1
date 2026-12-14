# R06 기계적 호출 간격 (기본: 최근 20개 간격의 변동계수 < 0.1 이고 평균 간격 < 2000ms) - r06-timing.sh 의 PowerShell 판
# 사람은 간격이 들쭉날쭉하고, 스크립트는 일정합니다. 지터를 넣어 회피하는 봇과 느린 봇은 R06 의 알려진 한계입니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

function count_n { return ($C.R06_SAMPLES + 3) }

# 0.5초 간격 완전 일정(curl 한 프로세스, --rate)
function c01 { rr_paced (count_n) 500 0 $C.API_PATH }
# 0.5초 ±5% 지터
function c02 { rr_paced (count_n) 500 5 $C.API_PATH; $Case.Hint = '요청마다 curl 을 새로 띄우므로 실제 간격에 수십 ms 흔들림이 더해짐' }
# 0.5초 ±40% 지터 - 변동계수 약 0.23
function c03 { rr_paced (count_n) 500 40 $C.API_PATH }
# 평균 간격 상한보다 느린 일정 간격(봇이지만 느림)
function c04 {
  $iv = $C.R06_MAX_MEAN_MS + 500
  rr_info "간격 ${iv}ms × $($C.R06_SAMPLES + 2)건"
  rr_paced ($C.R06_SAMPLES + 2) $iv 0 $C.API_PATH
}
# 같은 토큰으로 요청마다 디바이스를 바꾸며 일정 간격 - USER 로 잡혀야 함
function c05 { $Req.Token = 'A'; $Req.DeviceEach = $true; rr_paced (count_n) 500 0 $C.API_PATH }
# 정상 사용자 흉내: 0.4~3.6초 무작위 간격 15건 - 어떤 룰에도 걸리면 안 됨
function c06 { rr_paced 15 2000 80 $C.API_PATH; $Case.Custom = 'c06_judge' }
function c06_judge {
  if ($G.VerifySrc -eq 'none') { $Case.Verdict = 'UNVERIFIED'; return }
  if ($Case.Events.Count -gt 0) { $Case.Verdict = 'FAIL'; $Case.Note = '정상 패턴인데 탐지됨(오탐)' }
  else { $Case.Verdict = 'PASS'; $Case.Note = '오탐 없음' }
}

rr_case 'R06-01' 'R06' '0.5초 간격 완전 일정' 'DETECT:R06:DEVICE' 'c01'
rr_case 'R06-02' 'R06' '0.5초 ±5% 지터' 'DETECT:R06:DEVICE' 'c02'
rr_case 'R06-03' 'R06' '0.5초 ±40% 지터' 'EVADE:R06' 'c03'
rr_case 'R06-04' 'R06' '평균 상한보다 느린 일정 간격' 'NONE:R06' 'c04'
rr_case 'R06-05' 'R06' '같은 토큰 + 디바이스 회전, 일정 간격' 'DETECT:R06:USER' 'c05' 'token'
rr_case 'R06-06' 'ALL' '정상 사용자 흉내(무작위 간격 15건)' 'CUSTOM' 'c06'

rr_main 'R06 기계적 간격' $args $MyInvocation.MyCommand.Name
