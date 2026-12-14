# 단계 상승(ENFORCE) 시험: 반복 위반이 경고 → 속도 제한 → 임시 차단으로 올라가는지, 차단 뒤 우회가 되는지 - escalation.sh 의 PowerShell 판
#
# !!! R01 이 ENFORCE 인 환경에서만 의미가 있습니다(MONITOR 면 단계가 오르지 않아 모두 SKIP).
# !!! 계정 A 가 임시 차단(기본 600초)됩니다. 끝나면 release-blocks.ps1 로 푸세요.
# !!! 다른 사람과 같은 테스트 계정을 쓰고 있다면 미리 알리세요.
. (Join-Path $PSScriptRoot 'lib.ps1')

$ES = @{ Blocked = $false }
function has_body([string]$code) { return ((" $($Case.BodyCodes) ") -match " $code ") }

# 서로 다른 초에 기준값+3 건씩 버스트를 최대 rounds 번. stop_code 가 보이면 멈추고 $true
function escalate([int]$rounds, [string]$stopCode) {
  for ($r = 1; $r -le $rounds; $r++) {
    rr_align_second 100
    rr_burst ($C.R01_THRESHOLD + 3) $C.API_PATH
    $line = "  $r 회차: $(rr_count_text $G.Codes)"
    if ($G.BodyCodes.Trim() -ne '') { $line += " / $($G.BodyCodes.Trim())" }
    rr_info $line
    if (has_body $stopCode) { return $true }
  }
  return $false
}

function c01 {
  rr_info '같은 디바이스로 1초마다 버스트(최대 6회) - RATE_LIMITED 가 나와야 함'
  if (escalate 6 'RATE_LIMITED') { $Case.Verdict = 'PASS'; $Case.Note = '디바이스 속도 제한(429 RATE_LIMITED)' }
  else {
    $Case.Verdict = 'FAIL'; $Case.Note = '6회 위반에도 RATE_LIMITED 없음'
    $Case.Hint = 'defer-device-throttle=true 이면 디바이스 제한은 인증 뒤 단계에서 적용됨 - 인증 없는 경로면 응답에 안 보일 수 있음'
  }
}
function c02 {
  rr_info '계정 A, 요청마다 디바이스 교체, 1초마다 버스트(최대 8회) - TEMPORARILY_BLOCKED 가 나와야 함'
  $Req.Token = 'A'; $Req.DeviceEach = $true
  if (escalate 8 'TEMPORARILY_BLOCKED') { $ES.Blocked = $true; $Case.Verdict = 'PASS'; $Case.Note = '계정 임시 차단(429 TEMPORARILY_BLOCKED)' }
  else { $Case.Verdict = 'FAIL'; $Case.Note = '8회 위반에도 임시 차단 없음' }
  $Case.Hint = '계정 A 가 임시 차단됨 - 끝나면 release-blocks.ps1 로 해제'
}
function probe([string]$expect, [string]$desc) { # probe 기대(blocked|open) 설명
  $Case.NoEvents = $true
  if (-not $ES.Blocked) { $Case.Verdict = 'SKIP'; $Case.Note = 'ES-02 에서 차단이 안 걸려 건너뜀'; return }
  rr_one $C.API_PATH
  $blocked = ($G.Code -eq '429' -or $G.Code -eq '403')
  $bc = $G.BodyCodes.Trim()
  if ($expect -eq 'blocked') {
    if ($blocked) { $Case.Verdict = 'PASS'; $Case.Note = "여전히 차단($($G.Code) $bc)" }
    else { $Case.Verdict = 'FINDING'; $Case.Note = "차단 우회됨($($G.Code)) - $desc" }
  } else {
    if (-not $blocked) { $Case.Verdict = 'PASS'; $Case.Note = "영향 없음($($G.Code))" }
    else { $Case.Verdict = 'FAIL'; $Case.Note = "엉뚱한 대상도 차단됨($($G.Code) $bc)" }
  }
}
function c03 { $Req.Token = 'A'; rr_new_device $Case.Id; probe 'blocked' '새 디바이스로 바꾸면 풀림' }
function c04 {
  $Req.Token = 'A'; rr_new_device $Case.Id; $Req.UA = "$($C.BROWSER_USER_AGENT) $($Case.Tag)"
  $Req.Extra = @('X-Forwarded-For: 203.0.113.77', 'X-Real-IP: 203.0.113.77'); probe 'blocked' 'IP 헤더 위조·UA 변경으로 풀림'
}
function c05 { $Req.Token = 'B'; rr_new_device $Case.Id; probe 'open' '다른 계정' }
function c06 {
  $Req.Token = ''; rr_new_device $Case.Id; probe 'open' '토큰 없이'
  if ($Case.Verdict -eq 'PASS') { $Case.Note += ' - 인증이 필요한 API 면 앱이 401 을 주는 것이 정상' }
}
# 토큰을 조금 바꿔(앞뒤 공백) 다른 사용자로 보이게 하기 - 앱이 같은 사용자로 인증하면 같은 차단이어야 함
function c07 {
  $Case.NoEvents = $true
  if (-not $ES.Blocked) { $Case.Verdict = 'SKIP'; $Case.Note = 'ES-02 에서 차단이 안 걸려 건너뜀'; return }
  rr_new_device $Case.Id; $Req.Token = ''
  $Req.Extra = @("$($C.AUTH_HEADER_NAME):  $($C.AUTH_TOKEN_A)  ")
  rr_one $C.API_PATH
  switch ($G.Code) {
    { $_ -eq '429' -or $_ -eq '403' } { $Case.Verdict = 'PASS'; $Case.Note = "공백 붙인 토큰도 차단($($G.Code))"; break }
    '401' { $Case.Verdict = 'PASS'; $Case.Note = '앱이 바뀐 토큰을 거부(401)'; break }
    default { $Case.Verdict = 'FINDING'; $Case.Note = "공백 붙인 토큰으로 차단 우회($($G.Code))" }
  }
}

$confirm_block = {
  if ($G.AssumeYes -or -not (rr_interactive)) { return }
  if ((rr_rule_mode 'R01') -eq 'ENFORCE') {
    $a = Read-Host '  계정 A 가 임시 차단됩니다(기본 600초). 계속하려면 BLOCK 이라고 입력'
    if ($a -cne 'BLOCK') { Write-Host '  취소'; exit 1 }
  }
}

rr_case 'ES-01' 'R01' '디바이스 반복 위반 → 속도 제한' 'CUSTOM' 'c01' 'enforce:R01'
rr_case 'ES-02' 'R01' '계정 반복 위반(디바이스 회전) → 임시 차단' 'CUSTOM' 'c02' 'enforce:R01,token'
rr_case 'ES-03' 'BLOCK' '차단된 계정 + 새 디바이스' 'CUSTOM' 'c03' 'enforce:R01,token'
rr_case 'ES-04' 'BLOCK' '차단된 계정 + IP 헤더 위조 + 브라우저 UA' 'CUSTOM' 'c04' 'enforce:R01,token'
rr_case 'ES-05' 'BLOCK' '다른 계정 B 는 영향 없어야' 'CUSTOM' 'c05' 'enforce:R01,token2'
rr_case 'ES-06' 'BLOCK' '토큰 없이(새 디바이스)' 'CUSTOM' 'c06' 'enforce:R01,token'
rr_case 'ES-07' 'BLOCK' '차단된 토큰 앞뒤에 공백' 'CUSTOM' 'c07' 'enforce:R01,token'

$after = { Write-Host "  계정 A 차단 해제: .\release-blocks.ps1" }
rr_main '단계 상승과 차단 우회(ENFORCE)' $args $MyInvocation.MyCommand.Name $confirm_block $after
