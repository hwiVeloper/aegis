# 증적(이벤트) 기록 안전성: 공격자가 보낸 UA·헤더·경로가 증적·로그를 오염시키지 못하는지 - logsafety.sh 의 PowerShell 판
# 차단 UA 를 섞어 R07 이벤트를 일부러 남기고, 운영 API 로 받은 이벤트의 텍스트 칸에 제어 문자 등이 남아 있는지 봅니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

$ESC = [string][char]0x1B
$U2028 = [string][char]0x2028   # 줄 구분자
$U202E = [string][char]0x202E   # 글자 방향 뒤집기
$ZWSP = [string][char]0x200B    # 폭 없는 공백
$BOM = [string][char]0xFEFF
$TAB = [string][char]9

# 이벤트의 텍스트 칸(UA, 경로, detail, 헤더 이름·값)
function event_texts($e) {
  $t = @("$($e.userAgent)", "$($e.path)", "$($e.detail)")
  if ($null -ne $e.clientHeaders) { foreach ($p in $e.clientHeaders.PSObject.Properties) { $t += "$($p.Name)"; $t += "$($p.Value)" } }
  return $t
}
# 이벤트에서 위험 문자 찾기 → 찾은 이름 목록('' = 깨끗, NO_EVENT = 이벤트 없음)
function scan_events {
  if ($Case.Events.Count -eq 0) { return 'NO_EVENT' }
  $found = @()
  foreach ($ev in $Case.Events) {
    foreach ($s in (event_texts $ev.Raw)) {
      foreach ($ch in $s.ToCharArray()) {
        $u = [int]$ch
        if ($u -eq 9 -or $u -eq 10 -or $u -eq 13) { $found += '탭/줄바꿈' }
        elseif ($u -lt 0x20 -or ($u -ge 0x7F -and $u -le 0x9F)) { $found += "제어문자(U+$($u.ToString('X4')))" }
        elseif ($u -eq 0x2028 -or $u -eq 0x2029) { $found += "U+$($u.ToString('X4'))" }
        elseif ($u -eq 0x202E -or $u -eq 0x202D) { $found += "U+$($u.ToString('X4'))" }
        elseif ($u -eq 0x200B) { $found += 'ZWSP' }
        elseif ($u -eq 0xFEFF) { $found += 'BOM' }
      }
    }
  }
  return ((@($found | Select-Object -Unique)) -join ' ')
}
function safety_judge {
  if ($G.VerifySrc -ne 'api') { $Case.Verdict = 'UNVERIFIED'; $Case.Note = '운영 API 로만 원문 확인 가능'; return }
  $r = scan_events
  if ($r -eq 'NO_EVENT') {
    if ($G.Code -eq '400') { $Case.Verdict = 'PASS'; $Case.Note = '서버가 요청 자체를 거부(400) - 증적까지 안 옴' }
    else { $Case.Verdict = 'FAIL'; $Case.Note = "이벤트 없음(응답 $($G.Code))" }
  } elseif ($r -eq '') { $Case.Verdict = 'PASS'; $Case.Note = '위험 문자 제거됨' }
  else { $Case.Verdict = 'FINDING'; $Case.Note = "증적에 남음: $r" }
}
# 첫 APP_HEADERS 헤더 이름
function first_app_header { return $G.AppHeaderNames[0] }

function c01 { $Req.UA = "python-requests/2.32 ${ESC}[2J${ESC}[31mFAKE $($Case.Tag)"; rr_one $C.API_PATH; $Case.Custom = 'safety_judge' }
function c02 { $Req.UA = "python-requests/2.32 ${U2028}2026-01-01 INFO fake ${U202E}gnp.exe ${ZWSP}${BOM} $($Case.Tag)"; rr_one $C.API_PATH; $Case.Custom = 'safety_judge' }
# 탭은 헤더 값 안에서 허용되는 문자라 서버까지 옴
function c03 { $Req.UA = "python-requests/2.32${TAB}ruleId=R01, action=BLOCK${TAB}$($Case.Tag)"; rr_one $C.API_PATH; $Case.Custom = 'safety_judge' }
# 증적으로 남는 앱 헤더 값에 제어 문자
function c04 {
  $Req.UA = "python-requests/2.32 $($Case.Tag)"
  $h = first_app_header; $Req.Omit = $h
  $Req.Extra = @("${h}: 1.0${ESC}[31m${U202E}x${U2028}y")
  rr_one $C.API_PATH; $Case.Custom = 'safety_judge'
}
# 경로에 인코딩한 CR LF·ESC (로그 줄 위조 시도)
function c05 {
  $Req.UA = "python-requests/2.32 $($Case.Tag)"; $Req.PathAsIs = $true
  rr_one "$($C.API_PATH)/%0d%0a2026-01-01%20INFO%20forged%1b%5b31m"; $Case.Custom = 'safety_judge'
}
# 아주 긴 UA(1000바이트) - 증적의 userAgent 는 512바이트 이하로 잘려야 함
function c06 { $Req.UA = "python-requests/2.32 $($Case.Tag) " + ('A' * 1000); rr_one $C.API_PATH; $Case.Custom = 'c06_judge' }
function c06_judge {
  if ($G.VerifySrc -ne 'api') { $Case.Verdict = 'UNVERIFIED'; return }
  if ($Case.Events.Count -eq 0) { $Case.Verdict = 'FAIL'; $Case.Note = "이벤트 없음(응답 $($G.Code))"; return }
  $len = $RR_UTF8.GetByteCount("$($Case.Events[0].Raw.userAgent)")
  if ($len -le 512) { $Case.Verdict = 'PASS'; $Case.Note = "userAgent ${len}바이트로 잘림" }
  else { $Case.Verdict = 'FINDING'; $Case.Note = "userAgent ${len}바이트 그대로 저장" }
}
# 헤더 값으로 JSON 필드 끼워 넣기(증적 헤더 JSON 이 깨지지 않는지)
function c07 {
  $Req.UA = "python-requests/2.32 $($Case.Tag)"
  $h = first_app_header; $Req.Omit = $h
  $Req.Extra = @("${h}: 1.0"",""injected"":""1", 'X-Json: {"a":"b"},"injected":"1')
  rr_one $C.API_PATH; $Case.Custom = 'c07_judge'
}
function c07_judge {
  if ($G.VerifySrc -ne 'api') { $Case.Verdict = 'UNVERIFIED'; return }
  if ($Case.Events.Count -eq 0) { $Case.Verdict = 'INFO'; $Case.Note = "이벤트 없음(응답 $($G.Code)) - 서버가 헤더를 거부했을 수 있음"; return }
  $inj = $false
  foreach ($ev in $Case.Events) {
    if ($ev.Raw.PSObject.Properties.Name -contains 'injected') { $inj = $true }
    if ($null -ne $ev.Raw.clientHeaders -and $ev.Raw.clientHeaders.PSObject.Properties.Name -contains 'injected') { $inj = $true }
  }
  if ($inj) { $Case.Verdict = 'FINDING'; $Case.Note = '헤더 값이 JSON 필드로 끼어듦' }
  else { $Case.Verdict = 'PASS'; $Case.Note = '증적 JSON 구조 유지' }
}

rr_case 'LS-01' 'EVIDENCE' 'UA 에 ESC 터미널 제어 문자' 'CUSTOM' 'c01'
rr_case 'LS-02' 'EVIDENCE' 'UA 에 U+2028·U+202E·폭 없는 공백·BOM' 'CUSTOM' 'c02'
rr_case 'LS-03' 'EVIDENCE' 'UA 에 탭과 가짜 로그 필드' 'CUSTOM' 'c03'
rr_case 'LS-04' 'EVIDENCE' '증적 헤더 값에 제어 문자' 'CUSTOM' 'c04'
rr_case 'LS-05' 'EVIDENCE' '경로에 인코딩한 CR LF·ESC' 'CUSTOM' 'c05'
rr_case 'LS-06' 'EVIDENCE' '1000바이트 UA' 'CUSTOM' 'c06'
rr_case 'LS-07' 'EVIDENCE' '증적 헤더 값으로 JSON 필드 끼워 넣기' 'CUSTOM' 'c07'

rr_main '증적 기록 안전성' $args $MyInvocation.MyCommand.Name
