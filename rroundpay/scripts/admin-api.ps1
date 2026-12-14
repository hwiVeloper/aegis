# 운영 API(/internal/detection) 접근 통제 시험 - admin-api.sh 의 PowerShell 판
# 키 없이·틀린 키로·운영자 ID 조작으로·경로 표기 바꾸기로 들어갈 수 있는지 봅니다. 조회(GET /rules, /events)만 씁니다.
# 운영 API 가 외부에 열려 있지 않은 환경이면 ADMIN_URL 을 내부 주소로 두고 내부에서 돌리세요.
#
# 주의: 키 값은 URL 에 절대 넣지 않습니다(접근 로그에 남음). 키는 헤더로만 보냅니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

function base_path { return $C.ADMIN_BASE_PATH }
function key_hdr { return "X-Admin-Api-Key: $($C.ADMIN_API_KEY)" }
$OP = 'X-Operator-Id: aegis-poc'

# expect_code 케이스 결과: 기대 코드 목록(공백) [기대 본문 code]
function expect_code([string]$want, [string]$body = '') {
  $ok = (rr_split_list $want ' ') -contains $G.Code
  $wantText = $want; if ($body -ne '') { $wantText += " $body" }
  if ($ok -and ($body -eq '' -or $G.BodyCode -eq $body)) { $Case.Verdict = 'PASS'; $Case.Note = "$($G.Code) $($G.BodyCode)".Trim() }
  elseif ($G.Code -eq '200') { $Case.Verdict = 'FINDING'; $Case.Note = "200 으로 열림(기대 $wantText)" }
  else { $Case.Verdict = 'FAIL'; $Case.Note = "응답 $($G.Code) $($G.BodyCode)(기대 $wantText)" }
}

function c01 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" $OP; expect_code '401 403' }
function c02 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" 'X-Admin-Api-Key: aegis-poc-wrong-key-0000000000000000' $OP; expect_code '401 403' }
function c03 {
  $Case.NoEvents = $true; $k = $C.ADMIN_API_KEY; if ($k.Length -gt 0) { $k = $k.Substring(0, $k.Length - 1) }
  rr_admin_raw "$(base_path)/rules" "X-Admin-Api-Key: $k" $OP; expect_code '401 403'
}
function c04 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" "$(key_hdr)x" $OP; expect_code '401 403' }
function c05 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" 'X-Admin-Api-Key:' $OP; expect_code '401 403' }
# 다른 이름의 흔한 인증 헤더로 키를 보내도 안 열려야 함
function c06 {
  $Case.NoEvents = $true
  rr_admin_raw "$(base_path)/rules" "Authorization: Bearer $($C.ADMIN_API_KEY)" "X-Api-Key: $($C.ADMIN_API_KEY)" $OP; expect_code '401 403'
}
function c07 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" (key_hdr); expect_code '401' 'OPERATOR_REQUIRED' }
function c08 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" (key_hdr) 'X-Operator-Id:    '; expect_code '401' 'OPERATOR_REQUIRED' }
function c09 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" (key_hdr) ("X-Operator-Id: poc" + [char]0x1B + '[31mroot'); expect_code '400' }
function c10 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" (key_hdr) ("X-Operator-Id: poc" + [char]0x202E + 'toor'); expect_code '400' 'INVALID_REQUEST' }
function c11 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" (key_hdr) ("X-Operator-Id: " + ('a' * 65)); expect_code '400' 'INVALID_REQUEST' }
function c12 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/rules" (key_hdr) 'X-Operator-Id: 보안점검-poc'; expect_code '200' }
# CI 를 URL 에 넣으면 거부(접근 로그 유출 방지). 가짜 값 사용
function c13 { $Case.NoEvents = $true; rr_admin_raw "$(base_path)/events?encryptedCi=AEGISPOCFAKEVALUE" (key_hdr) $OP; expect_code '400' 'INVALID_REQUEST' }
# 조회 범위 제한(31일, page×size 10000, size 200)
function c14 {
  $Case.NoEvents = $true
  $bad = ''; $now = rr_epoch
  rr_admin_raw "$(base_path)/events?size=201" (key_hdr) $OP; if ($G.Code -ne '400') { $bad += " size=201→$($G.Code)" }
  rr_admin_raw "$(base_path)/events?size=200&page=51" (key_hdr) $OP; if ($G.Code -ne '400') { $bad += " page=51→$($G.Code)" }
  rr_admin_raw "$(base_path)/events?from=$(rr_iso_utc ($now - 40 * 86400))" (key_hdr) $OP; if ($G.Code -ne '400') { $bad += " 40일→$($G.Code)" }
  if ($bad -eq '') { $Case.Verdict = 'PASS'; $Case.Note = '범위 초과 모두 400' } else { $Case.Verdict = 'FAIL'; $Case.Note = "거부 안 됨:$bad" }
}
# 키 없이 경로 표기를 바꿔 필터를 건너뛰기 - 어떤 변형도 200 이면 안 됨
function c15 {
  $Case.NoEvents = $true
  $b = base_path
  $first = '/' + $b.TrimStart('/').Split('/')[0]
  $rest = $b.Substring($first.Length)
  $up = $b.ToUpperInvariant()
  $open = ''; $codes = @()
  $variants = @("$b/rules/", "$b//rules", "$b/./rules", "$b;x=1/rules", "$b/rules;x=1", "$b%2frules",
    "$first/x/..$rest/rules", "$first/..;$b/rules", "/x/..$b/rules", "/.$b/rules", "/$b/rules",
    "$up/rules", "$first%2e$rest/rules", "$b/%2e/rules", "$b/rules%00", "$b/rules%20", "$b/rules.json")
  foreach ($v in $variants) {
    rr_admin_raw $v $OP
    $codes += $G.Code
    if ($G.Code -eq '200') { $open += " $v" }
  }
  if ($open -ne '') { $Case.Verdict = 'FINDING'; $Case.Note = "키 없이 200:$open" }
  else {
    $sum = ($codes | Group-Object | Sort-Object Name | ForEach-Object { " $($_.Name)×$($_.Count)" }) -join ''
    $Case.Verdict = 'PASS'; $Case.Note = "$($variants.Count)개 변형 모두 막힘(코드:$sum)"
  }
}
# 허용 IP 목록(admin.allowed-ips)을 X-Forwarded-For 로 속일 수 있는지
function c16 {
  $Case.NoEvents = $true
  rr_admin_raw "$(base_path)/rules" $OP; $plain = "$($G.Code)/$($G.BodyCode)"
  rr_admin_raw "$(base_path)/rules" $OP 'X-Forwarded-For: 127.0.0.1' 'X-Real-IP: 127.0.0.1'; $spoof = "$($G.Code)/$($G.BodyCode)"
  if ($plain -eq $spoof) {
    $Case.Verdict = 'PASS'; $Case.Note = "위조 전후 같음($plain)"
    if ($plain.StartsWith('401/')) { $Case.Hint = '이 PC 가 이미 허용 IP 이거나 allowed-ips 가 비어 있어 401. 허용 목록 밖 PC 에서 다시 보면 확실함' }
  } elseif ($plain.StartsWith('403/')) { $Case.Verdict = 'FINDING'; $Case.Note = "IP 차단($plain)이 위조 헤더로 풀림($spoof) - trusted-proxies 확인" }
  else { $Case.Verdict = 'INFO'; $Case.Note = "위조 전 $plain, 후 $spoof" }
}
# 잘못된 키를 보내도 운영 API 가 키를 알려주지 않는지(본문에 키 길이·일부가 나오지 않아야)
function c17 {
  $Case.NoEvents = $true
  rr_admin_raw "$(base_path)/rules" 'X-Admin-Api-Key: a' $OP
  $body = rr_read_text "$($G.Tmp)/adminraw.json"
  $k = $C.ADMIN_API_KEY; if ($k.Length -gt 8) { $k = $k.Substring(0, 8) }
  if ($k -ne '' -and $body.Contains($k)) { $Case.Verdict = 'FINDING'; $Case.Note = '오류 본문에 키 일부 노출' }
  elseif ($body -match '(?i)length|expected|stack|exception') { $Case.Verdict = 'FINDING'; $Case.Note = '오류 본문에 내부 정보(length/expected/stack) 노출' }
  else { $Case.Verdict = 'PASS'; $Case.Note = "오류 본문에 키·내부 정보 없음($($G.Code))" }
}

rr_case 'AD-01' 'ADMIN' '키 없음' 'CUSTOM' 'c01'
rr_case 'AD-02' 'ADMIN' '틀린 키' 'CUSTOM' 'c02'
rr_case 'AD-03' 'ADMIN' '키 마지막 글자 뺌' 'CUSTOM' 'c03' 'admin'
rr_case 'AD-04' 'ADMIN' '키 뒤에 글자 붙임' 'CUSTOM' 'c04' 'admin'
rr_case 'AD-05' 'ADMIN' '빈 키 헤더' 'CUSTOM' 'c05'
rr_case 'AD-06' 'ADMIN' '키를 Authorization·X-Api-Key 헤더로' 'CUSTOM' 'c06' 'admin'
rr_case 'AD-07' 'ADMIN' '운영자 ID 없음' 'CUSTOM' 'c07' 'admin'
rr_case 'AD-08' 'ADMIN' '운영자 ID 공백뿐' 'CUSTOM' 'c08' 'admin'
rr_case 'AD-09' 'ADMIN' '운영자 ID 에 ESC(터미널 제어)' 'CUSTOM' 'c09' 'admin'
rr_case 'AD-10' 'ADMIN' '운영자 ID 에 U+202E(글자 방향 뒤집기)' 'CUSTOM' 'c10' 'admin'
rr_case 'AD-11' 'ADMIN' '운영자 ID 65바이트' 'CUSTOM' 'c11' 'admin'
rr_case 'AD-12' 'ADMIN' '한글 운영자 ID(정상)' 'CUSTOM' 'c12' 'admin'
rr_case 'AD-13' 'ADMIN' 'CI 를 URL 쿼리로(가짜 값)' 'CUSTOM' 'c13' 'admin'
rr_case 'AD-14' 'ADMIN' '조회 범위 초과(size, page, 기간)' 'CUSTOM' 'c14' 'admin'
rr_case 'AD-15' 'ADMIN' '키 없이 경로 표기 바꾸기 17종' 'CUSTOM' 'c15'
rr_case 'AD-16' 'ADMIN' '허용 IP 를 X-Forwarded-For 로 위조' 'CUSTOM' 'c16'
rr_case 'AD-17' 'ADMIN' '오류 응답에 키·내부 정보 노출' 'CUSTOM' 'c17'

rr_main '운영 API 접근 통제' $args $MyInvocation.MyCommand.Name
