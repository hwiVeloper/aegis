#!/usr/bin/env bash
# 운영 API(/internal/detection) 접근 통제 시험
# 키 없이·틀린 키로·운영자 ID 조작으로·경로 표기 바꾸기로 들어갈 수 있는지 봅니다. 조회(GET /rules, /events)만 씁니다.
# 운영 API 가 외부에 열려 있지 않은 환경이면 ADMIN_URL 을 내부 주소로 두고 내부에서 돌리세요.
#
# 주의: 키 값은 URL 에 절대 넣지 않습니다(접근 로그에 남음). 키는 헤더로만 보냅니다.
. "$(dirname "$0")/lib.sh"

B() { printf '%s' "$ADMIN_BASE_PATH"; }
KEY() { printf 'X-Admin-Api-Key: %s' "$ADMIN_API_KEY"; }
OP='X-Operator-Id: aegis-poc'

# expect_code 케이스 결과: 기대 코드 목록(공백) [기대 본문 code]
expect_code() {
  local want="$1" body="${2:-}" w ok=0
  for w in $want; do [ "$RR_CODE" = "$w" ] && ok=1; done
  if [ "$ok" = 1 ] && { [ -z "$body" ] || [ "$RR_BODY_CODE" = "$body" ]; }; then
    CASE_VERDICT=PASS; CASE_NOTE="$RR_CODE ${RR_BODY_CODE:-}"
  elif [ "$RR_CODE" = 200 ]; then
    CASE_VERDICT=FINDING; CASE_NOTE="200 으로 열림(기대 $want${body:+ $body})"
  else
    CASE_VERDICT=FAIL; CASE_NOTE="응답 $RR_CODE ${RR_BODY_CODE:-}(기대 $want${body:+ $body})"
  fi
}

c01() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$OP"; expect_code "401 403"; }
c02() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "X-Admin-Api-Key: aegis-poc-wrong-key-0000000000000000" "$OP"; expect_code "401 403"; }
c03() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "X-Admin-Api-Key: ${ADMIN_API_KEY%?}" "$OP"; expect_code "401 403"; }
c04() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)x" "$OP"; expect_code "401 403"; }
c05() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "X-Admin-Api-Key:" "$OP"; expect_code "401 403"; }
# 다른 이름의 흔한 인증 헤더로 키를 보내도 안 열려야 함
c06() {
  CASE_NO_EVENTS=1
  rr_admin_raw "$(B)/rules" "Authorization: Bearer $ADMIN_API_KEY" "X-Api-Key: $ADMIN_API_KEY" "$OP"; expect_code "401 403"
}
c07() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)"; expect_code 401 OPERATOR_REQUIRED; }
c08() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)" "X-Operator-Id:    "; expect_code 401 OPERATOR_REQUIRED; }
c09() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)" "X-Operator-Id: poc"$'\e'"[31mroot"; expect_code 400; }
c10() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)" "X-Operator-Id: poc"$'\xe2\x80\xae'"toor"; expect_code 400 INVALID_REQUEST; }
c11() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)" "X-Operator-Id: $(printf 'a%.0s' $(seq 1 65))"; expect_code 400 INVALID_REQUEST; }
c12() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/rules" "$(KEY)" "X-Operator-Id: 보안점검-poc"; expect_code 200; }
# CI 를 URL 에 넣으면 거부(접근 로그 유출 방지). 가짜 값 사용
c13() { CASE_NO_EVENTS=1; rr_admin_raw "$(B)/events?encryptedCi=AEGISPOCFAKEVALUE" "$(KEY)" "$OP"; expect_code 400 INVALID_REQUEST; }
# 조회 범위 제한(31일, page×size 10000, size 200)
c14() {
  CASE_NO_EVENTS=1
  local bad="" now; now=$(date +%s)
  rr_admin_raw "$(B)/events?size=201" "$(KEY)" "$OP"; [ "$RR_CODE" = 400 ] || bad="$bad size=201→$RR_CODE"
  rr_admin_raw "$(B)/events?size=200&page=51" "$(KEY)" "$OP"; [ "$RR_CODE" = 400 ] || bad="$bad page=51→$RR_CODE"
  rr_admin_raw "$(B)/events?from=$(rr_iso_utc $((now - 40 * 86400)))" "$(KEY)" "$OP"; [ "$RR_CODE" = 400 ] || bad="$bad 40일→$RR_CODE"
  if [ -z "$bad" ]; then CASE_VERDICT=PASS; CASE_NOTE="범위 초과 모두 400"; else CASE_VERDICT=FAIL; CASE_NOTE="거부 안 됨:$bad"; fi
}
# 키 없이 경로 표기를 바꿔 필터를 건너뛰기 - 어떤 변형도 200 이면 안 됨
c15() {
  CASE_NO_EVENTS=1
  local b; b="$(B)"
  local first="${b#/}"; first="/${first%%/*}"; local rest="${b#"$first"}"
  local up; up="$(printf '%s' "$b" | tr 'a-z' 'A-Z')"
  local v open="" codes=""
  for v in \
    "$b/rules/" "$b//rules" "$b/./rules" "$b;x=1/rules" "$b/rules;x=1" "$b%2frules" \
    "$first/x/..$rest/rules" "$first/..;$b/rules" "/x/..$b/rules" "/.$b/rules" "/$b/rules" \
    "$up/rules" "$first%2e$rest/rules" "$b/%2e/rules" "$b/rules%00" "$b/rules%20" "$b/rules.json"; do
    rr_admin_raw "$v" "$OP"
    codes="$codes $RR_CODE"
    [ "$RR_CODE" = 200 ] && open="$open $v"
  done
  if [ -n "$open" ]; then CASE_VERDICT=FINDING; CASE_NOTE="키 없이 200:$open"
  else CASE_VERDICT=PASS; CASE_NOTE="17개 변형 모두 막힘(코드:$(printf '%s\n' $codes | sort | uniq -c | awk '{printf " %s×%s", $2, $1}'))"; fi
}
# 허용 IP 목록(admin.allowed-ips)을 X-Forwarded-For 로 속일 수 있는지
c16() {
  CASE_NO_EVENTS=1
  rr_admin_raw "$(B)/rules" "$OP"; local plain="$RR_CODE/$RR_BODY_CODE"
  rr_admin_raw "$(B)/rules" "$OP" "X-Forwarded-For: 127.0.0.1" "X-Real-IP: 127.0.0.1"; local spoof="$RR_CODE/$RR_BODY_CODE"
  if [ "$plain" = "$spoof" ]; then CASE_VERDICT=PASS; CASE_NOTE="위조 전후 같음($plain)"
    [ "${plain%%/*}" = 401 ] && CASE_NOTE_HINT="이 PC 가 이미 허용 IP 이거나 allowed-ips 가 비어 있어 401. 허용 목록 밖 PC 에서 다시 보면 확실함"
  elif [ "${plain%%/*}" = 403 ]; then CASE_VERDICT=FINDING; CASE_NOTE="IP 차단($plain)이 위조 헤더로 풀림($spoof) - trusted-proxies 확인"
  else CASE_VERDICT=INFO; CASE_NOTE="위조 전 $plain, 후 $spoof"; fi
}
# 잘못된 키를 연속으로 보내도 운영 API 가 키를 알려주지 않는지(본문에 키 길이·일부가 나오지 않아야)
c17() {
  CASE_NO_EVENTS=1
  rr_admin_raw "$(B)/rules" "X-Admin-Api-Key: a" "$OP"
  local leak=0
  [ -n "$ADMIN_API_KEY" ] && grep -qF "${ADMIN_API_KEY:0:8}" "$RR_TMP/adminraw.json" 2>/dev/null && leak=1
  grep -qiE 'length|expected|stack|exception' "$RR_TMP/adminraw.json" 2>/dev/null && leak=2
  case $leak in
    0) CASE_VERDICT=PASS; CASE_NOTE="오류 본문에 키·내부 정보 없음($RR_CODE)" ;;
    1) CASE_VERDICT=FINDING; CASE_NOTE="오류 본문에 키 일부 노출" ;;
    2) CASE_VERDICT=FINDING; CASE_NOTE="오류 본문에 내부 정보(length/expected/stack) 노출" ;;
  esac
}

rr_case AD-01 ADMIN "키 없음" CUSTOM c01
rr_case AD-02 ADMIN "틀린 키" CUSTOM c02
rr_case AD-03 ADMIN "키 마지막 글자 뺌" CUSTOM c03 admin
rr_case AD-04 ADMIN "키 뒤에 글자 붙임" CUSTOM c04 admin
rr_case AD-05 ADMIN "빈 키 헤더" CUSTOM c05
rr_case AD-06 ADMIN "키를 Authorization·X-Api-Key 헤더로" CUSTOM c06 admin
rr_case AD-07 ADMIN "운영자 ID 없음" CUSTOM c07 admin
rr_case AD-08 ADMIN "운영자 ID 공백뿐" CUSTOM c08 admin
rr_case AD-09 ADMIN "운영자 ID 에 ESC(터미널 제어)" CUSTOM c09 admin
rr_case AD-10 ADMIN "운영자 ID 에 U+202E(글자 방향 뒤집기)" CUSTOM c10 admin
rr_case AD-11 ADMIN "운영자 ID 65바이트" CUSTOM c11 admin
rr_case AD-12 ADMIN "한글 운영자 ID(정상)" CUSTOM c12 admin
rr_case AD-13 ADMIN "CI 를 URL 쿼리로(가짜 값)" CUSTOM c13 admin
rr_case AD-14 ADMIN "조회 범위 초과(size, page, 기간)" CUSTOM c14 admin
rr_case AD-15 ADMIN "키 없이 경로 표기 바꾸기 17종" CUSTOM c15
rr_case AD-16 ADMIN "허용 IP 를 X-Forwarded-For 로 위조" CUSTOM c16
rr_case AD-17 ADMIN "오류 응답에 키·내부 정보 노출" CUSTOM c17

rr_init "운영 API 접근 통제" "$@"
rr_run
