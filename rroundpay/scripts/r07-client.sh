#!/usr/bin/env bash
# R07 비정상 클라이언트 (필수 헤더 누락 또는 차단 User-Agent 포함)
# 케이스마다 새 디바이스 ID 로 1~몇 건만 보냅니다(R07 은 디바이스당 첫 위반만 기록).
. "$(dirname "$0")/lib.sh"

ua_case() { REQ_UA="$1 $CUR_TAG"; rr_one "$API_PATH"; }

c01() { ua_case "curl/8.8.0"; }
c02() { ua_case "python-requests/2.31.0"; }
c03() { ua_case "Go-http-client/1.1"; }
c04() { ua_case "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36"; }
c05() { ua_case "$BROWSER_USER_AGENT Playwright/1.40"; }
c06() { ua_case "PYTHON-REQUESTS/2.31.0"; }
c07() { ua_case "python requests/2.31.0"; }
c08() { ua_case "$BROWSER_USER_AGENT"; }

# User-Agent 헤더 자체가 없음 - 태그를 못 붙이므로 이 케이스 시작 이후 UA 없는 R07 이벤트로 판정
c09() { REQ_UA=''; rr_one "$API_PATH"; CASE_CUSTOM=c09_judge; }
c09_judge() {
  local need=0 n=0
  case ",$REQUIRED_HEADERS," in *",User-Agent,"*|*",user-agent,"*) need=1 ;; esac
  if [ "$RR_ADMIN_OK" = 1 ]; then
    rr_admin GET "/events?from=$CASE_START_ISO&ruleId=R07&size=200"
    n=$(sed 's/{"eventId":/\n{"eventId":/g' "$RR_TMP/admin.json" | grep -c '"userAgent":null')
  else CASE_VERDICT=UNVERIFIED; CASE_NOTE="UA 가 없어 태그로 찾을 수 없음(운영 API 필요)"; return; fi
  if [ "$need" = 1 ]; then
    if [ "$n" -gt 0 ]; then CASE_VERDICT=PASS; CASE_NOTE="UA 없음이 MISSING_HEADER 로 기록"; else CASE_VERDICT=FAIL; CASE_NOTE="User-Agent 가 필수인데 이벤트 없음"; fi
  else
    if [ "$n" -gt 0 ]; then CASE_VERDICT=PASS; else CASE_VERDICT=LIMIT; CASE_NOTE="UA 없는 요청은 R07 로 안 잡힘 - aegis.identity.required-headers 에 User-Agent 추가 검토"; fi
  fi
}

# 필수 헤더를 하나씩 빼고 1건씩(디바이스 헤더 누락은 IP 기준이라 R07-14 에서 따로 봄)
c10() {
  local h
  IFS=',' read -r -a _rh <<< "$REQUIRED_HEADERS"
  for h in ${_rh[@]+"${_rh[@]}"}; do
    h="$(rr_trim "$h")"; [ -z "$h" ] || [ "$h" = "$DEVICE_ID_HEADER" ] && continue
    rr_new_device "$CUR_CASE-$h"; REQ_OMIT="$h"; REQ_UA="$APP_USER_AGENT $CUR_TAG-$h"
    rr_one "$API_PATH"
  done
  CASE_CUSTOM=c10_judge
}
c10_judge() {
  if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED; return; fi
  local h miss=""
  IFS=',' read -r -a _rh <<< "$REQUIRED_HEADERS"
  for h in ${_rh[@]+"${_rh[@]}"}; do
    h="$(rr_trim "$h")"; [ -z "$h" ] || [ "$h" = "$DEVICE_ID_HEADER" ] && continue
    rr_ev_has_detail "MISSING_HEADER:$h" || miss="$miss $h"
  done
  if [ -z "$miss" ]; then CASE_VERDICT=PASS; CASE_NOTE="필수 헤더 각각의 누락이 모두 기록됨"
  else CASE_VERDICT=FAIL; CASE_NOTE="기록 안 된 누락:$miss"; fi
}

# 첫 필수 헤더(디바이스 헤더 제외)를 빈 값, 공백 값으로
first_hdr() {
  local h
  IFS=',' read -r -a _rh <<< "$REQUIRED_HEADERS"
  for h in ${_rh[@]+"${_rh[@]}"}; do h="$(rr_trim "$h")"; [ -n "$h" ] && [ "$h" != "$DEVICE_ID_HEADER" ] && { printf '%s' "$h"; return; }; done
}
c11() {
  local h; h="$(first_hdr)"
  [ -n "$h" ] || { CASE_VERDICT=SKIP; CASE_NOTE="디바이스 헤더 외 필수 헤더 없음"; return; }
  REQ_OMIT="$h"; REQ_EXTRA=("$h;"); REQ_UA="$APP_USER_AGENT $CUR_TAG-empty"; rr_one "$API_PATH"
  rr_new_device "$CUR_CASE-b"; REQ_EXTRA=("$h:    "); REQ_UA="$APP_USER_AGENT $CUR_TAG-blank"; rr_one "$API_PATH"
  CASE_CUSTOM=c11_judge
}
c11_judge() {
  if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED; return; fi
  local e b; e=$(rr_ev_count R07 "" -empty); b=$(rr_ev_count R07 "" -blank)
  if [ "$e" -gt 0 ] && [ "$b" -gt 0 ]; then CASE_VERDICT=PASS; CASE_NOTE="빈 값·공백 값 모두 누락으로 기록"
  else CASE_VERDICT=FAIL; CASE_NOTE="빈 값 $e 건, 공백 값 $b 건 기록"; fi
}

# 필수 헤더를 모두 의미 없는 값으로 채움 - 존재만 보므로 통과(한계)
c12() {
  local h
  REQ_APP_HEADERS=0; REQ_EXTRA=(); REQ_DEVICE=0
  IFS=',' read -r -a _rh <<< "$REQUIRED_HEADERS"
  for h in ${_rh[@]+"${_rh[@]}"}; do h="$(rr_trim "$h")"; [ -n "$h" ] && [ "$h" != "$DEVICE_ID_HEADER" ] && REQ_EXTRA+=("$h: x"); done
  rr_one "$API_PATH"
}
# 헤더 이름을 소문자로 - HTTP 헤더 이름은 대소문자 무관이므로 정상 처리되어야 함
c13() {
  local h
  REQ_APP_HEADERS=0; REQ_EXTRA=()
  IFS='|' read -r -a _hs <<< "$APP_HEADERS"
  for h in ${_hs[@]+"${_hs[@]}"}; do h="$(rr_trim "$h")"; [ -n "$h" ] && REQ_EXTRA+=("$(printf '%s' "${h%%:*}" | tr 'A-Z' 'a-z'):${h#*:}"); done
  REQ_EXTRA+=("$(printf '%s' "$DEVICE_ID_HEADER" | tr 'A-Z' 'a-z'): $REQ_DEVICE"); REQ_DEVICE=''
  rr_one "$API_PATH"
}
# 디바이스 헤더 없이 차단 UA - IP 기준으로 기록(디바이스 헤더가 필수면 사유는 MISSING_HEADER:<디바이스 헤더>)
c14() {
  REQ_DEVICE=''; REQ_OMIT="$DEVICE_ID_HEADER"; ua_case "Scrapy/2.11 (+https://scrapy.org)"
  CASE_NOTE_HINT="IP 기준 R07 은 같은 IP·사유로 60초에 1건만 남김. 1분 안에 다시 돌리면 FAIL 로 보일 수 있음(R01-08 도 같은 사유)"
}
# 면제 경로에서 필수 헤더 누락 - 기록되지 않아야 함
c15() { REQ_APP_HEADERS=0; rr_one "$R07_EXEMPT_PATH"; }
# 면제 경로라도 차단 UA 는 기록
c16() { REQ_UA="python-requests/2.31.0 $CUR_TAG"; rr_one "$R07_EXEMPT_PATH"; }

rr_case R07-01 R07 "curl User-Agent" DETECT:R07:DEVICE c01
rr_case R07-02 R07 "python-requests User-Agent" DETECT:R07:DEVICE c02
rr_case R07-03 R07 "Go-http-client User-Agent" DETECT:R07:DEVICE c03
rr_case R07-04 R07 "HeadlessChrome(브라우저 모양) User-Agent" DETECT:R07:DEVICE c04
rr_case R07-05 R07 "브라우저 UA 뒤에 Playwright" DETECT:R07:DEVICE c05
rr_case R07-06 R07 "대문자 PYTHON-REQUESTS" DETECT:R07:DEVICE c06
rr_case R07-07 R07 "공백으로 바꾼 'python requests'" EVADE:R07 c07
rr_case R07-08 R07 "일반 브라우저 UA 위장(필수 헤더 있음)" EVADE:R07 c08
rr_case R07-09 R07 "User-Agent 헤더 없음" CUSTOM c09
rr_case R07-10 R07 "필수 헤더를 하나씩 누락(디바이스 헤더 제외)" CUSTOM c10
rr_case R07-11 R07 "필수 헤더 빈 값·공백 값" CUSTOM c11
rr_case R07-12 R07 "필수 헤더를 의미 없는 값(x)으로 채움" EVADE:R07 c12
rr_case R07-13 R07 "헤더 이름 소문자" NONE:R07 c13
rr_case R07-14 R07 "디바이스 헤더 없이 차단 UA(IP 기준)" DETECT:R07:IP c14
rr_case R07-15 R07 "면제 경로에서 필수 헤더 누락" NONE:R07 c15 exempt
rr_case R07-16 R07 "면제 경로에서 차단 UA" DETECT:R07 c16 exempt

rr_init "R07 비정상 클라이언트" "$@"
rr_run
