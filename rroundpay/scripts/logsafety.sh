#!/usr/bin/env bash
# 증적(이벤트) 기록 안전성: 공격자가 보낸 UA·헤더·경로가 증적·로그를 오염시키지 못하는지
# 차단 UA 를 섞어 R07 이벤트를 일부러 남기고, 운영 API 로 받은 이벤트 원문에 제어 문자 등이 남아 있는지 봅니다.
. "$(dirname "$0")/lib.sh"

ESC=$'\e'
U2028=$'\xe2\x80\xa8'   # 줄 구분자
U202E=$'\xe2\x80\xae'   # 글자 방향 뒤집기
ZWSP=$'\xe2\x80\x8b'    # 폭 없는 공백
BOM=$'\xef\xbb\xbf'

# 이벤트 원문($RR_TMP/case_raw)에서 위험 문자 찾기 → 찾은 이름 목록
scan_raw() {
  local f="$RR_TMP/case_raw" found=""
  [ -s "$f" ] || { printf 'NO_EVENT'; return; }
  LC_ALL=C grep -qiE '\\u00(0[0-8bcef]|1[0-9a-f]|7f)' "$f" && found="$found 제어문자(\\u00xx)"
  LC_ALL=C grep -q $'\e' "$f" && found="$found ESC(원문)"
  LC_ALL=C grep -qF "$U2028" "$f" && found="$found U+2028"
  LC_ALL=C grep -qiF ' ' "$f" && found="$found U+2028(이스케이프)"
  LC_ALL=C grep -qF "$U202E" "$f" && found="$found U+202E"
  LC_ALL=C grep -qiF '‮' "$f" && found="$found U+202E(이스케이프)"
  LC_ALL=C grep -qF "$ZWSP" "$f" && found="$found ZWSP"
  LC_ALL=C grep -qF "$BOM" "$f" && found="$found BOM"
  # 탭·줄바꿈은 JSON 이스케이프(\t \r \n)로 나타남. 단, 정상 JSON 안의 \" 등은 제외
  LC_ALL=C grep -qE '\\[rnt]' "$f" && found="$found 탭/줄바꿈"
  printf '%s' "$found"
}
safety_judge() {
  if [ "$RR_VERIFY_SRC" != api ]; then CASE_VERDICT=UNVERIFIED; CASE_NOTE="운영 API 로만 원문 확인 가능"; return; fi
  local r; r="$(scan_raw)"
  if [ "$r" = NO_EVENT ]; then
    if [ "$RR_CODE" = 400 ]; then CASE_VERDICT=PASS; CASE_NOTE="서버가 요청 자체를 거부(400) - 증적까지 안 옴"
    else CASE_VERDICT=FAIL; CASE_NOTE="이벤트 없음(응답 $RR_CODE)"; fi
  elif [ -z "$r" ]; then CASE_VERDICT=PASS; CASE_NOTE="위험 문자 제거됨"
  else CASE_VERDICT=FINDING; CASE_NOTE="증적에 남음:$r"; fi
}

c01() { REQ_UA="python-requests/2.32 ${ESC}[2J${ESC}[31mFAKE ${CUR_TAG}"; rr_one "$API_PATH"; CASE_CUSTOM=safety_judge; }
c02() { REQ_UA="python-requests/2.32 ${U2028}2026-01-01 INFO fake ${U202E}gnp.exe ${ZWSP}${BOM} ${CUR_TAG}"; rr_one "$API_PATH"; CASE_CUSTOM=safety_judge; }
# 탭은 헤더 값 안에서 허용되는 문자라 서버까지 옴
c03() { REQ_UA="python-requests/2.32"$'\t'"ruleId=R01, action=BLOCK"$'\t'"${CUR_TAG}"; rr_one "$API_PATH"; CASE_CUSTOM=safety_judge; }
# 증적으로 남는 앱 헤더 값에 제어 문자
c04() {
  REQ_UA="python-requests/2.32 ${CUR_TAG}"
  REQ_OMIT="$(printf '%s' "${APP_HEADERS%%:*}" | tr -d ' ')"
  REQ_EXTRA=("${APP_HEADERS%%:*}: 1.0${ESC}[31m${U202E}x${U2028}y")
  rr_one "$API_PATH"; CASE_CUSTOM=safety_judge
}
# 경로에 인코딩한 CR LF·ESC (로그 줄 위조 시도)
c05() {
  REQ_UA="python-requests/2.32 ${CUR_TAG}"; REQ_PATH_AS_IS=1
  rr_one "$API_PATH/%0d%0a2026-01-01%20INFO%20forged%1b%5b31m"; CASE_CUSTOM=safety_judge
}
# 아주 긴 UA(1000바이트) - 증적의 userAgent 는 512바이트 이하로 잘려야 함
c06() {
  local pad; pad="$(printf 'A%.0s' $(seq 1 1000))"
  REQ_UA="python-requests/2.32 ${CUR_TAG} $pad"; rr_one "$API_PATH"
  CASE_CUSTOM=c06_judge
}
c06_judge() {
  if [ "$RR_VERIFY_SRC" != api ]; then CASE_VERDICT=UNVERIFIED; return; fi
  [ -s "$RR_TMP/case_raw" ] || { CASE_VERDICT=FAIL; CASE_NOTE="이벤트 없음(응답 $RR_CODE)"; return; }
  local ua len; ua="$(head -1 "$RR_TMP/case_raw" | grep -o '"userAgent":"[^"]*"' | head -1)"; ua="${ua#\"userAgent\":\"}"; ua="${ua%\"}"
  len=$(printf '%s' "$ua" | LC_ALL=C wc -c | tr -d ' ')
  if [ "$len" -le 512 ]; then CASE_VERDICT=PASS; CASE_NOTE="userAgent ${len}바이트로 잘림"
  else CASE_VERDICT=FINDING; CASE_NOTE="userAgent ${len}바이트 그대로 저장"; fi
}
# 헤더 이름 자체가 이상한 경우(증적 헤더 JSON 이 깨지지 않는지)
c07() {
  REQ_UA="python-requests/2.32 ${CUR_TAG}"
  REQ_OMIT="$(printf '%s' "${APP_HEADERS%%:*}" | tr -d ' ')"
  REQ_EXTRA=("${APP_HEADERS%%:*}: 1.0\",\"injected\":\"1" 'X-Json: {"a":"b"},"injected":"1')
  rr_one "$API_PATH"; CASE_CUSTOM=c07_judge
}
c07_judge() {
  if [ "$RR_VERIFY_SRC" != api ]; then CASE_VERDICT=UNVERIFIED; return; fi
  [ -s "$RR_TMP/case_raw" ] || { CASE_VERDICT=INFO; CASE_NOTE="이벤트 없음(응답 $RR_CODE) - 서버가 헤더를 거부했을 수 있음"; return; }
  if grep -q '"injected":"1"' "$RR_TMP/case_raw"; then CASE_VERDICT=FINDING; CASE_NOTE="헤더 값이 JSON 필드로 끼어듦"
  else CASE_VERDICT=PASS; CASE_NOTE="증적 JSON 구조 유지"; fi
}

rr_case LS-01 EVIDENCE "UA 에 ESC 터미널 제어 문자" CUSTOM c01
rr_case LS-02 EVIDENCE "UA 에 U+2028·U+202E·폭 없는 공백·BOM" CUSTOM c02
rr_case LS-03 EVIDENCE "UA 에 탭과 가짜 로그 필드" CUSTOM c03
rr_case LS-04 EVIDENCE "증적 헤더 값에 제어 문자" CUSTOM c04
rr_case LS-05 EVIDENCE "경로에 인코딩한 CR LF·ESC" CUSTOM c05
rr_case LS-06 EVIDENCE "1000바이트 UA" CUSTOM c06
rr_case LS-07 EVIDENCE "증적 헤더 값으로 JSON 필드 끼워 넣기" CUSTOM c07

rr_init "증적 기록 안전성" "$@"
rr_run
