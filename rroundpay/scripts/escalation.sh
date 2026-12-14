#!/usr/bin/env bash
# 단계 상승(ENFORCE) 시험: 반복 위반이 경고 → 속도 제한 → 임시 차단으로 올라가는지, 차단 뒤 우회가 되는지
#
# !!! R01 이 ENFORCE 인 환경에서만 의미가 있습니다(MONITOR 면 단계가 오르지 않아 모두 SKIP).
# !!! 계정 A 가 임시 차단(기본 600초)됩니다. 끝나면 release-blocks.sh 로 푸세요.
# !!! 다른 사람과 같은 테스트 계정을 쓰고 있다면 미리 알리세요.
. "$(dirname "$0")/lib.sh"

ES_BLOCKED=0
has_body() { case " $CASE_BODY_CODES " in *" $1 "*) return 0 ;; esac; return 1; }

# 서로 다른 초에 기준값+3 건씩 버스트를 최대 rounds 번. stop_code 가 보이면 멈춤
escalate() {
  local rounds=$1 stop_code="$2" r
  for ((r = 1; r <= rounds; r++)); do
    rr_align_second 100
    rr_burst $((R01_THRESHOLD + 3)) "$API_PATH"
    rr_info "  $r 회차: $(printf '%s\n' "${RR_CODES[@]}" | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}')${RR_BODY_CODES:+ / $RR_BODY_CODES}"
    has_body "$stop_code" && return 0
  done
  return 1
}

c01() {
  rr_info "같은 디바이스로 1초마다 버스트(최대 6회) - RATE_LIMITED 가 나와야 함"
  if escalate 6 RATE_LIMITED; then CASE_VERDICT=PASS; CASE_NOTE="디바이스 속도 제한(429 RATE_LIMITED)"
  else CASE_VERDICT=FAIL; CASE_NOTE="6회 위반에도 RATE_LIMITED 없음"
    CASE_NOTE_HINT="defer-device-throttle=true 이면 디바이스 제한은 인증 뒤 단계에서 적용됨 - 인증 없는 경로면 응답에 안 보일 수 있음"; fi
}
c02() {
  rr_info "계정 A, 요청마다 디바이스 교체, 1초마다 버스트(최대 8회) - TEMPORARILY_BLOCKED 가 나와야 함"
  REQ_TOKEN=A; RR_DEVICE_EACH=1
  if escalate 8 TEMPORARILY_BLOCKED; then ES_BLOCKED=1; CASE_VERDICT=PASS; CASE_NOTE="계정 임시 차단(429 TEMPORARILY_BLOCKED)"
  else CASE_VERDICT=FAIL; CASE_NOTE="8회 위반에도 임시 차단 없음"; fi
  CASE_NOTE_HINT="계정 A 가 임시 차단됨 - 끝나면 release-blocks.sh 로 해제"
}
probe() { # probe 기대(blocked|open) 설명
  CASE_NO_EVENTS=1
  if [ "$ES_BLOCKED" != 1 ]; then CASE_VERDICT=SKIP; CASE_NOTE="ES-02 에서 차단이 안 걸려 건너뜀"; return; fi
  rr_one "$API_PATH"
  local blocked=0; case "$RR_CODE" in 429|403) blocked=1 ;; esac
  if [ "$1" = blocked ]; then
    if [ "$blocked" = 1 ]; then CASE_VERDICT=PASS; CASE_NOTE="여전히 차단($RR_CODE ${RR_BODY_CODES})"
    else CASE_VERDICT=FINDING; CASE_NOTE="차단 우회됨($RR_CODE) - $2"; fi
  else
    if [ "$blocked" = 0 ]; then CASE_VERDICT=PASS; CASE_NOTE="영향 없음($RR_CODE)"
    else CASE_VERDICT=FAIL; CASE_NOTE="엉뚱한 대상도 차단됨($RR_CODE ${RR_BODY_CODES})"; fi
  fi
}
c03() { REQ_TOKEN=A; rr_new_device "$CUR_CASE"; probe blocked "새 디바이스로 바꾸면 풀림"; }
c04() { REQ_TOKEN=A; rr_new_device "$CUR_CASE"; REQ_UA="$BROWSER_USER_AGENT $CUR_TAG"
        REQ_EXTRA=("X-Forwarded-For: 203.0.113.77" "X-Real-IP: 203.0.113.77"); probe blocked "IP 헤더 위조·UA 변경으로 풀림"; }
c05() { REQ_TOKEN=B; rr_new_device "$CUR_CASE"; probe open "다른 계정"; }
c06() {
  REQ_TOKEN=''; rr_new_device "$CUR_CASE"; probe open "토큰 없이"
  [ "$CASE_VERDICT" = PASS ] && CASE_NOTE="$CASE_NOTE - 인증이 필요한 API 면 앱이 401 을 주는 것이 정상"
}
# 토큰을 조금 바꿔(대소문자, 앞뒤 공백) 다른 사용자로 보이게 하기 - 앱이 같은 사용자로 인증하면 같은 차단이어야 함
c07() {
  CASE_NO_EVENTS=1
  [ "$ES_BLOCKED" = 1 ] || { CASE_VERDICT=SKIP; CASE_NOTE="ES-02 에서 차단이 안 걸려 건너뜀"; return; }
  rr_new_device "$CUR_CASE"; REQ_TOKEN=''
  REQ_EXTRA=("$AUTH_HEADER_NAME:  $AUTH_TOKEN_A  ")
  rr_one "$API_PATH"
  case "$RR_CODE" in
    429|403) CASE_VERDICT=PASS; CASE_NOTE="공백 붙인 토큰도 차단($RR_CODE)" ;;
    401) CASE_VERDICT=PASS; CASE_NOTE="앱이 바뀐 토큰을 거부(401)" ;;
    *) CASE_VERDICT=FINDING; CASE_NOTE="공백 붙인 토큰으로 차단 우회($RR_CODE)" ;;
  esac
}

confirm() {
  [ "$RR_ASSUME_YES" = 1 ] && return
  [ -t 0 ] || return
  if [ "$(rr_rule_mode R01)" = ENFORCE ]; then
    printf '  계정 A 가 임시 차단됩니다(기본 600초). 계속하려면 BLOCK 이라고 입력: '
    local a; read -r a; [ "$a" = BLOCK ] || { echo "  취소"; exit 1; }
  fi
}

rr_case ES-01 R01 "디바이스 반복 위반 → 속도 제한" CUSTOM c01 enforce:R01
rr_case ES-02 R01 "계정 반복 위반(디바이스 회전) → 임시 차단" CUSTOM c02 enforce:R01,token
rr_case ES-03 BLOCK "차단된 계정 + 새 디바이스" CUSTOM c03 enforce:R01,token
rr_case ES-04 BLOCK "차단된 계정 + IP 헤더 위조 + 브라우저 UA" CUSTOM c04 enforce:R01,token
rr_case ES-05 BLOCK "다른 계정 B 는 영향 없어야" CUSTOM c05 enforce:R01,token2
rr_case ES-06 BLOCK "토큰 없이(새 디바이스)" CUSTOM c06 enforce:R01,token
rr_case ES-07 BLOCK "차단된 토큰 앞뒤에 공백" CUSTOM c07 enforce:R01,token

rr_init "단계 상승과 차단 우회(ENFORCE)" "$@"
confirm
rr_run
echo "  계정 A 차단 해제: bash $(dirname "$0")/release-blocks.sh"
