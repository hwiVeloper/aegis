#!/usr/bin/env bash
# R04 조회 API 과다 사용 (기본 하루(UTC 기준, 한국 09:00 초기화)에 고객당 2000건 초과, R04_PATH 패턴만)
# 기본 기준값은 POC 로 보내기에 너무 큽니다. tune-rules.sh 로 테스트 환경의 R04 기준값을 낮춘 뒤 돌리세요.
# 같은 계정은 하루 창에 첫 위반 1건만 기록되므로, 같은 날 두 번째 실행은 새 이벤트가 없을 수 있습니다.
# 또 R04 는 "기준값+1 번째" 요청에서만 기록하므로, 다른 시험(API_PATH 가 R04 경로에 들면 그것도 셈)으로 계정 사용량이
# 이미 새 기준값을 넘은 뒤에 기준값을 낮추면 그날은 기록되지 않습니다. 그날 첫 시험으로 돌리세요.
. "$(dirname "$0")/lib.sh"

# 고객 기준 R01(초당)·R02(분당)에 안 걸리는 속도
per_sec() { local a=$((R01_THRESHOLD - 1)) b=$(( (R02_THRESHOLD - 1) / 60 )); [ "$b" -lt "$a" ] && a=$b; [ "$a" -lt 1 ] && a=1; printf '%s' "$a"; }
too_many() { [ "$1" -gt "$R04_MAX_REQUESTS" ] && { CASE_VERDICT=SKIP; CASE_NOTE="$1 건 필요(R04 기준값 $R04_THRESHOLD) > R04_MAX_REQUESTS $R04_MAX_REQUESTS. tune-rules.sh 로 기준값을 낮추세요"; return 0; }; return 1; }

c01() {
  local n=$((R04_THRESHOLD + 5)); too_many "$n" && return
  rr_info "$n 건, 초당 $(per_sec) 건(약 $(( n / $(per_sec) ))초), 요청마다 디바이스 교체"
  REQ_TOKEN=A; RR_DEVICE_EACH=1; rr_spread "$n" "$(per_sec)" "$R04_PATH"
  CASE_CUSTOM=r04_judge
}
qs() { RR_P="$R04_PATH?page=$(($1 % 7))&_=$1"; }
c02() {
  local n=$((R04_THRESHOLD + 5)); too_many "$n" && return
  REQ_TOKEN=B; RR_DEVICE_EACH=1; rr_spread "$n" "$(per_sec)" qs
  CASE_CUSTOM=r04_judge
}
c03() {
  local n=$((R04_THRESHOLD + 10)); too_many "$n" && return
  rr_info "$n 건을 계정 A/B 에 반씩"
  RR_TOKEN_ALT=1; RR_DEVICE_EACH=1; rr_spread "$n" "$(per_sec)" "$R04_PATH"
  CASE_NOTE_HINT="이 케이스 전에 같은 날 A·B 로 R04 를 이미 넘겼다면 남은 건수가 달라 결과가 바뀝니다"
}

# 이번 실행에서 못 찾으면, 하루 창 안에 이전 실행이 이미 남긴 R04 이벤트가 있는지 확인
r04_judge() {
  local n; n=$(rr_ev_count R04 USER)
  if [ "$n" -gt 0 ]; then CASE_VERDICT=PASS; return; fi
  if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED; return; fi
  if [ "$RR_ADMIN_OK" = 1 ]; then
    local w="${RULE_R04_WINDOW:-86400}" now; now=$(date +%s)
    rr_admin GET "/events?from=$(rr_iso_utc $((now - now % w)))&ruleId=R04&size=200"
    if grep -q 'aegis-rr/' "$RR_TMP/admin.json" 2>/dev/null; then
      CASE_VERDICT=INFO; CASE_NOTE="이번 창에서 이전 실행이 이미 R04 를 남김(창당 1건). 다음 창(한국 09:00 이후)에 다시"; return
    fi
  fi
  CASE_VERDICT=FAIL; CASE_NOTE="R04/USER 이벤트 없음"
  CASE_NOTE_HINT="R04 는 하루 창에서 기준값+1 번째 요청 때만 기록됨. 이 계정이 오늘 다른 시험으로 이미 새 기준값을 넘겨 있었다면 기준값을 낮춰도 기록되지 않음 - R04 를 그날 첫 시험으로 돌리거나 기준값을 그날 사용량보다 높게"
}

rr_case R04-01 R04 "계정 A/B 로 나눠 기준값+10 건(계정당 기준값 이하)" EVADE:R04 c03 token2,r04
rr_case R04-02 R04 "계정 A 로 R04 경로 기준값+5 건(디바이스 회전)" CUSTOM c01 token,r04
rr_case R04-03 R04 "계정 B 로 쿼리스트링을 바꿔 가며 기준값+5 건" CUSTOM c02 token2,r04

rr_init "R04 조회 API 과다 사용" "$@"
rr_run
