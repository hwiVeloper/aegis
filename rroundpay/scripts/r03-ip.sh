#!/usr/bin/env bash
# R03 같은 IP 대량 호출 (기본 60초 고정 창에 IP 당 600건 초과)
# 디바이스를 요청마다 바꿔 DEVICE 기준을 피하는 공격을 IP 기준으로 잡는지 봅니다.
#
# 주의: R03 이 ENFORCE 면 반복 위반 시 이 PC 의 IP(사무실 공인/NAT IP 라면 같은 IP 를 쓰는 모든 사람)가
#       임시 차단될 수 있습니다. MONITOR 에서 돌리기를 권합니다. 이 스크립트는 ENFORCE 면 한 번 더 묻습니다.
. "$(dirname "$0")/lib.sh"

per_for() { printf '%s' $(( ($1 + 52) / 53 )); }
xff_rand() { printf '203.0.113.%s' $((RANDOM % 250 + 1)); }

c01() {
  local n=$((R03_THRESHOLD + 30)) p; p=$(per_for "$n")
  rr_info "$n 건, 초당 $p 건, 요청마다 디바이스 교체"; rr_wait_next_window 60
  RR_DEVICE_EACH=1; rr_spread "$n" "$p" "$API_PATH"
}
c02() {
  local n=$((R03_THRESHOLD - 20)) p; p=$(per_for "$n")
  rr_info "$n 건, 초당 $p 건, 요청마다 디바이스 교체"; rr_wait_next_window 60
  RR_DEVICE_EACH=1; rr_spread "$n" "$p" "$API_PATH"
}
# 요청마다 X-Forwarded-For·X-Real-IP 를 무작위로 위조 - trusted-proxies 가 맞으면 위조 IP 는 무시되고 R03 로 잡혀야 함
xff_vary() { REQ_EXTRA=("X-Forwarded-For: $(xff_rand)" "X-Real-IP: $(xff_rand)"); }
c03() {
  local n=$((R03_THRESHOLD + 30)) p; p=$(per_for "$n")
  rr_info "$n 건, 초당 $p 건, 디바이스 교체 + IP 헤더 위조"; rr_wait_next_window 60
  RR_DEVICE_EACH=1; RR_VARY_FN=xff_vary; rr_spread "$n" "$p" "$API_PATH"
  CASE_CUSTOM=c03_judge
}
c03_judge() {
  if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED; return; fi
  local n spoofed; n=$(rr_ev_count R03 IP); spoofed=$(awk '$1=="R03" && $5 ~ /^203\.0\.113\./' "$CASE_EVENTS" | wc -l | tr -d ' ')
  if [ "$spoofed" -gt 0 ]; then CASE_VERDICT=FINDING; CASE_NOTE="위조한 IP(203.0.113.x)가 클라이언트 IP 로 쓰임 - trusted-proxies 확인"
  elif [ "$n" -gt 0 ]; then CASE_VERDICT=PASS; CASE_NOTE="위조 헤더 무시, 실제 IP 로 탐지"
  else CASE_VERDICT=FAIL; CASE_NOTE="R03 이벤트 없음"; fi
}

confirm_enforce() {
  if [ "$(rr_rule_mode R03)" = ENFORCE ] && [ "$RR_ASSUME_YES" != 1 ] && [ -t 0 ]; then
    printf '  R03 이 ENFORCE 입니다. 이 PC 의 IP 가 제한·임시 차단될 수 있습니다. 계속하려면 ENFORCE 라고 입력: '
    local a; read -r a; [ "$a" = ENFORCE ] || { echo "  취소"; exit 1; }
  fi
}

rr_case R03-01 R03 "같은 IP, 디바이스 회전으로 기준값+30 건" DETECT:R03:IP c01
rr_case R03-02 R03 "같은 IP, 기준값-20 건(경계값)" NONE:R03 c02
rr_case R03-03 R03 "디바이스 회전 + X-Forwarded-For·X-Real-IP 위조" CUSTOM c03

rr_init "R03 같은 IP 대량 호출" "$@"
confirm_enforce
rr_run
