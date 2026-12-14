#!/usr/bin/env bash
# R02 분당 과다 호출 (기본 60초 고정 창에 300건 초과, DEVICE·USER 기준)
# 케이스 하나가 1~2분 걸립니다. 초당 묶음은 R01 기준값보다 작게, 묶음 전송이라 R06 도 건드리지 않습니다.
. "$(dirname "$0")/lib.sh"

# 초당 묶음 크기(R01 에 안 걸리게)
safe_per() { printf "%s" $((R01_THRESHOLD - 2)); }
# n 건을 55초 이내에: 필요한 초당 수
per_for() { local n=$1 p; p=$(( (n + 54) / 55 )); [ "$p" -gt "$(safe_per)" ] && p=$(safe_per); printf '%s' "$p"; }

c01() {
  local n=$((R02_THRESHOLD + 20)) p; p=$(per_for $((R02_THRESHOLD + 20)))
  if [ $(( (n + p - 1) / p )) -gt 57 ]; then CASE_VERDICT=SKIP; CASE_NOTE="R01 기준값 안에서 60초에 $n 건을 못 보냄"; return; fi
  rr_info "$n 건, 초당 $p 건"; rr_wait_next_window 60; rr_spread "$n" "$p" "$API_PATH"
}
c02() {
  local n=$((R02_THRESHOLD - 10)) p; p=$(per_for $((R02_THRESHOLD - 10)))
  rr_info "$n 건, 초당 $p 건"; rr_wait_next_window 60; rr_spread "$n" "$p" "$API_PATH"
}
# 창 경계 걸치기: 창 N 의 마지막 29초 + 창 N+1 의 처음 29초에 각각 기준값 미만 → 60초 안에 기준값 초과지만 창마다는 미만
c03() {
  local p half t; p=$(safe_per); half=$((p * 28)); [ "$half" -ge "$R02_THRESHOLD" ] && half=$((R02_THRESHOLD - 1))
  rr_info "창 경계 앞뒤로 $half 건씩(초당 $p 건), 합계 $((half * 2)) 건"
  t=$(rr_now_ms); local into=$(( (t / 1000) % 60 ))
  if [ "$into" -gt 30 ]; then rr_wait_next_window 60 0; fi
  t=$(rr_now_ms); rr_sleep_ms $(( (31 - (t / 1000) % 60) * 1000 - t % 1000 ))
  rr_spread "$half" "$p" "$API_PATH"
  t=$(rr_now_ms); [ $(( (t / 1000) % 60 )) -gt 30 ] && rr_sleep_ms $(( (60 - (t / 1000) % 60) * 1000 - t % 1000 + 200 ))
  rr_spread "$half" "$p" "$API_PATH"
  CASE_NOTE_HINT="고정 60초 창의 성질. 서버·PC 시계 차이가 크면 한 창에 몰려 탐지될 수 있음"
}
# 50건마다 디바이스 교체(인증 없음)
dev50() { [ $(($1 % 50)) -eq 0 ] && rr_new_device "$CUR_CASE-$1"; return 0; }
c04() {
  local n=$((R02_THRESHOLD + 50)) p; p=$(per_for "$n")
  rr_info "$n 건, 초당 $p 건, 50건마다 디바이스 교체"; rr_wait_next_window 60; RR_VARY_FN=dev50; rr_spread "$n" "$p" "$API_PATH"
}
c05() {
  local n=$((R02_THRESHOLD + 50)) p; p=$(per_for "$n")
  rr_info "$n 건, 초당 $p 건, 같은 토큰 + 50건마다 디바이스 교체"; rr_wait_next_window 60
  REQ_TOKEN=A; RR_VARY_FN=dev50; rr_spread "$n" "$p" "$API_PATH"
}

rr_case R02-01 R02 "1분 안에 기준값+20 건" DETECT:R02:DEVICE c01
rr_case R02-02 R02 "1분 안에 기준값-10 건(경계값)" NONE:R02 c02
rr_case R02-03 R02 "60초 창 경계에 걸쳐 나눠 보내기" EVADE:R02 c03
rr_case R02-04 R02 "50건마다 디바이스 교체(인증 없음)" EVADE:R02 c04
rr_case R02-05 R02 "같은 토큰 + 50건마다 디바이스 교체" DETECT:R02:USER c05 token

rr_init "R02 분당 과다 호출" "$@"
rr_run
