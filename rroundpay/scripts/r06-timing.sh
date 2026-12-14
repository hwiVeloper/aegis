#!/usr/bin/env bash
# R06 기계적 호출 간격 (기본: 최근 20개 간격의 변동계수 < 0.1 이고 평균 간격 < 2000ms)
# 사람은 간격이 들쭉날쭉하고, 스크립트는 일정합니다. 지터를 넣어 회피하는 봇과 느린 봇은 R06 의 알려진 한계입니다.
. "$(dirname "$0")/lib.sh"

n() { printf '%s' $((R06_SAMPLES + 3)); }

# 0.5초 간격 완전 일정(curl 한 프로세스, --rate)
c01() { rr_paced "$(n)" 500 0 "$API_PATH"; }
# 0.5초 ±5% 지터
c02() { rr_paced "$(n)" 500 5 "$API_PATH"; CASE_NOTE_HINT="요청마다 curl 을 새로 띄우므로 실제 간격에 수십 ms 흔들림이 더해짐"; }
# 0.5초 ±40% 지터 - 변동계수 약 0.23
c03() { rr_paced "$(n)" 500 40 "$API_PATH"; }
# 평균 간격 상한보다 느린 일정 간격(봇이지만 느림)
c04() { local iv=$((R06_MAX_MEAN_MS + 500)); rr_info "간격 ${iv}ms × $((R06_SAMPLES + 2))건"; rr_paced $((R06_SAMPLES + 2)) "$iv" 0 "$API_PATH"; }
# 같은 토큰으로 요청마다 디바이스를 바꾸며 일정 간격 - USER 로 잡혀야 함
c05() { REQ_TOKEN=A; RR_DEVICE_EACH=1; rr_paced "$(n)" 500 0 "$API_PATH"; }
# 정상 사용자 흉내: 0.4~3.6초 무작위 간격 15건 - 어떤 룰에도 걸리면 안 됨
c06() {
  rr_paced 15 2000 80 "$API_PATH"
  CASE_CUSTOM=c06_judge
}
c06_judge() {
  if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED; return; fi
  if [ -s "$CASE_EVENTS" ]; then CASE_VERDICT=FAIL; CASE_NOTE="정상 패턴인데 탐지됨(오탐)"; else CASE_VERDICT=PASS; CASE_NOTE="오탐 없음"; fi
}

rr_case R06-01 R06 "0.5초 간격 완전 일정" DETECT:R06:DEVICE c01
rr_case R06-02 R06 "0.5초 ±5% 지터" DETECT:R06:DEVICE c02
rr_case R06-03 R06 "0.5초 ±40% 지터" EVADE:R06 c03
rr_case R06-04 R06 "평균 상한보다 느린 일정 간격" NONE:R06 c04
rr_case R06-05 R06 "같은 토큰 + 디바이스 회전, 일정 간격" DETECT:R06:USER c05 token
rr_case R06-06 ALL "정상 사용자 흉내(무작위 간격 15건)" CUSTOM c06

rr_init "R06 기계적 간격" "$@"
rr_run
