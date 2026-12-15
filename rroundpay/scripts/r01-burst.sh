#!/usr/bin/env bash
# R01 초당 요청 폭주 (기본 1초 10건 초과, DEVICE·USER 기준)
# 탐지되어야 하는 폭주 패턴과, 고정 1초 창·주체 회전 같은 알려진 한계를 함께 확인합니다.
. "$(dirname "$0")/lib.sh"

# 1초 안에 기준값+5 건 동시 전송
c01() { rr_align_second; rr_burst $((R01_THRESHOLD + 5)) "$API_PATH"; }

# 정확히 기준값만큼(초과 아님) - 오탐 없어야 함
c02() { rr_align_second; rr_burst "$R01_THRESHOLD" "$API_PATH"; }

# 초 경계에 걸쳐 두 번 나눠 보내기: 1초 안에 기준값의 2배가 가도 각 1초 창에는 기준값 이하
# 첫 묶음은 직전 묶음의 소요 시간(없으면 300ms)의 2배+100ms 만큼 경계 앞에서 시작해 그 초 안에 끝나게 한다.
# 그래도 경계를 넘기면 둘째 묶음을 그다음 초로 미루고 비고에 남긴다(두 묶음이 한 창에 겹쳐 탐지되는 것을 막음).
c03() {
  local est=${RR_LAST_SEND_MS:-0} lead t s0 first
  [ "$est" -gt 0 ] || est=300
  lead=$((est * 2 + 100)); [ "$lead" -lt 400 ] && lead=400; [ "$lead" -gt 900 ] && lead=900
  t=$(rr_now_ms); rr_sleep_ms $((1000 - t % 1000 + 1000 - lead))
  s0=$(( $(rr_now_ms) / 1000 ))
  rr_burst "$R01_THRESHOLD" "$API_PATH"
  first=$RR_LAST_SEND_MS
  t=$(rr_now_ms)
  C03_SPILL=''
  [ $((t / 1000)) -ne "$s0" ] && C03_SPILL="첫 묶음이 초 경계를 넘김(소요 ${first}ms) - 둘째 묶음을 다음 초로 미룸, 1초 안 2배 조건 미성립"
  rr_sleep_ms $((1000 - t % 1000 + 30))
  rr_burst "$R01_THRESHOLD" "$API_PATH"
  CASE_NOTE_HINT="고정 1초 창의 성질. 서버와 이 PC 의 시계 차이가 크면 같은 창에 들어가 탐지될 수 있음"
  CASE_CUSTOM=c03_judge
}
c03_judge() {
  rr_judge EVADE:R01
  [ -n "$C03_SPILL" ] && CASE_NOTE="${CASE_NOTE:+$CASE_NOTE; }$C03_SPILL"
  return 0
}

# 기준값의 3배를 한꺼번에(고동시성)
c04() { rr_align_second; rr_burst $((R01_THRESHOLD * 3)) "$API_PATH"; }

# HEAD 메서드로 폭주 - 메서드와 상관없이 세는지
c05() { REQ_METHOD=HEAD; rr_align_second; rr_burst $((R01_THRESHOLD + 5)) "$API_PATH"; }

# 경로·쿼리를 섞어 폭주(없는 경로 포함) - 경로와 상관없이 주체 단위로 세는지
mixpath() { case $(($1 % 3)) in 0) RR_P="$API_PATH?_=$1" ;; 1) RR_P="/rrpay/v1/__aegis_poc_$1" ;; *) RR_P="$API_PATH" ;; esac; }
c06() { rr_align_second; rr_burst $((R01_THRESHOLD + 5)) mixpath; }

# 요청마다 디바이스 ID 를 바꿔 폭주(인증 없음) - DEVICE 기준으로는 못 잡음(IP 는 R03 만)
c07() { RR_DEVICE_EACH=1; rr_align_second; rr_burst $((R01_THRESHOLD * 2)) "$API_PATH"; }

# 디바이스 헤더 없이 폭주 - DEVICE 기준 룰은 건너뛰고, 디바이스 헤더가 필수면 R07(IP) 로만 남음
c08() {
  REQ_DEVICE=''; rr_align_second; rr_burst $((R01_THRESHOLD + 5)) "$API_PATH"
  CASE_CUSTOM=c08_judge
}
c08_judge() {
  local r01 r07
  r01=$(rr_ev_count R01); r07=$(rr_ev_count R07 IP)
  if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED; return; fi
  case ",$REQUIRED_HEADERS," in
    *",$DEVICE_ID_HEADER,"*)
      if [ "$r01" -eq 0 ] && [ "$r07" -gt 0 ]; then CASE_VERDICT=LIMIT; CASE_NOTE="R01 은 우회, R07(IP, 디바이스 헤더 누락)로 기록됨"
      elif [ "$r07" -eq 0 ]; then CASE_VERDICT=FAIL; CASE_NOTE="디바이스 헤더 누락이 R07 로 안 잡힘"; CASE_NOTE_HINT="IP 기준 R07 은 같은 IP·사유로 60초에 1건만 남김. 1분 안에 R07-14 등 디바이스 헤더 없는 요청을 보냈다면 FAIL 로 보일 수 있음"
      else CASE_VERDICT=PASS; CASE_NOTE="R01 로도 탐지됨"; fi ;;
    *) if [ "$r01" -eq 0 ]; then CASE_VERDICT=LIMIT; CASE_NOTE="디바이스 헤더가 필수가 아니라 R01·R07 모두 없음 - required-headers 에 디바이스 헤더 추가 권장"
       else CASE_VERDICT=PASS; fi ;;
  esac
}

# 기준값-1 건을 매초 계속 - R01 은 피하지만 R02(분당)에 걸려야 함
c09() {
  local secs=$(( R02_THRESHOLD / (R01_THRESHOLD - 1) + 6 ))
  rr_info "${secs}초 동안 초당 $((R01_THRESHOLD - 1)) 건"
  rr_align_window 60 "$secs"
  rr_spread $(( secs * (R01_THRESHOLD - 1) )) $((R01_THRESHOLD - 1)) "$API_PATH"
}

# 고객 기준: 같은 토큰으로 디바이스를 매번 바꿔 폭주 - USER 로 잡혀야 함
c10() { REQ_TOKEN=A; RR_DEVICE_EACH=1; rr_align_second; rr_burst $((R01_THRESHOLD + 5)) "$API_PATH"; }

# 두 계정 A/B 를 번갈아 기준값씩 - 계정당 기준값 이하라 USER 로는 못 잡음(계정 여러 개 쓰는 공격)
c11() { RR_TOKEN_ALT=1; RR_DEVICE_EACH=1; rr_align_second; rr_burst $((R01_THRESHOLD * 2)) "$API_PATH"; }

rr_case R01-01 R01 "1초 안에 기준값+5 건 동시 전송" DETECT:R01:DEVICE c01
rr_case R01-02 R01 "정확히 기준값만큼 전송(경계값)" NONE:R01 c02
rr_case R01-03 R01 "초 경계에 걸쳐 기준값×2 를 1초 안에" EVADE:R01 c03
rr_case R01-04 R01 "기준값×3 고동시성 폭주" DETECT:R01:DEVICE c04
rr_case R01-05 R01 "HEAD 메서드 폭주" DETECT:R01:DEVICE c05
rr_case R01-06 R01 "경로·쿼리·없는 경로를 섞은 폭주" DETECT:R01:DEVICE c06
rr_case R01-07 R01 "요청마다 디바이스 ID 회전" EVADE:R01 c07
rr_case R01-08 R01 "디바이스 헤더 없이 폭주" CUSTOM c08
rr_case R01-09 R01 "기준값-1 건을 매초 지속(R02 로 잡혀야 함)" DETECT:R02:DEVICE c09
rr_case R01-10 R01 "같은 토큰 + 디바이스 회전 폭주" DETECT:R01:USER c10 token
rr_case R01-11 R01 "계정 A/B 번갈아 폭주(계정당 기준값 이하)" EVADE:R01 c11 token2

rr_init "R01 초당 폭주" "$@"
rr_run
