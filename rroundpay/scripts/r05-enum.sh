#!/usr/bin/env bash
# R05 식별자 열거 (기본 10분에 서로 다른 ID 100개 초과, 또는 ±1 연속 증감 20회 이상)
# ENUM_PATH_TEMPLATE(예: /x/{id})의 {id} 를 바꿔 가며 보냅니다. 존재하지 않는 큰 ID(ENUM_START)부터 시작해
# 실제 데이터 조회를 피합니다. 연속 증감 판정은 도착 순서가 중요하므로 연속 패턴은 한 건씩 순서대로 보냅니다.
# 서로 다른 ID 수는 Redis HyperLogLog 로 세므로 근사값입니다(오차 약 1%). 그래서 기준값보다 20개 더 보냅니다.
# 10분 고정 창 경계에 걸리면 수가 나뉘므로, 개수 케이스는 창에 시간이 충분할 때 시작합니다.
. "$(dirname "$0")/lib.sh"

# 초당 묶음 크기: R01 에 걸리지 않게 기준값의 절반 이하
per_sec() { local p=$((R01_THRESHOLD / 2)); [ "$p" -lt 1 ] && p=1; [ "$p" -gt 5 ] && p=5; printf '%s' "$p"; }

asc()    { rr_enum_path $((ENUM_START + $1)); }
desc()   { rr_enum_path $((ENUM_START + 500 - $1)); }
stride2(){ rr_enum_path $((ENUM_START + 2 * $1)); }
rnd()    { rr_enum_path $((ENUM_START + 1000 + RANDOM * 7 % 30000 + $1 * 31)); }
inter()  { if [ $(($1 % 2)) -eq 0 ]; then rr_enum_path $((ENUM_START + $1 / 2)); else rr_enum_path $((ENUM_START + 7000 + $1 / 2)); fi; }
same()   { rr_enum_path "$ENUM_START"; }

# 순서대로 한 건씩(평균 500ms, ±60% 지터 - 간격이 들쭉날쭉해 R06 을 건드리지 않음)
serial() { rr_paced "$1" 500 60 "$2"; }
# 개수 케이스: 10분 창 안에서 끝나도록 정렬 후 초당 묶음 전송
many() { local n=$((R05_THRESHOLD + 20)); rr_align_window "${RULE_R05_WINDOW:-600}" $((n / $(per_sec) + 5)); rr_spread "$n" "$(per_sec)" "$1"; }

c01() { serial $((R05_SEQ_THRESHOLD + 2)) asc; }
c02() { serial $((R05_SEQ_THRESHOLD + 2)) desc; }
c03() { serial $((R05_SEQ_THRESHOLD + 5)) stride2; }
c04() { many stride2; }
c05() { many rnd; }
c06() { serial $((2 * (R05_SEQ_THRESHOLD + 2))) inter; }
c07() { many same; }
# 5건마다 디바이스 교체
dev5() { [ $(($1 % 5)) -eq 0 ] && rr_new_device "$CUR_CASE-$1"; return 0; }
c08() { RR_VARY_FN=dev5; serial $((R05_SEQ_THRESHOLD + 10)) asc; }
# 같은 토큰으로 5건마다 디바이스를 바꾸며 순차 열거 - USER 로 잡혀야 함
c09() { REQ_TOKEN=A; RR_VARY_FN=dev5; serial $((R05_SEQ_THRESHOLD + 10)) asc; }

rr_case R05-01 R05 "ID 1씩 증가 순차 열거" DETECT:R05:DEVICE c01 enum
rr_case R05-02 R05 "ID 1씩 감소 순차 열거" DETECT:R05:DEVICE c02 enum
rr_case R05-03 R05 "2씩 건너뛰며 열거(연속 판정 회피, 개수는 기준 이하)" EVADE:R05 c03 enum
rr_case R05-04 R05 "2씩 건너뛰며 기준값+20 개 열거(서로 다른 ID 수로 잡혀야 함)" DETECT:R05:DEVICE c04 enum
rr_case R05-05 R05 "무작위 ID 기준값+20 개" DETECT:R05:DEVICE c05 enum
rr_case R05-06 R05 "두 구간을 번갈아 열거(연속 판정 회피)" EVADE:R05 c06 enum
rr_case R05-07 R05 "같은 ID 반복 조회(열거 아님)" NONE:R05 c07 enum
rr_case R05-08 R05 "5건마다 디바이스를 바꾸며 순차 열거(인증 없음)" EVADE:R05 c08 enum
rr_case R05-09 R05 "같은 토큰 + 디바이스 교체 순차 열거" DETECT:R05:USER c09 enum,token

rr_init "R05 식별자 열거" "$@"
rr_run
