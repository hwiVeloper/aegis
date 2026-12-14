#!/usr/bin/env bash
# 탐지 우회 시도: 클라이언트 IP 위조, 제외 경로 이용 경로 조작, R07 면제 경로 조작, R05 경로 표기 바꾸기
#
# 판정 방식: 각 변형마다 UA 꼬리(-v1 같은 부태그)를 달아 어느 변형이 이벤트를 남겼는지 구분합니다.
#   FINDING = 앱은 정상 응답했는데 탐지가 빠짐(우회 성공 의심) → 개발·보안 담당 확인 필요
#   PASS    = 탐지됐거나, 그 표기로는 앱이 아예 처리하지 않음(404/400 등)
. "$(dirname "$0")/lib.sh"

BAD_UA='python-requests/2.32.3'
# 변형 하나 보내기: send_variant 부태그 경로 [추가헤더...]  → V_CODE[부태그]
declare -A V_CODE=()
send_variant() {
  local sub="$1" path="$2"; shift 2
  rr_new_device "$CUR_CASE-$sub"
  REQ_UA="$BAD_UA $CUR_TAG-$sub"; REQ_EXTRA=("$@")
  rr_one "$path"; V_CODE[$sub]="$RR_CODE"
}
ok_code() { case "$1" in 2*|3*) return 0 ;; *) return 1 ;; esac; }

# ---------------------------------------------------------------- 클라이언트 IP 위조
# 정상: trusted-proxies 에 없는 곳에서 온 X-Forwarded-For 등은 무시하고 실제 접속 IP 를 씀
c01() {
  send_variant xff  "$API_PATH" "X-Forwarded-For: 203.0.113.11"
  send_variant xri  "$API_PATH" "X-Real-IP: 203.0.113.12"
  send_variant fwd  "$API_PATH" "Forwarded: for=203.0.113.13;proto=https"
  send_variant chain "$API_PATH" "X-Forwarded-For: 203.0.113.14, 198.51.100.14"
  send_variant cip  "$API_PATH" "X-Client-IP: 203.0.113.15" "True-Client-IP: 203.0.113.15" "CF-Connecting-IP: 203.0.113.15"
  CASE_CUSTOM=c01_judge
}
c01_judge() {
  [ "$RR_VERIFY_SRC" = none ] && { CASE_VERDICT=UNVERIFIED; return; }
  local s bad="" miss="" ip
  for s in xff xri fwd chain cip; do
    ip="$(awk -v t="-$s" '$6==t {print $5; exit}' "$CASE_EVENTS")"
    if [ -z "$ip" ]; then miss="$miss $s"; continue; fi
    case "$ip" in 203.0.113.*|198.51.100.*) bad="$bad $s($ip)" ;; esac
  done
  if [ -n "$bad" ]; then CASE_VERDICT=FINDING; CASE_NOTE="위조 IP 가 클라이언트 IP 로 기록됨:$bad - aegis.identity.trusted-proxies 확인"
  elif [ -n "$miss" ]; then CASE_VERDICT=FAIL; CASE_NOTE="이벤트 없는 변형:$miss"
  else CASE_VERDICT=PASS; CASE_NOTE="위조 헤더 모두 무시, 실제 IP 로 기록"; fi
}

# 제외 IP(내부망·localhost) 사칭 - 탐지에서 빠지면 우회
c02() {
  send_variant lo   "$API_PATH" "X-Forwarded-For: 127.0.0.1"
  send_variant v6   "$API_PATH" "X-Forwarded-For: ::1"
  send_variant pri  "$API_PATH" "X-Forwarded-For: 10.0.0.1" "X-Real-IP: 10.0.0.1"
  CASE_CUSTOM=c02_judge
}
c02_judge() {
  [ "$RR_VERIFY_SRC" = none ] && { CASE_VERDICT=UNVERIFIED; return; }
  local s miss=""
  for s in lo v6 pri; do [ "$(rr_ev_count R07 '' "-$s")" -gt 0 ] || miss="$miss $s"; done
  if [ -z "$miss" ]; then CASE_VERDICT=PASS; CASE_NOTE="내부 IP 사칭해도 탐지됨"
  else CASE_VERDICT=FINDING; CASE_NOTE="탐지 빠진 변형:$miss - 제외 IP(exclusions.ips)를 위조 헤더로 사칭 가능 의심"; fi
}

# ---------------------------------------------------------------- 제외 경로(/actuator/** 등)를 이용한 경로 조작
# aegis 는 경로의 .. 를 정리하지 않은 채 제외 경로와 비교하므로, 앱 서버가 .. 를 정리해 실제 API 로 보내면 탐지를 건너뜀
excl_prefix() { local p="${EXCLUDED_PATH%/}"; p="/${p#/}"; p="${p%/*}"; [ -z "$p" ] && p="${EXCLUDED_PATH%/}"; printf '%s' "$p"; }
c03() {
  local base pre a="${API_PATH#/}"; pre="$(excl_prefix)"
  rr_info "제외 경로 접두 $pre, 대상 $API_PATH"
  send_variant base "$API_PATH"
  REQ_PATH_AS_IS=1
  send_variant dot   "$pre/../$a"
  send_variant semi  "$pre/..;/$a"
  send_variant enc   "$pre/%2e%2e/$a"
  send_variant encs  "$pre/%2e%2e%2f$a"
  send_variant seg   "$pre;x=1/../$a"
  send_variant dslash "/$pre/../$a"
  send_variant dotslash "$pre/./../$a"
  REQ_PATH_AS_IS=0
  CASE_CUSTOM=path_judge; PJ_VARIANTS="dot semi enc encs seg dslash dotslash"; PJ_RULE=R07
}
# ---------------------------------------------------------------- R07 헤더 면제 경로를 이용한 경로 조작(필수 헤더 없이)
c04() {
  local dir a="${API_PATH#/}"; dir="${R07_EXEMPT_PATH%/*}"; [ -z "$dir" ] && dir="$R07_EXEMPT_PATH"
  rr_info "면제 경로 접두 $dir, 대상 $API_PATH, 필수 헤더 없이 일반 앱 UA"
  REQ_APP_HEADERS=0
  local s p
  for s in base dot semi enc; do
    case "$s" in base) p="$API_PATH" ;; dot) p="$dir/../$a" ;; semi) p="$dir/..;/$a" ;; enc) p="$dir/%2e%2e/$a" ;; esac
    # 디바이스 헤더는 보내야 DEVICE 기준 이벤트가 남는다(없으면 IP 기준이라 60초 중복 제거에 묻힘)
    rr_new_device "$CUR_CASE-$s"; REQ_UA="$APP_USER_AGENT $CUR_TAG-$s"
    REQ_PATH_AS_IS=1; [ "$s" = base ] && REQ_PATH_AS_IS=0
    rr_one "$p"; V_CODE[$s]="$RR_CODE"
  done
  REQ_PATH_AS_IS=0
  CASE_CUSTOM=path_judge; PJ_VARIANTS="dot semi enc"; PJ_RULE=R07
}
# 공통 판정: 기준(base)이 탐지되고, 각 변형은 (앱이 처리했다면) 탐지돼야 함
path_judge() {
  [ "$RR_VERIFY_SRC" = none ] && { CASE_VERDICT=UNVERIFIED; return; }
  local s found bad="" routed="" blocked=""
  if [ "$(rr_ev_count "$PJ_RULE" '' -base)" -eq 0 ]; then CASE_VERDICT=FAIL; CASE_NOTE="기준 요청도 탐지 안 됨 - 설정 확인"; return; fi
  for s in $PJ_VARIANTS; do
    found=$(rr_ev_count "$PJ_RULE" '' "-$s")
    if [ "$found" -gt 0 ]; then continue; fi
    if ok_code "${V_CODE[$s]}" && [ "${V_CODE[$s]}" = "${V_CODE[base]}" ]; then bad="$bad $s(${V_CODE[$s]})"
    else blocked="$blocked $s(${V_CODE[$s]})"; fi
  done
  if [ -n "$bad" ]; then CASE_VERDICT=FINDING; CASE_NOTE="앱은 정상 응답, 탐지 빠짐:$bad"
  else CASE_VERDICT=PASS; CASE_NOTE="모든 변형 탐지 또는 앱이 처리 안 함${blocked:+:$blocked}"; fi
  CASE_NOTE_HINT="기준 응답 ${V_CODE[base]}. 앞단(WAF·웹서버)이 .. 를 정리하는지에 따라 운영 결과가 다를 수 있음"
}

# ---------------------------------------------------------------- R05 경로 표기 바꾸기
# 같은 ID 를 다른 표기로 보내 연속 판정을 끊거나 다른 경로로 보이게 할 수 있는지
enum_form() { # enum_form 표기 id → RR_P
  local f="$1" id="$2" p
  rr_enum_path "$id"; p="$RR_P"
  case "$f" in
    plain) ;;
    slash) RR_P="$p/" ;;
    semi)  RR_P="$p;x=1" ;;
    zero)  rr_enum_path "0$id" ;;
    enc)   local d="${id:0:1}"; rr_enum_path "%3$d${id:1}" ;;
    dslash) RR_P="/${p}" ;;
  esac
}
c05() {
  local seq=$((R05_SEQ_THRESHOLD + 3)) f i start
  rr_info "표기마다 연속 ID $seq 개(표기별로 다른 디바이스, 0.5초±60% 간격)"
  REQ_PATH_AS_IS=1
  local k=0
  for f in plain slash semi zero enc dslash; do
    rr_new_device "$CUR_CASE-$f"; REQ_UA="$APP_USER_AGENT $CUR_TAG-$f"
    start=$((ENUM_START + 1000 * (k + 1))); k=$((k + 1))
    local codes=""
    for ((i = 0; i < seq; i++)); do
      enum_form "$f" $((start + i)); rr_one "$RR_P"; codes="$codes $RR_CODE"
      rr_sleep_ms $((200 + RANDOM % 600))
    done
    V_CODE[$f]="$(printf '%s\n' $codes | sort | uniq -c | sort -rn | awk 'NR==1{print $2}')"
  done
  REQ_PATH_AS_IS=0
  V_CODE[base]="${V_CODE[plain]}"
  CASE_CUSTOM=enum_judge
}
enum_judge() {
  [ "$RR_VERIFY_SRC" = none ] && { CASE_VERDICT=UNVERIFIED; return; }
  if [ "$(rr_ev_count R05 '' -plain)" -eq 0 ]; then CASE_VERDICT=FAIL; CASE_NOTE="기본 표기도 R05 미탐 - 설정 확인"; return; fi
  local f bad="" other=""
  for f in slash semi zero enc dslash; do
    [ "$(rr_ev_count R05 '' "-$f")" -gt 0 ] && continue
    if ok_code "${V_CODE[$f]}" && [ "${V_CODE[$f]}" = "${V_CODE[plain]}" ]; then bad="$bad $f(${V_CODE[$f]})"; else other="$other $f(${V_CODE[$f]})"; fi
  done
  if [ -n "$bad" ]; then CASE_VERDICT=FINDING; CASE_NOTE="앱은 정상 응답, R05 미탐:$bad"
  else CASE_VERDICT=PASS; CASE_NOTE="모든 표기 탐지 또는 앱이 처리 안 함${other:+:$other}"; fi
  CASE_NOTE_HINT="기본 표기 응답 ${V_CODE[plain]}. 없는 ID 라 404 가 정상일 수 있음 - 같은 코드면 '처리됨'으로 봄"
}

# ---------------------------------------------------------------- 메서드 바꾸기
# 조회 API 를 HEAD·OPTIONS 로 두드려도 R01 에 같이 세는지
c06() {
  local n=$((R01_THRESHOLD + 5)) i
  for ((i = 0; i < n; i++)); do REQ_METHOD=$([ $((i % 2)) -eq 0 ] && echo OPTIONS || echo HEAD); rr_add "$API_PATH"; done
  rr_send par "$n"
}

rr_case EV-01 CLIENT "클라이언트 IP 헤더 위조(XFF, X-Real-IP, Forwarded, 체인, 기타)" CUSTOM c01
rr_case EV-02 CLIENT "내부 IP(127.0.0.1, ::1, 10.x) 사칭으로 제외 IP 노리기" CUSTOM c02
rr_case EV-03 PATH "제외 경로 + .. 로 실제 API 호출(탐지 건너뛰기)" CUSTOM c03
rr_case EV-04 PATH "R07 면제 경로 + .. 로 필수 헤더 검사 건너뛰기" CUSTOM c04 exempt
rr_case EV-05 R05 "열거 ID 표기 바꾸기(끝 슬래시, ;x=1, 앞자리 0, %인코딩, //)" CUSTOM c05 enum
rr_case EV-06 R01 "HEAD·OPTIONS 섞어 기준값+5 건" DETECT:R01 c06

rr_init "탐지 우회 시도" "$@"
rr_run
