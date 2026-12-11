#!/usr/bin/env bash
# aegis POC 공격 점검 도구 (Linux, Mac, Git Bash). 사용법은 README.md 또는 `bash aegis-poc.sh -h`.
# bash 3.2(Mac 기본)에서도 돌도록 연관 배열 등은 쓰지 않습니다. curl 7.84 이상이 필요합니다.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
CONFIG="$DIR/poc.env"
ASSUME_YES=0
ALL_SCENARIOS="normal r07 r01 r05 r06 r02 r03 r04 r01u esc"
SCENARIOS=""

usage() {
  cat <<'EOF'
사용법: bash aegis-poc.sh [-c 설정파일] [-y] [시나리오...]

  시나리오  all(기본) | normal r07 r01 r05 r06 r02 r03 r04 r01u esc 중 여러 개
  list      시나리오 목록과 걸리는 시간
  -c FILE   설정 파일(기본: 스크립트 옆 poc.env)
  -y        시작 전 확인을 묻지 않음

예) bash aegis-poc.sh r01 r07
    bash aegis-poc.sh -y all
EOF
}

title() {
  case "$1" in
    normal) echo "정상 사용자 오탐 확인 (1~4초 간격, 15건)" ;;
    r07)    echo "R07 필수 헤더 누락, curl, 헤드리스 User-Agent" ;;
    r01)    echo "R01 1초 버스트 - 디바이스 기준 (4라운드)" ;;
    r01u)   echo "R01 1초 버스트 - 고객 기준 (2라운드, 토큰 필요)" ;;
    r02)    echo "R02 1분 지속 호출 - 디바이스 기준 (약 40초)" ;;
    r03)    echo "R03 같은 IP, 디바이스를 바꿔 가며 호출 (약 40초)" ;;
    r04)    echo "R04 조회 API 대량 호출 - 고객 기준 (토큰 필요)" ;;
    r05)    echo "R05 순차 열거 + 서로 다른 ID 대량 조회 (약 20초)" ;;
    r06)    echo "R06 일정한 간격의 기계적 호출 (0.5초 간격, 약 13초)" ;;
    esc)    echo "단계 상승: 경고 -> 429 -> 임시 차단 -> 장기 차단" ;;
    *)      return 1 ;;
  esac
}

list_scenarios() {
  for s in $ALL_SCENARIOS; do printf '  %-7s %s\n' "$s" "$(title "$s")"; done
}

while [ $# -gt 0 ]; do
  case "$1" in
    -c|--config) CONFIG="${2:-}"; shift 2 ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    list) list_scenarios; exit 0 ;;
    all) SCENARIOS="$SCENARIOS $ALL_SCENARIOS"; shift ;;
    *) if title "$1" >/dev/null; then SCENARIOS="$SCENARIOS $1"; shift
       else echo "알 수 없는 시나리오: $1" >&2; usage; exit 2; fi ;;
  esac
done
[ -n "$SCENARIOS" ] || SCENARIOS="$ALL_SCENARIOS"

# ---------------------------------------------------------------- 설정
TARGET_URL=http://localhost:8080
API_PATH=/api/accounts
R04_PATH=/api/transactions
ENUM_PATH_TEMPLATE='/api/accounts/{id}'
ENUM_START=1000
APP_HEADERS=''
DEVICE_ID_HEADER=X-Device-Id
APP_USER_AGENT='PocApp/1.0 okhttp/4.12'
AUTH_HEADER_NAME=Authorization
AUTH_HEADER_VALUE=''
R01_THRESHOLD=10
R02_THRESHOLD=300
R03_THRESHOLD=600
R04_THRESHOLD=2000
R04_MAX_REQUESTS=500
R05_THRESHOLD=100
R05_SEQ_THRESHOLD=20
R06_SAMPLES=20
ESC_ROUNDS=8
ESC_MAX_WAIT=30
APP_LOG_FILE=''

trim() { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }

[ -f "$CONFIG" ] || { echo "설정 파일이 없습니다: $CONFIG (poc.env.example 을 poc.env 로 복사해 고치세요)" >&2; exit 2; }
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  case "$(trim "$line")" in ''|'#'*) continue ;; esac
  key="$(trim "${line%%=*}")"
  val="$(trim "${line#*=}")"
  case "$key" in
    TARGET_URL|API_PATH|R04_PATH|ENUM_PATH_TEMPLATE|APP_HEADERS|DEVICE_ID_HEADER|APP_USER_AGENT|AUTH_HEADER_NAME|\
    AUTH_HEADER_VALUE|APP_LOG_FILE) printf -v "$key" '%s' "$val" ;;
    ENUM_START|R01_THRESHOLD|R02_THRESHOLD|R03_THRESHOLD|R04_THRESHOLD|R04_MAX_REQUESTS|R05_THRESHOLD|\
    R05_SEQ_THRESHOLD|R06_SAMPLES|ESC_ROUNDS|ESC_MAX_WAIT)
      case "$val" in ''|*[!0-9]*) echo "$key 는 0 이상의 정수여야 합니다: $val" >&2; exit 2 ;; esac
      printf -v "$key" '%s' "$val" ;;
    *) echo "알 수 없는 설정을 무시합니다: $key" >&2 ;;
  esac
done < "$CONFIG"
TARGET_URL="${TARGET_URL%/}"
HAS_AUTH=0
[ -n "$AUTH_HEADER_VALUE" ] && [ -n "$AUTH_HEADER_NAME" ] && HAS_AUTH=1

# ---------------------------------------------------------------- 준비
command -v curl >/dev/null || { echo "curl 이 필요합니다" >&2; exit 2; }
CURL_VER="$(curl --version | head -1 | awk '{print $2}')"
cv_major="${CURL_VER%%.*}"; cv_rest="${CURL_VER#*.}"; cv_minor="${cv_rest%%.*}"
if [ "$cv_major" -lt 7 ] || { [ "$cv_major" -eq 7 ] && [ "$cv_minor" -lt 84 ]; }; then
  echo "curl $CURL_VER 은 너무 오래됐습니다. 7.84 이상이 필요합니다(--rate, --parallel)." >&2; exit 2
fi

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
APP_H="$TMPD/app.h"
: > "$APP_H"
IFS='|' read -r -a _hs <<< "$APP_HEADERS"
for h in ${_hs[@]+"${_hs[@]}"}; do h="$(trim "$h")"; [ -n "$h" ] && printf '%s\n' "$h" >> "$APP_H"; done
AUTH_H="$TMPD/auth.h"
(umask 077; printf '%s: %s\n' "$AUTH_HEADER_NAME" "$AUTH_HEADER_VALUE" > "$AUTH_H")

if [ -n "$(date +%3N 2>/dev/null | tr -d '0-9')" ] || [ -z "$(date +%3N 2>/dev/null)" ]; then
  now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time*1000'; }
else
  now_ms() { date +%s%3N; }
fi
sleep_ms() { local ms=$1; [ "$ms" -gt 0 ] && sleep "$((ms / 1000)).$(printf '%03d' $((ms % 1000)))"; return 0; }
# 다음 초 경계 + 50ms 까지 기다린다(1초 창이 버스트 중간에 바뀌지 않게)
align_second() { local t; t=$(now_ms); sleep_ms $((1050 - t % 1000)); }
# 길이 w초인 고정 창 안에 need초가 더 남아 있지 않으면 다음 창 시작까지 기다린다(이 PC 시계 기준)
align_window() {
  local w=$1 need=$2 t left
  t=$(now_ms); left=$((w - (t / 1000) % w))
  if [ "$left" -lt $((need + 3)) ]; then
    echo "  ${w}초 창 경계까지 ${left}초 기다립니다"
    sleep_ms $((w * 1000 - t % (w * 1000) + 1000))
  fi
}

RUN_ID="$(date +%Y%m%d%H%M%S)"
tag() { printf 'aegis-poc/%s-%s' "$RUN_ID" "$1"; }
ua_app() { printf '%s %s' "$APP_USER_AGENT" "$(tag "$1")"; }
enum_url() { printf '%s%s' "$TARGET_URL" "${ENUM_PATH_TEMPLATE//\{id\}/$1}"; }

# 요청 옵션을 O 배열에 만든다: opts <UA> <디바이스ID 또는 -> <토큰 0/1> <앱 헤더 0/1>
opts() {
  O=(-s --max-time 15 -A "$1")
  [ "$4" = 1 ] && [ -s "$APP_H" ] && O+=(-H "@$APP_H")
  [ "$2" != - ] && O+=(-H "$DEVICE_ID_HEADER: $2")
  [ "$3" = 1 ] && O+=(-H "@$AUTH_H")
  return 0
}
# URL 들을 동시에 보낸다. 줄마다 상태 코드 하나.
burst_urls() {
  local a=() u
  for u in "$@"; do a+=(-o /dev/null "$u"); done
  curl "${O[@]}" --parallel --parallel-immediate --parallel-max 50 -w '%{http_code}\n' "${a[@]}"
}
# 같은 URL n건을 동시에 보낸다.
burst() {
  local n=$1 url=$2 a=() i
  for ((i = 0; i < n; i++)); do a+=("$url"); done
  burst_urls "${a[@]}"
}
# 디바이스 ID 를 바꿔 가며 n건을 동시에 보낸다(R03).
burst_devices() {
  local n=$1 url=$2 prefix=$3 ua=$4 a=() i
  for ((i = 0; i < n; i++)); do
    [ "$i" -gt 0 ] && a+=(--next)
    a+=(-s --max-time 15 -A "$ua" -o /dev/null -w '%{http_code}\n')
    [ -s "$APP_H" ] && a+=(-H "@$APP_H")
    a+=(-H "$DEVICE_ID_HEADER: $prefix-$i" "$url")
  done
  curl --parallel --parallel-immediate --parallel-max 50 "${a[@]}"
}
# 정해진 속도(예: 2/s)로 URL 들을 차례로 보낸다.
paced() {
  local rate=$1 a=() u; shift
  for u in "$@"; do a+=(-o /dev/null "$u"); done
  curl "${O[@]}" --rate "$rate" -w '%{http_code}\n' "${a[@]}"
}
tally() { grep -v '^$' | sort | uniq -c | awk '{printf "%s x%s  ", $2, $1}'; }

# ---------------------------------------------------------------- 결과 기록
RESULTS="$TMPD/results"
: > "$RESULTS"
record() { # 시나리오 응답집계 기대MONITOR 기대ENFORCE
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$RESULTS"
}
evidence() {
  if [ -z "$APP_LOG_FILE" ]; then echo "(APP_LOG_FILE 미지정) grep '$(tag "$1")' <앱 로그>"; return; fi
  if [ ! -r "$APP_LOG_FILE" ]; then echo "(로그 파일을 읽을 수 없음: $APP_LOG_FILE)"; return; fi
  local got
  # 증적 줄에서 User-Agent 바로 뒤가 ", method=" 이므로 r01 이 r01u 를 잡지 않는다
  got="$(grep -aF 'detection event (no evidence DB)' "$APP_LOG_FILE" | grep -aF "$(tag "$1"), method=" \
    | sed -n 's/.*dimension=\([A-Z]*\),.*ruleId=\(R0[1-7]\),.*/\2\/\1/p' | sort | uniq -c | awk '{printf "%s x%s  ", $2, $1}')"
  [ -n "$got" ] && echo "$got" || echo "없음"
}

# ---------------------------------------------------------------- 시나리오
s_normal() {
  local dev="poc-$RUN_ID-normal" i id url codes="" auth=$HAS_AUTH
  opts "$(ua_app normal)" "$dev" "$auth" 1
  id=$ENUM_START
  for ((i = 1; i <= 15; i++)); do
    case $((i % 3)) in
      0) url="$TARGET_URL$API_PATH" ;;
      1) url="$TARGET_URL$R04_PATH" ;;
      2) id=$((id + 7 + RANDOM % 40)); url="$(enum_url "$id")" ;;
    esac
    codes="$codes
$(curl "${O[@]}" -o /dev/null -w '%{http_code}' "$url")"
    printf '.'
    sleep_ms $((1000 + RANDOM % 3000))
  done
  echo
  record normal "$(echo "$codes" | tally)" "앱 응답 그대로, 증적 없음" "앱 응답 그대로, 증적 없음(있으면 오탐)"
}

s_r07() {
  local c1 c2 c3
  opts "$(ua_app r07)" - 0 0
  c1="$(for i in 1 2 3; do curl "${O[@]}" -o /dev/null -w '%{http_code}\n' "$TARGET_URL$API_PATH"; done)"
  echo "  필수 헤더 없음 : $(echo "$c1" | tally)"
  opts "curl/8.5.0 $(tag r07)" "poc-$RUN_ID-r07-curl" 0 1
  c2="$(for i in 1 2 3; do curl "${O[@]}" -o /dev/null -w '%{http_code}\n' "$TARGET_URL$API_PATH"; done)"
  echo "  curl UA        : $(echo "$c2" | tally)"
  opts "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/126.0.0.0 Safari/537.36 $(tag r07)" \
    "poc-$RUN_ID-r07-headless" 0 1
  c3="$(for i in 1 2 3; do curl "${O[@]}" -o /dev/null -w '%{http_code}\n' "$TARGET_URL$API_PATH"; done)"
  echo "  HeadlessChrome : $(echo "$c3" | tally)"
  record r07 "$(printf '%s\n%s\n%s\n' "$c1" "$c2" "$c3" | tally)" \
    "앱 응답 그대로, 증적 R07/IP 1건(헤더 누락) + R07/DEVICE 2건(curl, 헤드리스)" \
    "주체마다 첫 위반은 경고(응답 그대로), 1시간 안에 다시 위반하면 429"
}

s_r01() { # $1 = r01 | r01u
  local s=$1 rounds=4 auth=0 n=$((R01_THRESHOLD + 5)) r codes all=""
  [ "$s" = r01u ] && { rounds=2; auth=1; }
  opts "$(ua_app "$s")" "poc-$RUN_ID-$s" "$auth" 1
  for ((r = 1; r <= rounds; r++)); do
    align_second
    codes="$(burst "$n" "$TARGET_URL$API_PATH")"
    echo "  라운드 $r: $(echo "$codes" | tally)"
    all="$all
$codes"
  done
  if [ "$s" = r01 ]; then
    record r01 "$(echo "$all" | tally)" "앱 응답 그대로, 증적 R01/DEVICE 라운드마다 1건(4건)" \
      "1라운드 경고(응답 그대로), 2라운드부터 라운드마다 초과분 약 5건 429. 디바이스는 429까지만"
  else
    record r01u "$(echo "$all" | tally)" "앱 응답 그대로, 증적 R01/USER 와 R01/DEVICE 각 2건" \
      "1라운드 경고, 2라운드 초과분 429(같은 고객의 1시간 내 위반이 더 있으면 더 일찍)"
  fi
}

s_r02() {
  local b=$((R01_THRESHOLD - 2)) total secs i codes all=""
  [ "$b" -gt 8 ] && b=8
  [ "$b" -lt 1 ] && b=1
  total=$((R02_THRESHOLD + 20)); secs=$(((total + b - 1) / b))
  [ "$secs" -gt 55 ] && echo "  주의: 초당 ${b}건으로 ${total}건을 60초 창 안에 다 보내지 못합니다(R01 을 피하려고 속도를 제한)."
  echo "  초당 ${b}건 x ${secs}초 = 약 ${total}건"
  align_window 60 "$secs"
  opts "$(ua_app r02)" "poc-$RUN_ID-r02" 0 1
  for ((i = 1; i <= secs; i++)); do
    align_second
    codes="$(burst "$b" "$TARGET_URL$API_PATH")"
    all="$all
$codes"
    printf '.'
  done
  echo
  record r02 "$(echo "$all" | tally)" "앱 응답 그대로, 증적 R02/DEVICE 1건" \
    "이 디바이스의 첫 위반이면 경고(응답 그대로), 이미 위반이 있었다면 초과분 429"
}

s_r03() {
  local total b secs i codes all=""
  total=$((R03_THRESHOLD + 20)); b=16
  [ $(((total + b - 1) / b)) -gt 45 ] && b=$(((total + 44) / 45))
  secs=$(((total + b - 1) / b))
  echo "  초당 ${b}건(요청마다 다른 디바이스) x ${secs}초 = 약 ${total}건"
  align_window 60 "$secs"
  for ((i = 1; i <= secs; i++)); do
    align_second
    codes="$(burst_devices "$b" "$TARGET_URL$API_PATH" "poc-$RUN_ID-r03-$i" "$(ua_app r03)")"
    all="$all
$codes"
    printf '.'
  done
  echo
  record r03 "$(echo "$all" | tally)" "앱 응답 그대로, 증적 R03/IP 1건" \
    "이 IP 의 첫 위반이면 경고, 반복하면 429 와 IP 임시 차단(시험 PC 의 IP 가 실제로 막힘)"
}

s_r04() {
  local total=$((R04_THRESHOLD + 5)) rate=$((R01_THRESHOLD - 2)) secs i n codes=""
  if [ "$total" -gt "$R04_MAX_REQUESTS" ]; then
    echo "  건너뜀: ${total}건이 R04_MAX_REQUESTS($R04_MAX_REQUESTS)보다 많습니다."
    echo "  테스트 환경에서 aegis.rules.R04.threshold 를 30 처럼 낮추고 poc.env 의 R04_THRESHOLD 도 같게 두세요."
    record r04 "건너뜀" "-" "-"
    return
  fi
  [ "$rate" -gt 8 ] && rate=8
  [ "$rate" -lt 1 ] && rate=1
  secs=$(((total + rate - 1) / rate))
  echo "  초당 ${rate}건 x ${secs}초 = ${total}건 (${R04_PATH})"
  align_window 86400 "$secs"
  opts "$(ua_app r04)" "poc-$RUN_ID-r04" 1 1
  # 1초마다 몰아 보낸다: 일정한 간격으로 보내면 R06 까지 함께 걸린다
  for ((i = 0; i < total; i += rate)); do
    n=$rate; [ $((total - i)) -lt "$n" ] && n=$((total - i))
    align_second
    codes="$codes
$(burst "$n" "$TARGET_URL$R04_PATH")"
  done
  record r04 "$(echo "$codes" | tally)" "앱 응답 그대로, 증적 R04/USER 1건(하루 창마다 한 번. 창은 한국 시간 09시에 바뀌므로 같은 계정으로 다시 돌리면 없을 수 있음)" \
    "이 고객의 첫 위반이면 경고, 이미 위반이 있었다면 초과분 429(Retry-After 최대 86400)"
}

s_r05() {
  local seq=$((R05_SEQ_THRESHOLD + 5)) dist=$((R05_THRESHOLD + 10)) urls=() i j id c1 c2
  echo "  순차 ${seq}건(0.15~0.4초 간격) 다음 서로 다른 ID ${dist}건(1초에 8건씩), 같은 디바이스"
  align_window 600 $((seq * 3 / 10 + dist / 8 + 2))
  opts "$(ua_app r05)" "poc-$RUN_ID-r05" 0 1
  # 간격을 흔든다: 일정한 간격이면 R06 까지 함께 걸린다
  c1="$(for ((i = 0; i < seq; i++)); do
    curl "${O[@]}" -o /dev/null -w '%{http_code}\n' "$(enum_url $((ENUM_START + i)))"
    sleep_ms $((150 + RANDOM % 250))
  done)"
  echo "  순차 열거     : $(echo "$c1" | tally)"
  c2=""; id=$((ENUM_START + seq + 1000))
  for ((i = 0; i < dist; i += 8)); do
    urls=()
    for ((j = i; j < i + 8 && j < dist; j++)); do id=$((id + 2 + RANDOM % 8)); urls+=("$(enum_url "$id")"); done
    align_second
    c2="$c2
$(burst_urls "${urls[@]}")"
  done
  echo "  서로 다른 ID  : $(echo "$c2" | tally)"
  record r05 "$(printf '%s\n%s\n' "$c1" "$c2" | tally)" "앱 응답 그대로, 증적 R05/DEVICE 2건(순차 1, 대량 1)" \
    "순차 위반은 경고, 같은 디바이스의 두 번째 위반(대량 조회)부터 위반 요청 429"
}

s_r06() {
  local n=$((R06_SAMPLES + 5)) urls=() i codes
  for ((i = 0; i < n; i++)); do urls+=("$TARGET_URL$API_PATH"); done
  opts "$(ua_app r06)" "poc-$RUN_ID-r06" 0 1
  codes="$(paced 2/s "${urls[@]}")"
  record r06 "$(echo "$codes" | tally)" "앱 응답 그대로, 증적 R06/DEVICE 1건" \
    "이 디바이스의 첫 위반이면 경고(응답 그대로), 이미 위반이 있었다면 429"
}

s_esc() {
  local auth=$HAS_AUTH who n=$((R01_THRESHOLD + 5)) r codes all="" st ra code wait
  if [ "$auth" = 1 ]; then who="고객(USER)"; else who="디바이스(DEVICE, 토큰이 없어 429 까지만)"; fi
  echo "  기준: $who. 1초 버스트 ${n}건 + 확인 요청 1건을 라운드마다 반복"
  opts "$(ua_app esc)" "poc-$RUN_ID-esc" "$auth" 1
  for ((r = 1; r <= ESC_ROUNDS; r++)); do
    align_second
    codes="$(burst "$n" "$TARGET_URL$API_PATH")"
    all="$all
$codes"
    read -r st ra <<< "$(curl "${O[@]}" -o "$TMPD/body" -w '%{http_code} %header{retry-after}' "$TARGET_URL$API_PATH")"
    code="$(sed -n 's/.*"code":"\([A-Z_]*\)".*/\1/p' "$TMPD/body" 2>/dev/null | head -1)"
    echo "  라운드 $r: $(echo "$codes" | tally)| 확인 요청: $st ${code:--}${ra:+ Retry-After=$ra}"
    if [ "$st" = 403 ] && [ "$code" = BLOCKED ]; then echo "  장기 차단에 도달했습니다."; break; fi
    if [ "$code" = TEMPORARILY_BLOCKED ]; then
      wait=${ra:-0}
      if [ "$wait" -gt "$ESC_MAX_WAIT" ]; then
        echo "  임시 차단이 ${wait}초 남아 여기서 멈춥니다(ESC_MAX_WAIT=$ESC_MAX_WAIT)."
        echo "  테스트 환경에서 aegis.escalation.temp-block-seconds: 10 처럼 줄이면 장기 차단까지 확인할 수 있습니다."
        break
      fi
      echo "  임시 차단이 풀리길 ${wait}초 기다립니다"
      sleep_ms $(((wait + 1) * 1000))
    fi
  done
  record esc "$(echo "$all" | tally)" "앱 응답 그대로(단계는 오르지 않음), 증적 R01 라운드마다 1건" \
    "1라운드 경고 -> 2,3라운드 초과분 429 -> 4라운드 429 TEMPORARILY_BLOCKED -> 임시 차단 3번째에 403 BLOCKED"
}

# ---------------------------------------------------------------- 실행
echo "aegis POC 점검 - 실행 ID $RUN_ID"
echo "  대상      : $TARGET_URL"
echo "  시나리오  :$SCENARIOS"
echo "  고객 토큰 : $([ "$HAS_AUTH" = 1 ] && echo "있음($AUTH_HEADER_NAME, 값은 출력하지 않음)" || echo "없음 - r01u, r04 는 건너뜀")"
case "$TARGET_URL" in
  *://localhost*|*://127.0.0.1*) ;;
  *) echo "  주의: 운영 환경에는 쓰지 마세요. ENFORCE 룰이 있으면 이 PC 의 IP 와 테스트 계정이 실제로 차단됩니다." ;;
esac
if [ "$ASSUME_YES" != 1 ]; then
  printf '계속할까요? [y/N] '
  read -r answer
  case "$answer" in y|Y|yes) ;; *) echo "취소했습니다"; exit 1 ;; esac
fi

for s in $SCENARIOS; do
  echo
  echo "== [$s] $(title "$s")"
  case "$s" in
    r01u|r04) if [ "$HAS_AUTH" != 1 ]; then echo "  건너뜀: AUTH_HEADER_VALUE 가 비어 있습니다"; record "$s" "건너뜀" "-" "-"; continue; fi ;;
  esac
  case "$s" in
    normal) s_normal ;; r07) s_r07 ;; r01|r01u) s_r01 "$s" ;; r02) s_r02 ;; r03) s_r03 ;;
    r04) s_r04 ;; r05) s_r05 ;; r06) s_r06 ;; esc) s_esc ;;
  esac
done

echo
echo "================================================================ 결과 (실행 ID $RUN_ID)"
[ -n "$APP_LOG_FILE" ] && sleep 2
while IFS="$(printf '\t')" read -r s codes mon enf; do
  echo "[$s] $(title "$s")"
  echo "  응답           : ${codes:-없음}"
  echo "  기대(MONITOR)  : $mon"
  echo "  기대(ENFORCE)  : $enf"
  [ "$codes" = "건너뜀" ] || echo "  증적 로그      : $(evidence "$s")"
done < "$RESULTS"
echo
echo "응답 000 은 연결 실패입니다. 기대(ENFORCE)의 '첫 위반'은 같은 주체가 1시간 안에 다른 위반이 없을 때입니다."
echo "증적 건수: 쓰기 Redis 가 두 대면 동시에 들어온 요청이 노드마다 다른 순서로 세어져 창 하나에 2건이 남을 수 있습니다."
echo "DB 없는 모드의 증적 로그 줄: grep 'detection event (no evidence DB)' <앱 로그> | grep 'aegis-poc/$RUN_ID'"
echo "  (ruleId, dimension, ruleMode, wouldBeAction 을 보면 ENFORCE 였다면 어떻게 됐을지 알 수 있습니다)"
