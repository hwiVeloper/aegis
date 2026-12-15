#!/usr/bin/env bash
# rroundpay aegis POC 공격 스크립트 공통 라이브러리. 각 스크립트가 source 합니다(직접 실행하지 않음).
#
# 담당:
#   - 설정(rroundpay.env) 읽기, 운영 호스트 차단, 허용 호스트 확인
#   - 실행 가드: STOP 파일, 최대 실행 시간, 최대 요청 수, 허용 시간대, 5xx/타임아웃 연속, WAF 차단 페이지
#   - 요청 보내기: 한 요청, 동시 버스트, 일정 속도, 초당 분산
#   - 탐지 확인: 운영 API(/events) 또는 앱 로그 파일에서 이 실행의 태그로 이벤트를 찾기
#   - 케이스 실행과 결과 표
#
# Git Bash(Windows), Linux, Mac 에서 돕니다. bash 4 이상, curl 7.84 이상(--parallel, --rate). jq·python 불필요.
set -u

RR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RR_ROOT="$(cd "$RR_DIR/.." && pwd)"

# ================================================================ 설정 기본값 (rroundpay.env 로 덮어씀)
TARGET_URL=''
ALLOWED_HOSTS=''
PENTEST_ID='AEGIS-POC'
API_PATH=''
R04_PATH=''
ENUM_PATH_TEMPLATE=''
ENUM_START=100000
R07_EXEMPT_PATH=''
APP_HEADERS=''
DEVICE_ID_HEADER='X-Device-Id'
REQUIRED_HEADERS=''
APP_USER_AGENT='RRPayApp/1.0 okhttp/4.12'
BROWSER_USER_AGENT='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
AUTH_HEADER_NAME='X-HF-Pay-Token'
AUTH_TOKEN_A=''
AUTH_TOKEN_B=''
ADMIN_URL=''
ADMIN_BASE_PATH='/internal/detection'
ADMIN_API_KEY=''
ADMIN_OPERATOR_ID='aegis-poc'
APP_LOG_FILE=''
EXCLUDED_PATH='/actuator/health'
R01_THRESHOLD=10
R02_THRESHOLD=300
R03_THRESHOLD=600
R04_THRESHOLD=2000
R05_THRESHOLD=100
R05_SEQ_THRESHOLD=20
R06_SAMPLES=20
R06_MAX_MEAN_MS=2000
R04_MAX_REQUESTS=300
MAX_RUNTIME_MIN=40
MAX_REQUESTS=8000
WORK_HOURS=''
WORK_DAYS=''
REQUEST_TIMEOUT=10
EVENT_WAIT_SEC=3
CURL_EXTRA=''

RR_STOP_FILE="$RR_ROOT/STOP"
RR_CONFIG="$RR_DIR/rroundpay.env"
RR_ASSUME_YES=0
RR_LIST_ONLY=0
RR_FILTER=()

rr_trim() { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }
rr_die() { echo "[중단] $*" >&2; exit 2; }
rr_info() { echo "  $*"; }
rr_warn() { echo "  [주의] $*" >&2; }

rr_load_config() {
  [ -f "$RR_CONFIG" ] || rr_die "설정 파일이 없습니다: $RR_CONFIG (rroundpay.env.example 을 rroundpay.env 로 복사해 고치세요)"
  local line key val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$(rr_trim "$line")" in ''|'#'*) continue ;; esac
    key="$(rr_trim "${line%%=*}")"
    val="$(rr_trim "${line#*=}")"
    case "$key" in
      TARGET_URL|ALLOWED_HOSTS|PENTEST_ID|API_PATH|R04_PATH|ENUM_PATH_TEMPLATE|R07_EXEMPT_PATH|APP_HEADERS|\
      DEVICE_ID_HEADER|REQUIRED_HEADERS|APP_USER_AGENT|BROWSER_USER_AGENT|AUTH_HEADER_NAME|AUTH_TOKEN_A|AUTH_TOKEN_B|\
      ADMIN_URL|ADMIN_BASE_PATH|ADMIN_API_KEY|ADMIN_OPERATOR_ID|APP_LOG_FILE|EXCLUDED_PATH|WORK_HOURS|WORK_DAYS|\
      CURL_EXTRA)
        printf -v "$key" '%s' "$val" ;;
      ENUM_START|R01_THRESHOLD|R02_THRESHOLD|R03_THRESHOLD|R04_THRESHOLD|R05_THRESHOLD|R05_SEQ_THRESHOLD|\
      R06_SAMPLES|R06_MAX_MEAN_MS|R04_MAX_REQUESTS|MAX_RUNTIME_MIN|MAX_REQUESTS|REQUEST_TIMEOUT|EVENT_WAIT_SEC)
        case "$val" in ''|*[!0-9]*) rr_die "$key 는 0 이상의 정수여야 합니다: $val" ;; esac
        printf -v "$key" '%s' "$val" ;;
      *) rr_warn "알 수 없는 설정을 무시합니다: $key" ;;
    esac
  done < "$RR_CONFIG"
  TARGET_URL="${TARGET_URL%/}"
  [ -n "$TARGET_URL" ] || rr_die "TARGET_URL 이 비어 있습니다"
  [ -n "$API_PATH" ] || rr_die "API_PATH 가 비어 있습니다"
  [ -n "$ADMIN_URL" ] || ADMIN_URL="$TARGET_URL"
  ADMIN_URL="${ADMIN_URL%/}"
  ADMIN_BASE_PATH="/${ADMIN_BASE_PATH#/}"; ADMIN_BASE_PATH="${ADMIN_BASE_PATH%/}"
  if [ -z "$REQUIRED_HEADERS" ]; then
    # 기본: APP_HEADERS 의 이름들 + 디바이스 헤더
    local h names=""
    IFS='|' read -r -a _hs <<< "$APP_HEADERS"
    for h in ${_hs[@]+"${_hs[@]}"}; do h="$(rr_trim "${h%%:*}")"; [ -n "$h" ] && names="$names,$h"; done
    REQUIRED_HEADERS="${names#,},$DEVICE_ID_HEADER"
    REQUIRED_HEADERS="${REQUIRED_HEADERS#,}"
  fi
  rr_parse_app_headers
}

rr_host_of() { local u="${1#*://}"; u="${u%%/*}"; u="${u%%:*}"; printf '%s' "$u" | tr 'A-Z' 'a-z'; }

# 운영(PRD) 호스트는 어떤 경우에도 보내지 않는다. 대상 호스트는 ALLOWED_HOSTS 에 명시돼 있어야 한다.
rr_check_target() {
  local h allowed ok=0 u
  for u in "$TARGET_URL" "$ADMIN_URL"; do
    h="$(rr_host_of "$u")"
    case "$h" in
      rroundpay.com|*.rroundpay.com) rr_die "운영 호스트($h)로는 보내지 않습니다. 테스트 환경 주소를 쓰세요." ;;
    esac
    ok=0
    IFS=',' read -r -a allowed <<< "$ALLOWED_HOSTS"
    local a
    for a in ${allowed[@]+"${allowed[@]}"}; do
      a="$(rr_trim "$a" | tr 'A-Z' 'a-z')"
      [ -n "$a" ] && [ "$a" = "$h" ] && ok=1
    done
    [ "$ok" = 1 ] || rr_die "대상 호스트 $h 가 ALLOWED_HOSTS 에 없습니다. 승인된 대상이면 rroundpay.env 의 ALLOWED_HOSTS 에 적으세요."
  done
}

# ================================================================ 시간 (Windows Git Bash 는 프로세스 생성이 느려 bash 내장 기능 사용)
if [ -n "${EPOCHREALTIME:-}" ]; then
  rr_now() { local r="${EPOCHREALTIME/[.,]/}"; RR_NOW=$(( r / 1000 )); }
  rr_epoch() { RR_EPOCH=$EPOCHSECONDS; }
elif [ -z "$(date +%3N 2>/dev/null | tr -d '0-9')" ] && [ -n "$(date +%3N 2>/dev/null)" ]; then
  rr_now() { RR_NOW=$(date +%s%3N); }
  rr_epoch() { RR_EPOCH=$(date +%s); }
else
  rr_now() { RR_NOW=$(perl -MTime::HiRes=time -e 'printf "%d\n", time*1000'); }
  rr_epoch() { RR_EPOCH=$(date +%s); }
fi
rr_now_ms() { rr_now; printf '%s' "$RR_NOW"; }
rr_sleep_ms() { local ms=$1; [ "$ms" -gt 0 ] && sleep "$((ms / 1000)).$(printf '%03d' $((ms % 1000)))"; return 0; }
rr_iso_utc() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ; }
# 한국 시각(KST = UTC+9, 서머타임 없음)을 RR_KST 에. 시스템 시간대와 무관
rr_kst_v() { rr_epoch; local -x TZ=UTC0; printf -v RR_KST '%(%Y-%m-%d %H:%M:%S)T' $((RR_EPOCH + 32400)); }
rr_kst() { rr_kst_v; printf '%s' "$RR_KST"; }
# 다음 초 경계 + off ms 까지 기다린다
rr_align_second() { local off="${1:-50}"; rr_now; rr_sleep_ms $((1000 - RR_NOW % 1000 + off)); }
# 길이 w초 고정 창에 need초가 남아 있지 않으면 다음 창 시작(+1초)까지 기다린다(이 PC 시계 기준)
rr_align_window() {
  local w=$1 need=$2 left
  rr_now; left=$((w - (RR_NOW / 1000) % w))
  if [ "$left" -lt $((need + 3)) ]; then
    rr_info "${w}초 창 경계까지 ${left}초 기다립니다"
    rr_sleep_ms $((w * 1000 - RR_NOW % (w * 1000) + 1000))
  fi
}
# 다음 w초 창 시작 + off ms 까지 무조건 기다린다
rr_wait_next_window() { local w=$1 off="${2:-1000}"; rr_now; rr_sleep_ms $((w * 1000 - RR_NOW % (w * 1000) + off)); }

# ================================================================ 실행 가드
rr_epoch; RR_START_EPOCH=$RR_EPOCH
RR_REQ_TOTAL=0
RR_CONSEC_FAIL=0

rr_guard() {
  local n="${1:-1}" hm dow
  if [ -e "$RR_STOP_FILE" ]; then rr_abort "STOP 파일 발견: $RR_STOP_FILE"; fi
  rr_epoch
  if [ $((RR_EPOCH - RR_START_EPOCH)) -gt $((MAX_RUNTIME_MIN * 60)) ]; then rr_abort "최대 실행 시간 ${MAX_RUNTIME_MIN}분 초과"; fi
  if [ $((RR_REQ_TOTAL + n)) -gt "$MAX_REQUESTS" ]; then rr_abort "최대 요청 수 $MAX_REQUESTS 초과 예정(현재 $RR_REQ_TOTAL, 이번 $n)"; fi
  if [ -n "$WORK_HOURS" ]; then
    local -x TZ=UTC0; printf -v hm '%(%H%M)T' $((RR_EPOCH + 32400))
    local from="${WORK_HOURS%-*}" to="${WORK_HOURS#*-}"
    from=$(( 10#${from%%:*} * 100 )); to=$(( 10#${to%%:*} * 100 ))
    if [ $((10#$hm)) -lt "$from" ] || [ $((10#$hm)) -ge "$to" ]; then rr_abort "허용 시간대($WORK_HOURS KST) 밖"; fi
  fi
  if [ -n "$WORK_DAYS" ]; then
    local -x TZ=UTC0; printf -v dow '%(%u)T' $((RR_EPOCH + 32400))
    case ",$WORK_DAYS," in *",$dow,"*) ;; *) rr_abort "허용 요일($WORK_DAYS, 1=월) 아님" ;; esac
  fi
}

rr_abort() {
  local msg="$1"
  rr_kst_v
  echo "[중단] $msg ($RR_KST KST)" >&2
  [ -n "${RR_LOG_DIR:-}" ] && printf '%s\t%s\n' "$RR_KST" "$msg" >> "$RR_LOG_DIR/stop_events.log"
  rr_summary || true
  exit 3
}

# ================================================================ 요청 구성
# 임시 폴더. curl 설정 파일 안에 경로를 쓰므로 Git Bash 에서는 C:/... 형태이고 한글 등 ASCII 밖 글자가 없어야 한다
# (Windows curl 이 그런 경로에 파일을 못 씀). 후보를 차례로 시험한다. 토큰이 든 설정 파일이 잠깐 놓이므로 끝나면 지운다.
rr_pick_tmp() {
  local base d m
  for base in "${TMPDIR:-}" "${TEMP:-}" "$RR_ROOT/.tmp" "/c/Users/Public" "/tmp"; do
    [ -n "$base" ] || continue
    mkdir -p "$base" 2>/dev/null || continue
    d="$(mktemp -d "$base/aegis-rr.XXXXXX" 2>/dev/null)" || continue
    m="$d"; command -v cygpath >/dev/null 2>&1 && m="$(cygpath -m "$d")"
    if printf '%s' "$m" | LC_ALL=C grep -q '[^ -~]'; then rmdir "$d"; continue; fi
    printf '%s' "$m"; return 0
  done
  return 1
}
RR_TMP="$(rr_pick_tmp)" || { echo "[중단] 임시 폴더를 만들 수 없습니다(ASCII 경로 필요)" >&2; exit 2; }
chmod 700 "$RR_TMP" 2>/dev/null
trap 'rm -rf "$RR_TMP"' EXIT
RR_XFER="$RR_TMP/xfer.cfg"
RR_XN=0
RR_SENDSEQ=0
RR_XPATH=(); RR_XMETHOD=()

# 현재 요청 프로필. 케이스 시작마다 rr_profile_default 로 초기화된다.
rr_profile_default() {
  REQ_UA="$APP_USER_AGENT $CUR_TAG"
  REQ_DEVICE="$CUR_DEVICE"
  REQ_TOKEN=''          # '' | A | B
  REQ_APP_HEADERS=1     # APP_HEADERS 를 보낼지
  REQ_OMIT=''           # 보내지 않을 헤더 이름(쉼표). 디바이스 헤더 이름도 됨
  REQ_EXTRA=()          # 추가 헤더 "이름: 값"
  REQ_METHOD='GET'
  REQ_PATH_AS_IS=0
  RR_DEVICE_EACH=0      # 1 이면 요청마다 새 디바이스 ID
  RR_TOKEN_ALT=0        # 1 이면 요청마다 토큰 A/B 번갈아
  RR_VARY_FN=''         # 요청마다 부를 함수(인자 i). 프로필(REQ_*)을 바꿀 때 쓴다
}

# 새 디바이스 ID 를 REQ_DEVICE 에(케이스·순번별로 겹치지 않음)
rr_new_device() { REQ_DEVICE="rr-$RR_RUN_ID-$1-$RANDOM"; }

# i 번째 요청의 프로필 변화(디바이스 회전, 토큰 교대, 사용자 함수)
rr_vary() {
  local i=$1
  [ "$RR_DEVICE_EACH" = 1 ] && rr_new_device "$CUR_CASE-$i"
  if [ "$RR_TOKEN_ALT" = 1 ]; then if [ $((i % 2)) -eq 0 ]; then REQ_TOKEN=A; else REQ_TOKEN=B; fi; fi
  [ -n "$RR_VARY_FN" ] && "$RR_VARY_FN" "$i"
  return 0
}
# 경로 지정 → RR_P. 고정 문자열이거나, RR_P 를 채우는 함수 이름(인자 i)
rr_path_of() { if declare -F "$1" >/dev/null; then "$1" "$2"; else RR_P="$1"; fi; }
rr_enum_path() { RR_P="${ENUM_PATH_TEMPLATE//\{id\}/$1}"; }

# curl 설정 파일용 따옴표 → Q
rr_q() { local s="$1"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; Q="\"$s\""; }
rr_cfg_quote() { rr_q "$1"; printf '%s' "$Q"; }

# APP_HEADERS 를 미리 나눠 둔다(요청마다 다시 자르지 않음)
rr_parse_app_headers() {
  APP_H_LINES=(); APP_H_NAMES=()
  local h n
  IFS='|' read -r -a _hs <<< "$APP_HEADERS"
  for h in ${_hs[@]+"${_hs[@]}"}; do
    h="${h#"${h%%[![:space:]]*}"}"; h="${h%"${h##*[![:space:]]}"}"
    [ -z "$h" ] && continue
    n="${h%%:*}"; n="${n%"${n##*[![:space:]]}"}"
    APP_H_LINES+=("$h"); APP_H_NAMES+=("$n")
  done
}

# 요청 하나를 전송 목록에 추가한다(현재 프로필 사용). 인자: 경로(쿼리 포함 가능)
rr_add() {
  local path="$1" k h buf=""
  RR_XN=$((RR_XN + 1))
  [ "$RR_XN" -gt 1 ] && buf="next"$'\n'
  rr_q "$TARGET_URL$path"; buf+="url = $Q"$'\n'
  buf+="output = \"$RR_TMP/b${RR_SENDSEQ}_$RR_XN\""$'\n'
  buf+="request = $REQ_METHOD"$'\n'
  [ "$REQ_METHOD" = HEAD ] && buf+="head"$'\n'
  [ "$REQ_PATH_AS_IS" = 1 ] && buf+="path-as-is"$'\n'
  buf+="max-time = $REQUEST_TIMEOUT"$'\n'"silent"$'\n'
  buf+="write-out = \"%{http_code} %{time_total} $RR_XN\\n\""$'\n'
  if [ -n "$REQ_UA" ]; then rr_q "$REQ_UA"; buf+="user-agent = $Q"$'\n'; else buf+='header = "User-Agent:"'$'\n'; fi
  rr_q "X-Pentest-Id: $PENTEST_ID"; buf+="header = $Q"$'\n'
  rr_q "X-Pentest-Scenario: AEGIS-$CUR_CASE"; buf+="header = $Q"$'\n'
  if [ "$REQ_APP_HEADERS" = 1 ]; then
    for k in "${!APP_H_LINES[@]}"; do
      case ",$REQ_OMIT," in *",${APP_H_NAMES[$k]},"*) continue ;; esac
      rr_q "${APP_H_LINES[$k]}"; buf+="header = $Q"$'\n'
    done
  fi
  if [ -n "$REQ_DEVICE" ]; then
    case ",$REQ_OMIT," in *",$DEVICE_ID_HEADER,"*) ;; *) rr_q "$DEVICE_ID_HEADER: $REQ_DEVICE"; buf+="header = $Q"$'\n' ;; esac
  fi
  case "$REQ_TOKEN" in
    A) rr_q "$AUTH_HEADER_NAME: $AUTH_TOKEN_A"; buf+="header = $Q"$'\n' ;;
    B) rr_q "$AUTH_HEADER_NAME: $AUTH_TOKEN_B"; buf+="header = $Q"$'\n' ;;
  esac
  for h in ${REQ_EXTRA[@]+"${REQ_EXTRA[@]}"}; do rr_q "$h"; buf+="header = $Q"$'\n'; done
  if [ "$RR_XN" -eq 1 ]; then (umask 077; printf '%s' "$buf" > "$RR_XFER"); else printf '%s' "$buf" >> "$RR_XFER"; fi
  RR_XPATH[$RR_XN]="$path"; RR_XMETHOD[$RR_XN]="$REQ_METHOD"
}

# 전송 목록을 보낸다. 방식: par N(동시 N개) | rate R(예: 120/m, 일정 간격 직렬) | serial
# 결과: RR_CODES(상태 코드 배열, 보낸 순서), RR_BLOCKED(429/403 수)
rr_send() {
  local mode="${1:-serial}" arg="${2:-}" n="$RR_XN" out
  [ "$n" -gt 0 ] || return 0
  rr_guard "$n"
  local opts=()
  case "$mode" in
    par) opts=(--parallel --parallel-immediate --parallel-max "$arg") ;;
    rate) opts=(--rate "$arg") ;;
  esac
  # shellcheck disable=SC2086
  local t0; t0=$(rr_now_ms)
  out="$(curl -K "$RR_XFER" ${opts[@]+"${opts[@]}"} $CURL_EXTRA 2>/dev/null)"
  RR_LAST_SEND_MS=$(( $(rr_now_ms) - t0 ))   # 이 묶음을 다 보내고 응답까지 받는 데 걸린 시간(초 경계 맞추기용)
  RR_REQ_TOTAL=$((RR_REQ_TOTAL + n))
  local code t idx k fails=0 blocked=0 waf=0 logbuf=""
  local -a byidx=() tbyidx=()
  while read -r code t idx; do
    idx="${idx:-}"; idx="${idx%$'\r'}"   # Windows curl 은 줄 끝이 CRLF
    case "$idx" in ''|*[!0-9]*) continue ;; esac
    byidx[$idx]="$code"; tbyidx[$idx]="$t"
  done <<< "$out"
  rr_kst_v
  RR_CODES=()
  for ((k = 1; k <= n; k++)); do
    code="${byidx[$k]:-000}"
    RR_CODES+=("$code")
    case "$code" in 5*|000) fails=$((fails + 1)) ;; 429|403) blocked=$((blocked + 1)) ;; esac
    logbuf+="$RR_KST"$'\t'"$CUR_CASE"$'\t'"$code"$'\t'"${tbyidx[$k]:--}"$'\t'"${RR_XMETHOD[$k]}"$'\t'"${RR_XPATH[$k]}"$'\n'
  done
  printf '%s' "$logbuf" >> "$RR_LOG_DIR/requests.log"
  # 본문: 차단 코드(RATE_LIMITED 등)와 WAF 차단 페이지를 한 번에 찾는다
  local hits line
  hits="$(grep -hoiE '"code":"[A-Z_]+"|The requested URL was rejected|support ID' "$RR_TMP"/b${RR_SENDSEQ}_* 2>/dev/null)"
  RR_BODY_CODES=""
  if [ -n "$hits" ]; then
    while IFS= read -r line; do
      case "$line" in
        \"code\"*) line="${line#\"code\":\"}"; RR_BODY_CODES+="${line%\"} " ;;
        *) waf=$((waf + 1)) ;;
      esac
    done <<< "$hits"
  fi
  RR_BLOCKED=$blocked
  CASE_SENT=$((CASE_SENT + n))
  CASE_HIST_ALL+=" ${RR_CODES[*]}"
  CASE_BODY_CODES+=" $RR_BODY_CODES"
  RR_XN=0; RR_XPATH=(); RR_XMETHOD=()
  RR_LAST_BODY="$RR_TMP/b${RR_SENDSEQ}_1"   # 이번 묶음 첫 요청의 응답 본문
  RR_SENDSEQ=$((RR_SENDSEQ + 1))
  [ $((RR_SENDSEQ % 200)) -eq 0 ] && rm -f "$RR_TMP"/b*_* 2>/dev/null
  if [ "$waf" -gt 0 ]; then
    printf '%s\t%s\t%s\n' "$RR_KST" "$CUR_CASE" "WAF 차단 페이지 $waf 건" >> "$RR_LOG_DIR/waf_blocks.log"
    rr_abort "WAF 차단 응답 감지($waf 건) - 애플리케이션 판정 불가(INCONCLUSIVE). 보안팀 예외 등록 확인 후 재수행"
  fi
  if [ "$fails" -ge 3 ] && [ "$fails" -ge $((n / 2)) ]; then rr_abort "5xx/타임아웃 $fails 건 (보낸 $n 건) - 서비스 상태 확인"; fi
  if [ "$fails" -gt 0 ]; then RR_CONSEC_FAIL=$((RR_CONSEC_FAIL + fails)); else RR_CONSEC_FAIL=0; fi
  [ "$RR_CONSEC_FAIL" -ge 3 ] && rr_abort "5xx/타임아웃 연속 $RR_CONSEC_FAIL 건 - 서비스 상태 확인"
  return 0
}

# 한 요청: rr_one 경로 → RR_CODE
rr_one() { rr_add "$1"; rr_send serial; RR_CODE="${RR_CODES[0]:-000}"; }

# n 개를 동시에(한 초 안에) 보낸다. 경로는 고정 문자열 또는 RR_P 를 채우는 함수(인자 i)
rr_burst() {
  local n=$1 pathspec="$2" i
  for ((i = 0; i < n; i++)); do rr_vary "$i"; rr_path_of "$pathspec" "$i"; rr_add "$RR_P"; done
  rr_send par "$n"
}

# n 개를 초당 per 개씩 나눠 보낸다(초마다 동시 묶음). 정규 간격이 아니라 R06 을 건드리지 않는다.
rr_spread() {
  local n=$1 per=$2 pathspec="$3" i=0 k t0
  while [ "$i" -lt "$n" ]; do
    rr_now; t0=$RR_NOW
    for ((k = 0; k < per && i < n; k++, i++)); do
      rr_vary "$i"; rr_path_of "$pathspec" "$i"; rr_add "$RR_P"
    done
    rr_send par "$per"
    rr_now
    [ "$i" -lt "$n" ] && rr_sleep_ms $((1000 - (RR_NOW - t0)))
  done
}

# 직렬 전송(평균 interval_ms, 지터 ±jitter%). 지터 0 이면 curl --rate 로 한 프로세스에서 일정 간격으로 보낸다.
rr_paced() {
  local n=$1 interval=$2 jitter=$3 pathspec="$4" i
  if [ "$jitter" -eq 0 ]; then
    for ((i = 0; i < n; i++)); do rr_vary "$i"; rr_path_of "$pathspec" "$i"; rr_add "$RR_P"; done
    rr_send rate "$((60000 / interval))/m"
    return
  fi
  local d spread t0
  spread=$((interval * jitter / 100))
  for ((i = 0; i < n; i++)); do
    rr_now; t0=$RR_NOW
    rr_vary "$i"; rr_path_of "$pathspec" "$i"; rr_add "$RR_P"; rr_send serial
    d=$((interval - spread + RANDOM % (2 * spread + 1)))
    rr_now
    [ "$i" -lt $((n - 1)) ] && rr_sleep_ms $((d - (RR_NOW - t0)))
  done
}

# ================================================================ 운영 API / 탐지 확인
RR_ADMIN_OK=0
rr_admin() { # rr_admin METHOD 경로(베이스 이하, 쿼리 포함) [본문] → RR_ADMIN_CODE, 본문은 $RR_TMP/admin.json
  local method="$1" path="$2" body="${3:-}" cfg="$RR_TMP/admin.cfg"
  (umask 077; {
    echo "url = $(rr_cfg_quote "$ADMIN_URL$ADMIN_BASE_PATH$path")"
    echo "request = $method"
    echo "silent"
    echo "max-time = 15"
    echo "output = $(rr_cfg_quote "$RR_TMP/admin.json")"
    echo "write-out = \"%{http_code}\""
    echo "header = $(rr_cfg_quote "X-Admin-Api-Key: $ADMIN_API_KEY")"
    echo "header = $(rr_cfg_quote "X-Operator-Id: $ADMIN_OPERATOR_ID")"
    echo "header = $(rr_cfg_quote "X-Pentest-Id: $PENTEST_ID")"
    if [ -n "$body" ]; then
      echo "header = \"Content-Type: application/json\""
      echo "data-binary = $(rr_cfg_quote "$body")"
    fi
  } > "$cfg")
  # shellcheck disable=SC2086
  RR_ADMIN_CODE="$(curl -K "$cfg" $CURL_EXTRA 2>/dev/null)"
  rm -f "$cfg"
}

# 운영 API 경로를 직접 두드린다(접근 통제 시험용). 키·운영자 ID 는 인자로만 준다.
# rr_admin_raw 경로(ADMIN_URL 이하 전체, 쿼리 포함) [헤더 "이름: 값" ...] → RR_CODE, RR_BODY_CODE(본문 code)
rr_admin_raw() {
  local path="$1" cfg="$RR_TMP/adminraw.cfg" h; shift
  rr_guard 1
  (umask 077; {
    echo "url = $(rr_cfg_quote "$ADMIN_URL$path")"
    echo "path-as-is"
    echo "silent"
    echo "max-time = 15"
    echo "output = $(rr_cfg_quote "$RR_TMP/adminraw.json")"
    echo "write-out = \"%{http_code}\""
    echo "user-agent = $(rr_cfg_quote "$APP_USER_AGENT $CUR_TAG")"
    echo "header = $(rr_cfg_quote "X-Pentest-Id: $PENTEST_ID")"
    echo "header = $(rr_cfg_quote "X-Pentest-Scenario: AEGIS-$CUR_CASE")"
    for h in "$@"; do echo "header = $(rr_cfg_quote "$h")"; done
  } > "$cfg")
  # shellcheck disable=SC2086
  RR_CODE="$(curl -K "$cfg" $CURL_EXTRA 2>/dev/null)"
  rm -f "$cfg"
  RR_BODY_CODE="$(grep -o '"code":"[A-Z_]*"' "$RR_TMP/adminraw.json" 2>/dev/null | head -1 | cut -d'"' -f4)"
  RR_REQ_TOTAL=$((RR_REQ_TOTAL + 1)); CASE_SENT=$((CASE_SENT + 1)); CASE_HIST_ALL="$CASE_HIST_ALL $RR_CODE"
  printf '%s\t%s\t%s\t-\tADMIN\t%s\n' "$(rr_kst)" "$CUR_CASE" "$RR_CODE" "$path" >> "$RR_LOG_DIR/requests.log"
}

# 룰 설정을 운영 API 에서 읽어 기준값을 맞춘다. RULE_<ID>_MODE / _ENABLED 를 채운다.
rr_load_rules() {
  local id
  for id in R01 R02 R03 R04 R05 R06 R07; do printf -v "RULE_${id}_MODE" '%s' '?'; printf -v "RULE_${id}_ENABLED" '%s' '?'; done
  [ -n "$ADMIN_API_KEY" ] || { rr_info "운영 API 키가 없어 룰 설정을 읽지 않습니다(설정 파일의 기준값 사용)"; return; }
  rr_admin GET /rules
  if [ "$RR_ADMIN_CODE" != 200 ]; then
    rr_warn "운영 API /rules 응답 $RR_ADMIN_CODE - 탐지 확인은 ${APP_LOG_FILE:+로그 파일}${APP_LOG_FILE:-응답 코드}로만 합니다"
    [ -f "$RR_TMP/admin.json" ] && head -c 300 "$RR_TMP/admin.json" | sed 's/^/    /' >&2 && echo >&2
    return
  fi
  RR_ADMIN_OK=1
  local recs rec en mode th win
  recs="$(sed 's/{"id":"R0/\n{"id":"R0/g' "$RR_TMP/admin.json")"
  while IFS= read -r rec; do
    id="$(printf '%s' "$rec" | grep -o '"id":"R0[1-7]"' | head -1 | cut -d'"' -f4)"
    [ -z "$id" ] && continue
    en="$(printf '%s' "$rec" | grep -o '"enabled":[a-z]*' | head -1 | cut -d: -f2)"
    mode="$(printf '%s' "$rec" | grep -o '"mode":"[A-Z]*"' | head -1 | cut -d'"' -f4)"
    th="$(printf '%s' "$rec" | grep -o '"threshold":[0-9]*' | head -1 | cut -d: -f2)"
    win="$(printf '%s' "$rec" | grep -o '"windowSeconds":[0-9]*' | head -1 | cut -d: -f2)"
    printf -v "RULE_${id}_MODE" '%s' "$mode"
    printf -v "RULE_${id}_ENABLED" '%s' "$en"
    printf -v "RULE_${id}_WINDOW" '%s' "$win"
    case "$id" in
      R01) R01_THRESHOLD=$th ;; R02) R02_THRESHOLD=$th ;; R03) R03_THRESHOLD=$th ;; R04) R04_THRESHOLD=$th ;;
      R05) R05_THRESHOLD=$th
           local s; s="$(printf '%s' "$rec" | grep -o '"seqThreshold":[0-9]*' | head -1 | cut -d: -f2)"; [ -n "$s" ] && R05_SEQ_THRESHOLD=$s ;;
      R06) local s m; s="$(printf '%s' "$rec" | grep -o '"samples":[0-9]*' | head -1 | cut -d: -f2)"; [ -n "$s" ] && R06_SAMPLES=$s
           m="$(printf '%s' "$rec" | grep -o '"maxMeanMs":[0-9]*' | head -1 | cut -d: -f2)"; [ -n "$m" ] && R06_MAX_MEAN_MS=$m ;;
    esac
  done <<< "$recs"
  printf '  룰(운영 API):'
  for id in R01 R02 R03 R04 R05 R06 R07; do
    local mv ev; mv="RULE_${id}_MODE"; ev="RULE_${id}_ENABLED"
    if [ "${!ev}" = false ]; then printf ' %s=꺼짐' "$id"; else printf ' %s=%s' "$id" "${!mv}"; fi
  done
  echo
  printf '  기준값: R01=%s R02=%s R03=%s R04=%s R05=%s(연속 %s) R06 표본=%s 평균상한=%sms\n' \
    "$R01_THRESHOLD" "$R02_THRESHOLD" "$R03_THRESHOLD" "$R04_THRESHOLD" "$R05_THRESHOLD" "$R05_SEQ_THRESHOLD" \
    "$R06_SAMPLES" "$R06_MAX_MEAN_MS"
}

rr_rule_enabled() { local v="RULE_${1}_ENABLED"; [ "${!v:-?}" != false ]; }
rr_rule_mode() { local v="RULE_${1}_MODE"; printf '%s' "${!v:-?}"; }

# 이 케이스 태그로 찍힌 이벤트를 모아 CASE_EVENTS 파일(한 줄 = "룰 차원 조치 예상조치 IP detail")로 만든다
# 한 줄 = "룰 차원 조치 예상조치 IP 부태그 detail". 부태그는 UA 에서 태그 뒤에 붙인 -v1 같은 꼬리(없으면 -)
# 원문 레코드는 $RR_TMP/case_raw 에 남는다.
rr_subtag() { local rec="$1" t="$2" rest; rest="${rec#*"$t"}"; rest="${rest%%[\" ]*}"; printf '%s' "${rest:--}"; }
rr_collect_events() {
  local tag="$1" out="$RR_TMP/case_events" raw="$RR_TMP/case_raw" page=0 total got from="${2:-$RR_SINCE}"
  : > "$out"; : > "$raw"
  local pat; pat="$(printf '%s' "$tag" | sed 's/[.[\*^$()+?{|]/\\&/g')"
  if [ "$RR_ADMIN_OK" = 1 ]; then
    while :; do
      rr_admin GET "/events?from=$from&size=200&page=$page"
      [ "$RR_ADMIN_CODE" = 200 ] || { rr_warn "이벤트 조회 실패($RR_ADMIN_CODE)"; break; }
      sed 's/{"eventId":/\n{"eventId":/g' "$RR_TMP/admin.json" | grep -E -- "${pat}([\"-]| )" | while IFS= read -r rec; do
        printf '%s\n' "$rec" >> "$raw"
        printf '%s %s %s %s %s %s %s\n' \
          "$(printf '%s' "$rec" | grep -o '"ruleId":"R0[1-7]"' | cut -d'"' -f4)" \
          "$(printf '%s' "$rec" | grep -o '"dimension":"[A-Z]*"' | head -1 | cut -d'"' -f4)" \
          "$(printf '%s' "$rec" | grep -o '"action":"[A-Z_]*"' | head -1 | cut -d'"' -f4)" \
          "$(printf '%s' "$rec" | grep -o '"wouldBeAction":"[A-Z_]*"' | head -1 | cut -d'"' -f4)" \
          "$(printf '%s' "$rec" | grep -o '"clientIp":"[^"]*"' | head -1 | cut -d'"' -f4)" \
          "$(rr_subtag "$rec" "$tag")" \
          "$(printf '%s' "$rec" | grep -o '"detail":"[^"]*"' | head -1 | cut -d'"' -f4)"
      done >> "$out"
      total="$(grep -o '"total":[0-9]*' "$RR_TMP/admin.json" | cut -d: -f2)"
      got=$(( (page + 1) * 200 ))
      [ -n "$total" ] && [ "$got" -lt "$total" ] && [ "$page" -lt 9 ] || break
      page=$((page + 1))
    done
    RR_VERIFY_SRC=api
  elif [ -n "$APP_LOG_FILE" ] && [ -r "$APP_LOG_FILE" ]; then
    grep -E -- "${pat}(-[^,]*)?, method=" "$APP_LOG_FILE" 2>/dev/null | while IFS= read -r rec; do
      printf '%s\n' "$rec" >> "$raw"
      printf '%s %s %s %s %s %s %s\n' \
        "$(printf '%s' "$rec" | grep -o 'ruleId=R0[1-7]' | cut -d= -f2)" \
        "$(printf '%s' "$rec" | grep -o 'dimension=[A-Z]*' | head -1 | cut -d= -f2)" \
        "$(printf '%s' "$rec" | grep -o ' action=[A-Z_]*' | head -1 | cut -d= -f2)" \
        "$(printf '%s' "$rec" | grep -o 'wouldBeAction=[A-Z_]*' | head -1 | cut -d= -f2)" \
        "$(printf '%s' "$rec" | grep -o 'clientIp=[^,]*' | head -1 | cut -d= -f2)" \
        "$(rr_subtag "$rec" "$tag")" \
        "$(printf '%s' "$rec" | grep -o 'detail=[^,\]]*' | head -1 | cut -d= -f2)"
    done >> "$out"
    RR_VERIFY_SRC=log
  else
    RR_VERIFY_SRC=none
  fi
  CASE_EVENTS="$out"
}

# 수집한 이벤트에서 룰(·차원·부태그) 수
rr_ev_count() { local rule="$1" dim="${2:-}" sub="${3:-}"; awk -v r="$rule" -v d="$dim" -v s="$sub" '$1==r && (d=="" || $2==d) && (s=="" || $6==s)' "$CASE_EVENTS" | wc -l | tr -d ' '; }
rr_ev_has_detail() { awk -v x="$1" '$7==x' "$CASE_EVENTS" | grep -q .; }
rr_ev_summary() { awk '{print $1"/"$2}' "$CASE_EVENTS" | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}'; }

# ================================================================ 케이스 등록·실행
RR_CASE_IDS=(); RR_CASE_RULE=(); RR_CASE_TITLE=(); RR_CASE_EXPECT=(); RR_CASE_FN=(); RR_CASE_NEEDS=()

# rr_case ID 룰 "설명" 기대 함수 [필요조건]
#  기대: DETECT:R01[:DEVICE] | NONE:R01 | EVADE:R01 (알려진 한계 - 탐지 안 되는 것이 정상) | CUSTOM (함수가 CASE_VERDICT 지정)
#  필요조건: token | token2 | admin | enforce:R01 | r04 | enum | exempt (쉼표 가능)
rr_case() {
  RR_CASE_IDS+=("$1"); RR_CASE_RULE+=("$2"); RR_CASE_TITLE+=("$3"); RR_CASE_EXPECT+=("$4"); RR_CASE_FN+=("$5")
  RR_CASE_NEEDS+=("${6:-}")
}

rr_usage() {
  cat <<EOF
사용법: bash $(basename "$0") [-c 설정파일] [-y] [-l] [케이스ID...]
  -c FILE  설정 파일 (기본: scripts/rroundpay.env)
  -y       시작 확인을 묻지 않음
  -l       케이스 목록만 보기
  케이스ID 를 주면 그 케이스만 실행 (예: R01-01 R01-03)
중단: $RR_STOP_FILE 파일을 만들면 다음 요청 전에 멈춥니다.
EOF
}

rr_parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -c|--config) RR_CONFIG="${2:-}"; shift 2 ;;
      -y|--yes) RR_ASSUME_YES=1; shift ;;
      -l|--list) RR_LIST_ONLY=1; shift ;;
      -h|--help) rr_usage; exit 0 ;;
      -*) echo "알 수 없는 옵션: $1" >&2; rr_usage; exit 2 ;;
      *) RR_FILTER+=("$1"); shift ;;
    esac
  done
}

rr_needs_ok() { # 필요조건 확인. 안 되면 이유 출력하고 1
  local needs="$1" n
  IFS=',' read -r -a _ns <<< "$needs"
  for n in ${_ns[@]+"${_ns[@]}"}; do
    case "$n" in
      token) [ -n "$AUTH_TOKEN_A" ] || { echo "AUTH_TOKEN_A 없음"; return 1; } ;;
      token2) [ -n "$AUTH_TOKEN_A" ] && [ -n "$AUTH_TOKEN_B" ] || { echo "AUTH_TOKEN_A/B 필요"; return 1; } ;;
      admin) [ "$RR_ADMIN_OK" = 1 ] || { echo "운영 API 필요"; return 1; } ;;
      enum) [ -n "$ENUM_PATH_TEMPLATE" ] || { echo "ENUM_PATH_TEMPLATE 없음"; return 1; } ;;
      r04) [ -n "$R04_PATH" ] || { echo "R04_PATH 없음"; return 1; } ;;
      exempt) [ -n "$R07_EXEMPT_PATH" ] || { echo "R07_EXEMPT_PATH 없음"; return 1; } ;;
      enforce:*) [ "$(rr_rule_mode "${n#enforce:}")" = ENFORCE ] || { echo "${n#enforce:} 가 ENFORCE 아님($(rr_rule_mode "${n#enforce:}"))"; return 1; } ;;
    esac
  done
  return 0
}

RR_RESULTS=()
rr_init() {
  RR_SUITE="$1"; shift
  rr_parse_args "$@"
  if [ "$RR_LIST_ONLY" = 1 ]; then
    local i
    echo "[$RR_SUITE]"
    for i in "${!RR_CASE_IDS[@]}"; do printf '  %-8s %-4s %-14s %s\n' "${RR_CASE_IDS[$i]}" "${RR_CASE_RULE[$i]}" "${RR_CASE_EXPECT[$i]}" "${RR_CASE_TITLE[$i]}"; done
    exit 0
  fi
  rr_load_config
  rr_check_target
  command -v curl >/dev/null || rr_die "curl 이 필요합니다"
  local v maj rest min
  v="$(curl --version | head -1 | awk '{print $2}')"; maj="${v%%.*}"; rest="${v#*.}"; min="${rest%%.*}"
  if [ "$maj" -lt 7 ] || { [ "$maj" -eq 7 ] && [ "$min" -lt 84 ]; }; then rr_die "curl $v 은 너무 오래됐습니다(7.84 이상)"; fi
  [ -e "$RR_STOP_FILE" ] && rr_die "STOP 파일이 있습니다: $RR_STOP_FILE (지우고 다시 실행)"
  RR_RUN_ID="${RR_RUN_ID:-$(date +%m%d%H%M%S)}"
  RR_SINCE="$(rr_iso_utc $(( $(date +%s) - 300 )))"
  RR_LOG_DIR="$RR_ROOT/logs/$(date +%Y-%m-%d)/$RR_RUN_ID"
  mkdir -p "$RR_LOG_DIR"
  echo "== aegis POC [$RR_SUITE] 실행 $RR_RUN_ID ($(rr_kst) KST)"
  rr_info "대상 $TARGET_URL  /  식별 X-Pentest-Id: $PENTEST_ID  /  로그 $RR_LOG_DIR"
  rr_info "인증 토큰: A=$([ -n "$AUTH_TOKEN_A" ] && echo 있음 || echo 없음) B=$([ -n "$AUTH_TOKEN_B" ] && echo 있음 || echo 없음) (값은 출력하지 않음)"
  rr_load_rules
  if [ "$RR_ADMIN_OK" != 1 ]; then
    if [ -n "$APP_LOG_FILE" ] && [ -r "$APP_LOG_FILE" ]; then rr_info "탐지 확인: 앱 로그 $APP_LOG_FILE"
    else rr_warn "탐지 확인 수단이 없습니다(운영 API, 앱 로그). ENFORCE 룰만 응답 코드로 판정합니다"; fi
  else
    rr_info "탐지 확인: 운영 API $ADMIN_URL$ADMIN_BASE_PATH/events"
  fi
  rr_info "가드: 최대 ${MAX_RUNTIME_MIN}분, 최대 ${MAX_REQUESTS}건${WORK_HOURS:+, 시간대 $WORK_HOURS}${WORK_DAYS:+, 요일 $WORK_DAYS}, STOP=$RR_STOP_FILE"
  if [ "$RR_ASSUME_YES" != 1 ]; then
    if [ -t 0 ]; then
      printf '  계속할까요? [y/N] '; local a; read -r a
      case "$a" in y|Y|yes) ;; *) echo "취소"; exit 1 ;; esac
    else
      rr_die "대화형 터미널이 아닙니다. 확인 없이 돌리려면 -y 를 주세요"
    fi
  fi
  [ -f "$RR_LOG_DIR/results.tsv" ] || printf 'case\trule\texpect\tverdict\tsent\tcodes\tevents\tnote\n' > "$RR_LOG_DIR/results.tsv"
}

rr_selected() {
  local id="$1" f
  [ "${#RR_FILTER[@]}" -eq 0 ] && return 0
  for f in "${RR_FILTER[@]}"; do [ "$f" = "$id" ] && return 0; case "$id" in "$f"*) return 0 ;; esac; done
  return 1
}

rr_run() {
  local i
  for i in "${!RR_CASE_IDS[@]}"; do
    rr_selected "${RR_CASE_IDS[$i]}" || continue
    rr_run_case "$i"
  done
  rr_summary
}

rr_run_case() {
  local i=$1 why
  CUR_CASE="${RR_CASE_IDS[$i]}"
  local rule="${RR_CASE_RULE[$i]}" expect="${RR_CASE_EXPECT[$i]}" title="${RR_CASE_TITLE[$i]}"
  echo
  echo "-- $CUR_CASE  $title"
  echo "   기대: $(rr_expect_text "$expect")"
  if ! why="$(rr_needs_ok "${RR_CASE_NEEDS[$i]}")"; then
    echo "   건너뜀: $why"
    rr_record "$CUR_CASE" "$rule" "$expect" SKIP 0 "" "" "$why"
    return
  fi
  local erule="${expect#*:}"; erule="${erule%%:*}"
  case "$erule" in R0[1-7]) if ! rr_rule_enabled "$erule"; then
    echo "   건너뜀: $erule 꺼짐"; rr_record "$CUR_CASE" "$rule" "$expect" SKIP 0 "" "" "$erule 꺼짐"; return; fi ;; esac
  CUR_TAG="aegis-rr/$RR_RUN_ID-$CUR_CASE"
  rr_new_device "$CUR_CASE"; CUR_DEVICE="$REQ_DEVICE"
  CASE_SENT=0; CASE_HIST_ALL=''; CASE_BODY_CODES=''; CASE_VERDICT=''; CASE_NOTE=''; CASE_CUSTOM=''; CASE_NOTE_HINT=''
  CASE_NO_EVENTS=0      # 1 이면 이벤트를 찾지 않음(운영 API 접근 통제 시험 등)
  CASE_START_ISO="$(rr_iso_utc $(( $(date +%s) - 5 )))"
  rr_profile_default
  "${RR_CASE_FN[$i]}"
  if [ "$CASE_NO_EVENTS" = 1 ]; then
    RR_VERIFY_SRC='-'; CASE_EVENTS="$RR_TMP/case_events"; : > "$CASE_EVENTS"; : > "$RR_TMP/case_raw"
  else
    sleep "$EVENT_WAIT_SEC"
    rr_collect_events "$CUR_TAG"
  fi
  local hist events
  hist="$(printf '%s\n' $CASE_HIST_ALL | grep -v '^$' | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}')"
  events="$(rr_ev_summary)"
  if [ -n "$CASE_CUSTOM" ]; then "$CASE_CUSTOM"; elif [ -z "$CASE_VERDICT" ]; then rr_judge "$expect"; fi
  [ -z "$CASE_VERDICT" ] && CASE_VERDICT=INFO
  local bc; bc="$(rr_trim "$CASE_BODY_CODES")"
  echo "   보냄 $CASE_SENT 건, 응답 ${hist:-없음}${bc:+ (차단 본문 $bc)}"
  echo "   이벤트($RR_VERIFY_SRC): ${events:-없음}"
  echo "   판정: $CASE_VERDICT${CASE_NOTE:+ - $CASE_NOTE}"
  [ -n "$CASE_NOTE_HINT" ] && echo "   참고: $CASE_NOTE_HINT"
  rr_record "$CUR_CASE" "$rule" "$expect" "$CASE_VERDICT" "$CASE_SENT" "$hist" "$events" "$CASE_NOTE"
}

rr_expect_text() {
  case "$1" in
    DETECT:*) local r="${1#DETECT:}"; echo "탐지 (${r/:/ })" ;;
    NONE:*) echo "탐지 안 됨 (${1#NONE:} 오탐 없어야 함)" ;;
    EVADE:*) echo "알려진 한계 - ${1#EVADE:} 로는 못 잡는 패턴 (다른 룰·운영으로 보완)" ;;
    CUSTOM) echo "케이스별 판정" ;;
    *) echo "$1" ;;
  esac
}

# 기대값과 수집 결과로 판정
rr_judge() {
  local expect="$1" kind rule dim n blocked
  kind="${expect%%:*}"; rule="${expect#*:}"; dim=''
  case "$rule" in *:*) dim="${rule#*:}"; rule="${rule%%:*}" ;; esac
  n=$(rr_ev_count "$rule" "$dim")
  blocked=$(printf '%s\n' $CASE_HIST_ALL | grep -cE '^(429|403)$')
  case "$kind" in
    DETECT)
      if [ "$n" -gt 0 ]; then CASE_VERDICT=PASS
      elif [ "$RR_VERIFY_SRC" = none ]; then
        if [ "$(rr_rule_mode "$rule")" = ENFORCE ] && [ "$blocked" -gt 0 ]; then CASE_VERDICT=PASS; CASE_NOTE="응답 코드(429/403)로 판정"
        else CASE_VERDICT=UNVERIFIED; CASE_NOTE="탐지 확인 수단 없음"; fi
      else CASE_VERDICT=FAIL; CASE_NOTE="$rule${dim:+/$dim} 이벤트 없음"; fi ;;
    NONE)
      if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED
      elif [ "$n" -eq 0 ]; then CASE_VERDICT=PASS
      else CASE_VERDICT=FAIL; CASE_NOTE="오탐: $rule 이벤트 $n 건"; fi ;;
    EVADE)
      if [ "$RR_VERIFY_SRC" = none ]; then CASE_VERDICT=UNVERIFIED
      elif [ "$n" -eq 0 ]; then CASE_VERDICT=LIMIT; CASE_NOTE="우회됨(예상된 한계)"
      else CASE_VERDICT=PASS; CASE_NOTE="한계로 예상했지만 $rule 로 탐지됨"; fi ;;
    *) CASE_VERDICT=INFO ;;
  esac
}

rr_record() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$RR_LOG_DIR/results.tsv"; RR_RESULTS+=("$1|$4|$8"); }

rr_summary() {
  [ -n "${RR_LOG_DIR:-}" ] || return 0
  [ "${#RR_RESULTS[@]}" -gt 0 ] || return 0
  echo
  echo "== 결과 [$RR_SUITE] 실행 $RR_RUN_ID - 요청 $RR_REQ_TOTAL 건"
  local r id v note
  for r in "${RR_RESULTS[@]}"; do
    id="${r%%|*}"; r="${r#*|}"; v="${r%%|*}"; note="${r#*|}"
    printf '  %-8s %-10s %s\n' "$id" "$v" "$note"
  done
  echo "  PASS=정상 / FAIL=기대와 다름(확인 필요) / LIMIT=알려진 한계로 우회됨 / FINDING=취약 의심 / SKIP·UNVERIFIED=판정 못 함"
  echo "  결과 표: $RR_LOG_DIR/results.tsv  요청 기록: $RR_LOG_DIR/requests.log"
  RR_RESULTS=()
}

# ================================================================ 운영 도구(release-blocks, tune-rules) 공통 시작
# 케이스 없이 설정·대상 확인·운영 API 확인만 한다.
rr_tool_init() {
  RR_SUITE="$1"
  rr_load_config
  rr_check_target
  [ -n "$ADMIN_API_KEY" ] || rr_die "ADMIN_API_KEY 가 없습니다(rroundpay.env)"
  RR_RUN_ID="${RR_RUN_ID:-$(date +%m%d%H%M%S)}"
  RR_LOG_DIR="$RR_ROOT/logs/$(date +%Y-%m-%d)/tools"
  mkdir -p "$RR_LOG_DIR"
  CUR_CASE=TOOL; CUR_TAG="aegis-rr/$RR_RUN_ID-tool"
  echo "== aegis POC [$RR_SUITE] ($(rr_kst) KST) 운영 API $ADMIN_URL$ADMIN_BASE_PATH"
}
# 사용자 확인. -y 면 묻지 않음
rr_confirm() {
  [ "$RR_ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || rr_die "대화형 터미널이 아닙니다. 확인 없이 하려면 -y 를 주세요"
  printf '  %s [y/N] ' "$1"; local a; read -r a
  case "$a" in y|Y|yes) return 0 ;; esac
  return 1
}
# JSON 배열·페이지 응답을 레코드 한 줄씩으로(첫 키 기준). rr_split_records 첫키 파일
rr_split_records() { sed "s/{\"$1\":/\n{\"$1\":/g" "$2" | grep "^{\"$1\":"; }
rr_jget() { printf '%s' "$1" | grep -o "\"$2\":\(\"[^\"]*\"\|[^,}]*\)" | head -1 | sed "s/^\"$2\"://; s/^\"//; s/\"$//"; }
