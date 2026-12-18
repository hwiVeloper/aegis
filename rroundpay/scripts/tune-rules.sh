#!/usr/bin/env bash
# 시험을 위해 룰 설정을 바꾸고 원복하기(운영 API POST /rules/{id}, aegis 1.3.1 이상. PUT 과 같은 처리이며 GET/POST 만 통과하는 망에서도 됨). 변경은 감사 기록(RULE_HIST, ADMIN_AUDIT)에 남고 30초 안에 반영됩니다.
#   bash tune-rules.sh show                         현재 룰
#   bash tune-rules.sh save                         현재 룰을 logs/rules-backup-<시각>.json 에 저장
#   bash tune-rules.sh set R04 threshold=50         R04 기준값 50 (먼저 자동 저장)
#   bash tune-rules.sh set R01 mode=MONITOR          모드 바꾸기(MONITOR|ENFORCE)
#   bash tune-rules.sh set R06 enabled=false         끄기
#   bash tune-rules.sh set R02 threshold=100 window=60
#   bash tune-rules.sh restore [파일]                저장본으로 되돌리기(파일 없으면 가장 최근 저장본)
# 옵션: -c 설정파일, -y 묻지 않음
# 주의: 테스트 환경에서만. 시험이 끝나면 반드시 restore 하세요. 운영 기준값 결정은 담당자 승인 사항입니다.
. "$(dirname "$0")/lib.sh"

ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    -c) RR_CONFIG="$2"; shift 2 ;;
    -y) RR_ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
[ "${#ARGS[@]}" -gt 0 ] || { sed -n '2,11p' "$0"; exit 2; }
rr_tool_init "룰 조정"
BACKUP_DIR="$RR_ROOT/logs"

fetch() { rr_admin GET /rules; [ "$RR_ADMIN_CODE" = 200 ] || rr_die "룰 조회 실패($RR_ADMIN_CODE): $(head -c 200 "$RR_TMP/admin.json")"; }
show() {
  printf '  %-4s %-6s %-8s %-8s %-6s\n' 룰 켜짐 모드 기준값 창초
  while IFS= read -r rec; do
    printf '  %-4s %-6s %-8s %-8s %-6s\n' "$(rr_jget "$rec" id)" "$(rr_jget "$rec" enabled)" "$(rr_jget "$rec" mode)" \
      "$(rr_jget "$rec" threshold)" "$(rr_jget "$rec" windowSeconds)"
  done < <(rr_split_records id "${1:-$RR_TMP/admin.json}")
}
save() {
  fetch
  local f; f="$BACKUP_DIR/rules-backup-$(date +%Y%m%d-%H%M%S).json"
  mkdir -p "$BACKUP_DIR"; cp "$RR_TMP/admin.json" "$f"
  echo "  저장: $f"
}
put_rule() { # put_rule 룰 JSON본문
  rr_admin POST "/rules/$1" "$2"
  echo "  $1 → $RR_ADMIN_CODE"
  [ "$RR_ADMIN_CODE" = 200 ] || echo "    $(head -c 300 "$RR_TMP/admin.json")"
  printf '%s\t%s\t%s\t%s\n' "$(rr_kst)" "POST $1" "$2" "$RR_ADMIN_CODE" >> "$RR_LOG_DIR/tools.log"
}

cmd="${ARGS[0]}"
case "$cmd" in
  show) fetch; show ;;
  save) save ;;
  set)
    [ "${#ARGS[@]}" -ge 3 ] || rr_die "사용법: set R04 threshold=50 [window=60] [mode=MONITOR] [enabled=false]"
    rule="${ARGS[1]}"
    case "$rule" in R0[1-7]) ;; *) rr_die "룰 ID 는 R01~R07: $rule" ;; esac
    body=""
    for kv in "${ARGS[@]:2}"; do
      k="${kv%%=*}"; v="${kv#*=}"
      case "$k" in
        threshold|window|windowSeconds) case "$v" in ''|*[!0-9]*) rr_die "$k 는 숫자: $v" ;; esac
          [ "$k" = threshold ] && body="$body,\"threshold\":$v" || body="$body,\"windowSeconds\":$v" ;;
        mode) case "$v" in MONITOR|ENFORCE) body="$body,\"mode\":\"$v\"" ;; *) rr_die "mode 는 MONITOR|ENFORCE" ;; esac ;;
        enabled) case "$v" in true|false) body="$body,\"enabled\":$v" ;; *) rr_die "enabled 는 true|false" ;; esac ;;
        *) rr_die "모르는 항목: $k (threshold, window, mode, enabled)" ;;
      esac
    done
    body="{${body#,},\"reason\":\"aegis POC 시험용 조정\"}"
    fetch; echo "  현재:"; show
    echo "  변경: $rule $body"
    rr_confirm "바꿀까요? (먼저 현재 룰을 저장합니다)" || { echo "  취소"; exit 1; }
    save
    put_rule "$rule" "$body"
    echo "  30초 안에 모든 서버에 반영됩니다. 시험 뒤: bash $(basename "$0") restore" ;;
  restore)
    f="${ARGS[1]:-}"
    [ -n "$f" ] || f="$(ls -1t "$BACKUP_DIR"/rules-backup-*.json 2>/dev/null | head -1)"
    [ -n "$f" ] && [ -f "$f" ] || rr_die "저장본이 없습니다"
    echo "  저장본: $f"; show "$f"
    fetch; echo "  현재:"; show
    rr_confirm "저장본으로 되돌릴까요? (다른 룰만 바뀐 경우에도 7개 모두 다시 저장)" || { echo "  취소"; exit 1; }
    while IFS= read -r rec; do
      id="$(rr_jget "$rec" id)"
      put_rule "$id" "{\"enabled\":$(rr_jget "$rec" enabled),\"mode\":\"$(rr_jget "$rec" mode)\",\"threshold\":$(rr_jget "$rec" threshold),\"windowSeconds\":$(rr_jget "$rec" windowSeconds),\"reason\":\"aegis POC 시험 후 원복\"}"
    done < <(rr_split_records id "$f")
    echo "  30초 안에 모든 서버에 반영됩니다." ;;
  *) rr_die "모르는 명령: $cmd (show|save|set|restore)" ;;
esac
