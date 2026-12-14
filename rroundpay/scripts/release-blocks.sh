#!/usr/bin/env bash
# POC 로 생긴 차단 풀기. 최근 N분 안에 시작된 활성 차단을 보여 주고, 확인 뒤 해제합니다(사유는 감사 기록에 남음).
#   bash release-blocks.sh            최근 180분 차단 목록 → 확인 → 해제
#   bash release-blocks.sh -m 30      최근 30분
#   bash release-blocks.sh -l         목록만
#   bash release-blocks.sh -y         묻지 않고 해제
# 차단 대상은 해시로만 보이므로 POC 차단인지 시각·룰로 판단하세요. 같은 환경을 다른 사람도 쓰면 남의 차단을 풀지 않게 주의.
. "$(dirname "$0")/lib.sh"

SINCE_MIN=180; LIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    -c) RR_CONFIG="$2"; shift 2 ;;
    -m) SINCE_MIN="$2"; shift 2 ;;
    -l) LIST=1; shift ;;
    -y) RR_ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "알 수 없는 인자: $1" >&2; exit 2 ;;
  esac
done
rr_tool_init "차단 해제"
since="$(rr_iso_utc $(( $(date +%s) - SINCE_MIN * 60 )))"

rr_admin GET "/blocks?activeOnly=true&size=200"
[ "$RR_ADMIN_CODE" = 200 ] || rr_die "차단 조회 실패($RR_ADMIN_CODE): $(head -c 200 "$RR_TMP/admin.json")"
ids=()
printf '  %-8s %-7s %-11s %-5s %-22s %-22s %s\n' ID 차원 단계 룰 시작 만료 생성자
while IFS= read -r rec; do
  st="$(rr_jget "$rec" startedAt)"
  [[ "$st" < "$since" ]] && continue
  id="$(rr_jget "$rec" blockId)"
  printf '  %-8s %-7s %-11s %-5s %-22s %-22s %s\n' "$id" "$(rr_jget "$rec" dimension)" "$(rr_jget "$rec" blockType)" \
    "$(rr_jget "$rec" causeRule)" "${st:0:19}" "$(rr_jget "$rec" expiresAt | cut -c1-19)" "$(rr_jget "$rec" createdBy)"
  ids+=("$id")
done < <(rr_split_records blockId "$RR_TMP/admin.json")

if [ "${#ids[@]}" -eq 0 ]; then echo "  최근 ${SINCE_MIN}분 안에 시작된 활성 차단이 없습니다"; exit 0; fi
[ "$LIST" = 1 ] && exit 0
rr_confirm "위 ${#ids[@]} 건을 해제할까요?" || { echo "  취소"; exit 1; }
for id in "${ids[@]}"; do
  rr_admin POST "/blocks/$id/release" '{"reason":"aegis POC 시험 후 정리"}'
  echo "  $id → $RR_ADMIN_CODE"
  printf '%s\t%s\t%s\n' "$(rr_kst)" "release $id" "$RR_ADMIN_CODE" >> "$RR_LOG_DIR/tools.log"
done
echo "  해제는 각 서버에 30초 안에 반영됩니다."
