#!/usr/bin/env bash
# 모든 시험을 차례로 돌리고 결과를 한 표로 모읍니다. 로그는 rroundpay/logs/<날짜>/<실행ID>/ 한 곳에 쌓입니다.
#   bash run-all.sh -y                  기본 묶음(MONITOR 권장): R01 R07 R05 R06 우회 증적 운영API R02 R03 R04
#   bash run-all.sh -y --quick          오래 걸리는 R02·R03·R04 빼기(약 10분)
#   bash run-all.sh -y --skip-r04       R04 빼기(R04 를 먼저 따로 돌린 날)
#   bash run-all.sh -y --escalation     마지막에 escalation.sh(ENFORCE, 계정 A 임시 차단)까지
#   bash run-all.sh -c 다른설정.env -y
# 중간에 멈추려면 rroundpay/STOP 파일을 만드세요.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
PASS_ARGS=(); QUICK=0; ESC=0; SKIP_R04=0
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1; shift ;;
    --skip-r04) SKIP_R04=1; shift ;;
    --escalation) ESC=1; shift ;;
    -c) PASS_ARGS+=("$1" "$2"); shift 2 ;;
    -y) PASS_ARGS+=("$1"); shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "알 수 없는 인자: $1" >&2; exit 2 ;;
  esac
done
export RR_RUN_ID="${RR_RUN_ID:-$(date +%m%d%H%M%S)}"
# R01 을 R07 보다 먼저: 둘 다 디바이스 헤더 없는 요청을 보내는데(R01-08, R07-14) IP 기준 R07 은 60초에 1건만 남음
SUITES=(r01-burst.sh r07-client.sh r05-enum.sh r06-timing.sh evasion.sh logsafety.sh admin-api.sh)
[ "$QUICK" = 1 ] || SUITES+=(r02-sustained.sh r03-ip.sh)
[ "$QUICK" = 1 ] || [ "$SKIP_R04" = 1 ] || SUITES+=(r04-volume.sh)
[ "$ESC" = 1 ] && SUITES+=(escalation.sh)

first=1
for s in "${SUITES[@]}"; do
  args=("${PASS_ARGS[@]+"${PASS_ARGS[@]}"}")
  # 처음 한 번만 묻고 이후는 -y
  if [ "$first" = 0 ]; then case " ${args[*]-} " in *" -y "*) ;; *) args+=(-y) ;; esac; fi
  bash "$DIR/$s" ${args[@]+"${args[@]}"}
  rc=$?
  first=0
  if [ "$rc" = 3 ]; then echo "[중단] $s 가 가드로 멈춰 나머지를 돌리지 않습니다"; break; fi
  if [ "$rc" != 0 ]; then echo "[중단] $s 종료 코드 $rc"; break; fi
done

LOGDIR="$(cd "$DIR/.." && pwd)/logs/$(date +%Y-%m-%d)/$RR_RUN_ID"
T="$LOGDIR/results.tsv"
[ -f "$T" ] || exit 0
echo
echo "== 전체 결과 (실행 $RR_RUN_ID)"
awk -F'\t' 'NR>1 {c[$4]++} END {for (k in c) printf "  %-11s %d\n", k, c[k]}' "$T" | sort
echo "  -- 확인이 필요한 것(FINDING, FAIL, UNVERIFIED)"
awk -F'\t' 'NR>1 && ($4=="FINDING" || $4=="FAIL" || $4=="UNVERIFIED") {printf "  %-8s %-10s %s\n", $1, $4, $8}' "$T"
echo "  -- 알려진 한계로 우회된 것(LIMIT)"
awk -F'\t' 'NR>1 && $4=="LIMIT" {printf "  %-8s %s\n", $1, $8}' "$T"
echo "  결과 표: $T"
