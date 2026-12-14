# R05 식별자 열거 (기본 10분에 서로 다른 ID 100개 초과, 또는 ±1 연속 증감 20회 이상) - r05-enum.sh 의 PowerShell 판
# ENUM_PATH_TEMPLATE(예: /x/{id})의 {id} 를 바꿔 가며 보냅니다. 존재하지 않는 큰 ID(ENUM_START)부터 시작해
# 실제 데이터 조회를 피합니다. 연속 증감 판정은 도착 순서가 중요하므로 연속 패턴은 한 건씩 순서대로 보냅니다.
# 서로 다른 ID 수는 Redis HyperLogLog 로 세므로 근사값입니다(오차 약 1%). 그래서 기준값보다 20개 더 보냅니다.
# 10분 고정 창 경계에 걸리면 수가 나뉘므로, 개수 케이스는 창에 시간이 충분할 때 시작합니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

# 초당 묶음 크기: R01 에 걸리지 않게 기준값의 절반 이하
function per_sec { $p = rr_div $C.R01_THRESHOLD 2; if ($p -lt 1) { $p = 1 }; if ($p -gt 5) { $p = 5 }; return $p }

$asc     = { param($i) rr_enum_path ($C.ENUM_START + $i) }
$desc    = { param($i) rr_enum_path ($C.ENUM_START + 500 - $i) }
$stride2 = { param($i) rr_enum_path ($C.ENUM_START + 2 * $i) }
$rnd     = { param($i) rr_enum_path ($C.ENUM_START + 1000 + ($G.Rng.Next(32768) * 7) % 30000 + $i * 31) }
$inter   = { param($i) if ($i % 2 -eq 0) { rr_enum_path ($C.ENUM_START + (rr_div $i 2)) } else { rr_enum_path ($C.ENUM_START + 7000 + (rr_div $i 2)) } }
$same    = { param($i) rr_enum_path $C.ENUM_START }

# 순서대로 한 건씩(평균 500ms, ±60% 지터 - 간격이 들쭉날쭉해 R06 을 건드리지 않음)
function serial_send([long]$n, $spec) { rr_paced $n 500 60 $spec }
# 개수 케이스: 10분 창 안에서 끝나도록 정렬 후 초당 묶음 전송
function many($spec) {
  $n = $C.R05_THRESHOLD + 20; $ps = per_sec
  $w = 600; if ($Rules['R05'].Window -match '^\d+$') { $w = [long]$Rules['R05'].Window }
  rr_align_window $w ((rr_div $n $ps) + 5)
  rr_spread $n $ps $spec
}

function c01 { serial_send ($C.R05_SEQ_THRESHOLD + 2) $asc }
function c02 { serial_send ($C.R05_SEQ_THRESHOLD + 2) $desc }
function c03 { serial_send ($C.R05_SEQ_THRESHOLD + 5) $stride2 }
function c04 { many $stride2 }
function c05 { many $rnd }
function c06 { serial_send (2 * ($C.R05_SEQ_THRESHOLD + 2)) $inter }
function c07 { many $same }
# 5건마다 디바이스 교체
$dev5 = { param($i) if ($i % 5 -eq 0) { rr_new_device "$($Case.Id)-$i" } }
function c08 { $Req.VaryFn = $dev5; serial_send ($C.R05_SEQ_THRESHOLD + 10) $asc }
# 같은 토큰으로 5건마다 디바이스를 바꾸며 순차 열거 - USER 로 잡혀야 함
function c09 { $Req.Token = 'A'; $Req.VaryFn = $dev5; serial_send ($C.R05_SEQ_THRESHOLD + 10) $asc }

rr_case 'R05-01' 'R05' 'ID 1씩 증가 순차 열거' 'DETECT:R05:DEVICE' 'c01' 'enum'
rr_case 'R05-02' 'R05' 'ID 1씩 감소 순차 열거' 'DETECT:R05:DEVICE' 'c02' 'enum'
rr_case 'R05-03' 'R05' '2씩 건너뛰며 열거(연속 판정 회피, 개수는 기준 이하)' 'EVADE:R05' 'c03' 'enum'
rr_case 'R05-04' 'R05' '2씩 건너뛰며 기준값+20 개 열거(서로 다른 ID 수로 잡혀야 함)' 'DETECT:R05:DEVICE' 'c04' 'enum'
rr_case 'R05-05' 'R05' '무작위 ID 기준값+20 개' 'DETECT:R05:DEVICE' 'c05' 'enum'
rr_case 'R05-06' 'R05' '두 구간을 번갈아 열거(연속 판정 회피)' 'EVADE:R05' 'c06' 'enum'
rr_case 'R05-07' 'R05' '같은 ID 반복 조회(열거 아님)' 'NONE:R05' 'c07' 'enum'
rr_case 'R05-08' 'R05' '5건마다 디바이스를 바꾸며 순차 열거(인증 없음)' 'EVADE:R05' 'c08' 'enum'
rr_case 'R05-09' 'R05' '같은 토큰 + 디바이스 교체 순차 열거' 'DETECT:R05:USER' 'c09' 'enum,token'

rr_main 'R05 식별자 열거' $args $MyInvocation.MyCommand.Name
