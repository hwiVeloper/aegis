# POC 로 생긴 차단 풀기 - release-blocks.sh 의 PowerShell 판.
# 최근 N분 안에 시작된 활성 차단을 보여 주고, 확인 뒤 해제합니다(사유는 감사 기록에 남음).
#   .\release-blocks.ps1            최근 180분 차단 목록 → 확인 → 해제
#   .\release-blocks.ps1 -m 30      최근 30분
#   .\release-blocks.ps1 -l         목록만
#   .\release-blocks.ps1 -y         묻지 않고 해제
# 차단 대상은 해시로만 보이므로 POC 차단인지 시각·룰로 판단하세요. 같은 환경을 다른 사람도 쓰면 남의 차단을 풀지 않게 주의.
. (Join-Path $PSScriptRoot 'lib.ps1')

$SinceMin = 180; $ListOnly = $false
for ($i = 0; $i -lt $args.Count; $i++) {
  switch -Regex ("$($args[$i])") {
    '^(-c|-Config)$' { $i++; $G.Config = "$($args[$i])"; break }
    '^(-m|-Minutes)$' { $i++; $SinceMin = [int]"$($args[$i])"; break }
    '^(-l|-List)$' { $ListOnly = $true; break }
    '^(-y|-Yes)$' { $G.AssumeYes = $true; break }
    '^(-h|-Help|--help)$' { Get-Content -LiteralPath $PSCommandPath -Encoding UTF8 | Select-Object -Skip 1 -First 6 | ForEach-Object { Write-Host $_ }; exit 0 }
    default { Write-Host "알 수 없는 인자: $($args[$i])"; exit 2 }
  }
}

try {
  rr_tool_init '차단 해제'
  $since = rr_iso_utc ((rr_epoch) - $SinceMin * 60)
  rr_admin 'GET' '/blocks?activeOnly=true&size=200'
  if ($G.AdminCode -ne '200') { $t = rr_admin_text; if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }; rr_die "차단 조회 실패($($G.AdminCode)): $t" }
  $ids = @()
  $fmt = '  {0,-8} {1,-7} {2,-11} {3,-5} {4,-20} {5,-20} {6}'
  Write-Host ($fmt -f 'ID', '차원', '단계', '룰', '시작', '만료', '생성자')
  foreach ($b in @((rr_admin_json).items)) {
    if ($null -eq $b) { continue }
    $st = rr_ts $b.startedAt
    if ([string]::CompareOrdinal($st, $since) -lt 0) { continue }
    $ex = rr_ts $b.expiresAt
    $st19 = $st; if ($st19.Length -gt 19) { $st19 = $st19.Substring(0, 19) }
    $ex19 = $ex; if ($ex19.Length -gt 19) { $ex19 = $ex19.Substring(0, 19) }
    Write-Host ($fmt -f $b.blockId, $b.dimension, $b.blockType, $b.causeRule, $st19, $ex19, $b.createdBy)
    $ids += "$($b.blockId)"
  }
  if ($ids.Count -eq 0) { Write-Host "  최근 ${SinceMin}분 안에 시작된 활성 차단이 없습니다"; exit 0 }
  if ($ListOnly) { exit 0 }
  if (-not (rr_confirm "위 $($ids.Count) 건을 해제할까요?")) { Write-Host '  취소'; exit 1 }
  foreach ($id in $ids) {
    rr_admin 'POST' "/blocks/$id/release" '{"reason":"aegis POC 시험 후 정리"}'
    Write-Host "  $id → $($G.AdminCode)"
    rr_append (Join-Path $G.LogDir 'tools.log') "$(rr_kst)`trelease $id`t$($G.AdminCode)`n"
  }
  Write-Host '  해제는 각 서버에 30초 안에 반영됩니다.'
} finally { rr_cleanup_tmp }
exit 0
