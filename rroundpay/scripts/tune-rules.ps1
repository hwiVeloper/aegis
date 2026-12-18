# 시험을 위해 룰 설정을 바꾸고 원복하기(운영 API POST /rules/{id}, aegis 1.3.1 이상. PUT 과 같은 처리이며 GET/POST 만 통과하는 망에서도 됨) - tune-rules.sh 의 PowerShell 판. 변경은 감사 기록(RULE_HIST, ADMIN_AUDIT)에 남고 30초 안에 반영됩니다.
#   .\tune-rules.ps1 show                         현재 룰
#   .\tune-rules.ps1 save                         현재 룰을 logs\rules-backup-<시각>.json 에 저장
#   .\tune-rules.ps1 set R04 threshold=50         R04 기준값 50 (먼저 자동 저장)
#   .\tune-rules.ps1 set R01 mode=MONITOR         모드 바꾸기(MONITOR|ENFORCE)
#   .\tune-rules.ps1 set R06 enabled=false        끄기
#   .\tune-rules.ps1 set R02 threshold=100 window=60
#   .\tune-rules.ps1 restore [파일]               저장본으로 되돌리기(파일 없으면 가장 최근 저장본). tune-rules.sh 저장본도 됨
# 옵션: -c 설정파일, -y 묻지 않음
# 주의: 테스트 환경에서만. 시험이 끝나면 반드시 restore 하세요. 운영 기준값 결정은 담당자 승인 사항입니다.
. (Join-Path $PSScriptRoot 'lib.ps1')

function show_help { Get-Content -LiteralPath $PSCommandPath -Encoding UTF8 | Select-Object -Skip 1 -First 10 | ForEach-Object { Write-Host $_ } }
$Argv = @()
for ($i = 0; $i -lt $args.Count; $i++) {
  switch -Regex ("$($args[$i])") {
    '^(-c|-Config)$' { $i++; $G.Config = "$($args[$i])"; break }
    '^(-y|-Yes)$' { $G.AssumeYes = $true; break }
    '^(-h|-Help|--help)$' { show_help; exit 0 }
    default { $Argv += "$($args[$i])" }
  }
}
if ($Argv.Count -eq 0) { show_help; exit 2 }
$BackupDir = Join-Path $RR_ROOT 'logs'

function fetch_rules {
  rr_admin 'GET' '/rules'
  if ($G.AdminCode -ne '200') { $t = rr_admin_text; if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }; rr_die "룰 조회 실패($($G.AdminCode)): $t" }
}
function rules_from([string]$file) { $t = rr_read_text $file; if ($t -eq '') { return @() }; return @($t | ConvertFrom-Json) }
function bool_text($v) { return "$v".ToLowerInvariant() }
function show_rules([string]$file = '') {
  if ($file -eq '') { $file = "$($G.Tmp)/admin.json" }
  $fmt = '  {0,-4} {1,-6} {2,-8} {3,-8} {4,-6}'
  Write-Host ($fmt -f '룰', '켜짐', '모드', '기준값', '창초')
  foreach ($r in (rules_from $file)) { Write-Host ($fmt -f $r.id, (bool_text $r.enabled), $r.mode, $r.threshold, $r.windowSeconds) }
}
function save_rules {
  fetch_rules
  $null = New-Item -ItemType Directory -Path $BackupDir -Force
  $f = Join-Path $BackupDir ('rules-backup-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '.json')
  Copy-Item -LiteralPath "$($G.Tmp)/admin.json" -Destination $f
  Write-Host "  저장: $f"
}
function put_rule([string]$id, [string]$body) {
  rr_admin 'POST' "/rules/$id" $body
  Write-Host "  $id → $($G.AdminCode)"
  if ($G.AdminCode -ne '200') { $t = rr_admin_text; if ($t.Length -gt 300) { $t = $t.Substring(0, 300) }; Write-Host "    $t" }
  rr_append (Join-Path $G.LogDir 'tools.log') "$(rr_kst)`tPOST $id`t$body`t$($G.AdminCode)`n"
}

try {
  rr_tool_init '룰 조정'
  switch ($Argv[0]) {
    'show' { fetch_rules; show_rules }
    'save' { save_rules }
    'set' {
      if ($Argv.Count -lt 3) { rr_die '사용법: set R04 threshold=50 [window=60] [mode=MONITOR] [enabled=false]' }
      $rule = $Argv[1]
      if ($rule -notmatch '^R0[1-7]$') { rr_die "룰 ID 는 R01~R07: $rule" }
      $parts = @()
      foreach ($kv in $Argv[2..($Argv.Count - 1)]) {
        $eq = $kv.IndexOf('='); if ($eq -lt 0) { rr_die "항목=값 형식이어야 합니다: $kv" }
        $k = $kv.Substring(0, $eq); $v = $kv.Substring($eq + 1)
        switch -Regex ($k) {
          '^(threshold|window|windowSeconds)$' {
            if ($v -notmatch '^\d+$') { rr_die "$k 는 숫자: $v" }
            if ($k -eq 'threshold') { $parts += """threshold"":$v" } else { $parts += """windowSeconds"":$v" }
            break
          }
          '^mode$' { if ($v -cnotmatch '^(MONITOR|ENFORCE)$') { rr_die 'mode 는 MONITOR|ENFORCE' }; $parts += """mode"":""$v"""; break }
          '^enabled$' { if ($v -cnotmatch '^(true|false)$') { rr_die 'enabled 는 true|false' }; $parts += """enabled"":$v"; break }
          default { rr_die "모르는 항목: $k (threshold, window, mode, enabled)" }
        }
      }
      $body = '{' + ($parts -join ',') + ',"reason":"aegis POC 시험용 조정"}'
      fetch_rules; Write-Host '  현재:'; show_rules
      Write-Host "  변경: $rule $body"
      if (-not (rr_confirm '바꿀까요? (먼저 현재 룰을 저장합니다)')) { Write-Host '  취소'; exit 1 }
      save_rules
      put_rule $rule $body
      Write-Host '  30초 안에 모든 서버에 반영됩니다. 시험 뒤: .\tune-rules.ps1 restore'
    }
    'restore' {
      $f = ''; if ($Argv.Count -gt 1) { $f = $Argv[1] }
      if ($f -eq '') {
        $last = Get-ChildItem -LiteralPath $BackupDir -Filter 'rules-backup-*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($last) { $f = $last.FullName }
      }
      if ($f -eq '' -or -not (Test-Path -LiteralPath $f -PathType Leaf)) { rr_die '저장본이 없습니다' }
      Write-Host "  저장본: $f"; show_rules $f
      fetch_rules; Write-Host '  현재:'; show_rules
      if (-not (rr_confirm '저장본으로 되돌릴까요? (다른 룰만 바뀐 경우에도 7개 모두 다시 저장)')) { Write-Host '  취소'; exit 1 }
      foreach ($r in (rules_from $f)) {
        put_rule "$($r.id)" ('{"enabled":' + (bool_text $r.enabled) + ',"mode":"' + $r.mode + '","threshold":' + $r.threshold + `
          ',"windowSeconds":' + $r.windowSeconds + ',"reason":"aegis POC 시험 후 원복"}')
      }
      Write-Host '  30초 안에 모든 서버에 반영됩니다.'
    }
    default { rr_die "모르는 명령: $($Argv[0]) (show|save|set|restore)" }
  }
} finally { rr_cleanup_tmp }
exit 0
