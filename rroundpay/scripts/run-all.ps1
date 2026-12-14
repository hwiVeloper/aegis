# 모든 시험을 차례로 돌리고 결과를 한 표로 모읍니다 - run-all.sh 의 PowerShell 판. 로그는 rroundpay\logs\<날짜>\<실행ID>\ 한 곳에 쌓입니다.
#   .\run-all.ps1 -y                  기본 묶음(MONITOR 권장): R01 R07 R05 R06 우회 증적 운영API R02 R03 R04
#   .\run-all.ps1 -y --quick          오래 걸리는 R02·R03·R04 빼기(약 10분)
#   .\run-all.ps1 -y --skip-r04       R04 빼기(R04 를 먼저 따로 돌린 날)
#   .\run-all.ps1 -y --escalation     마지막에 escalation.ps1(ENFORCE, 계정 A 임시 차단)까지
#   .\run-all.ps1 -c 다른설정.env -y
# 중간에 멈추려면 rroundpay\STOP 파일을 만드세요.
$Dir = $PSScriptRoot
$PassArgs = @(); $Quick = $false; $Esc = $false; $SkipR04 = $false
for ($i = 0; $i -lt $args.Count; $i++) {
  switch -Regex ("$($args[$i])") {
    '^(--quick|-Quick)$' { $Quick = $true; break }
    '^(--skip-r04|-SkipR04)$' { $SkipR04 = $true; break }
    '^(--escalation|-Escalation)$' { $Esc = $true; break }
    '^(-c|-Config)$' { $i++; $PassArgs += '-c'; $PassArgs += (Resolve-Path -LiteralPath "$($args[$i])").Path; break }
    '^(-y|-Yes)$' { $PassArgs += '-y'; break }
    '^(-h|-Help|--help)$' { Get-Content -LiteralPath $PSCommandPath -Encoding UTF8 | Select-Object -Skip 1 -First 6 | ForEach-Object { Write-Host $_ }; exit 0 }
    default { Write-Host "알 수 없는 인자: $($args[$i])"; exit 2 }
  }
}
$SetRunId = -not $env:RR_RUN_ID
if ($SetRunId) { $env:RR_RUN_ID = (Get-Date).ToString('MMddHHmmss') }
$RunId = $env:RR_RUN_ID
# R01 을 R07 보다 먼저: 둘 다 디바이스 헤더 없는 요청을 보내는데(R01-08, R07-14) IP 기준 R07 은 60초에 1건만 남음
$Suites = @('r01-burst.ps1', 'r07-client.ps1', 'r05-enum.ps1', 'r06-timing.ps1', 'evasion.ps1', 'logsafety.ps1', 'admin-api.ps1')
if (-not $Quick) { $Suites += @('r02-sustained.ps1', 'r03-ip.ps1') }
if (-not $Quick -and -not $SkipR04) { $Suites += 'r04-volume.ps1' }
if ($Esc) { $Suites += 'escalation.ps1' }

try {
  $first = $true
  foreach ($s in $Suites) {
    $a = @($PassArgs)
    # 처음 한 번만 묻고 이후는 -y
    if (-not $first -and $a -notcontains '-y') { $a += '-y' }
    $global:LASTEXITCODE = 0
    & (Join-Path $Dir $s) @a
    $rc = $LASTEXITCODE
    $first = $false
    if ($rc -eq 3) { Write-Host "[중단] $s 가 가드로 멈춰 나머지를 돌리지 않습니다"; break }
    if ($rc -ne 0) { Write-Host "[중단] $s 종료 코드 $rc"; break }
  }

  $t = Join-Path (Split-Path -Parent $Dir) ("logs\" + (Get-Date).ToString('yyyy-MM-dd') + "\$RunId\results.tsv")
  if (-not (Test-Path -LiteralPath $t)) { exit 0 }
  $rows = @([IO.File]::ReadAllLines($t, (New-Object System.Text.UTF8Encoding($false))) | Select-Object -Skip 1 | Where-Object { $_ -ne '' } |
    ForEach-Object { $f = $_.Split("`t"); [pscustomobject]@{ Case = $f[0]; Verdict = $f[3]; Note = $f[7] } })
  Write-Host ''
  Write-Host "== 전체 결과 (실행 $RunId)"
  foreach ($grp in ($rows | Group-Object Verdict | Sort-Object Name)) { Write-Host ('  {0,-11} {1}' -f $grp.Name, $grp.Count) }
  Write-Host '  -- 확인이 필요한 것(FINDING, FAIL, UNVERIFIED)'
  foreach ($r in ($rows | Where-Object { $_.Verdict -in 'FINDING', 'FAIL', 'UNVERIFIED' })) { Write-Host ('  {0,-8} {1,-10} {2}' -f $r.Case, $r.Verdict, $r.Note) }
  Write-Host '  -- 알려진 한계로 우회된 것(LIMIT)'
  foreach ($r in ($rows | Where-Object { $_.Verdict -eq 'LIMIT' })) { Write-Host ('  {0,-8} {1}' -f $r.Case, $r.Note) }
  Write-Host "  결과 표: $t"
} finally { if ($SetRunId) { Remove-Item Env:\RR_RUN_ID -ErrorAction SilentlyContinue } }
exit 0
