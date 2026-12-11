# aegis POC 공격 점검 도구

aegis 를 붙인 서비스에 룰별 공격 패턴을 보내 탐지되는지 확인합니다. 증적 DB 없이(DB 자동 설정 제외), 모든 룰을 MONITOR 로 둔 POC 에 맞춰 만들었고, ENFORCE 일 때의 기대 결과도 함께 보여 줍니다.

| 파일 | 용도 |
|---|---|
| `aegis-poc.sh` | Linux, Mac, Git Bash. bash 와 curl 7.84 이상 |
| `aegis-poc.ps1` | Windows PowerShell 5.1 이상. Windows 기본 `curl.exe` 를 씁니다 |
| `aegis-poc.bat` | `aegis-poc.ps1` 을 실행만 합니다(실행 정책 우회 포함) |
| `poc.env.example` | 설정 예시. `poc.env` 로 복사해 고칩니다(`poc.env` 는 커밋되지 않음) |

기존 `demo-app/scripts/attack.*` 는 데모 앱용 짧은 시연(R01, R05, R07)이고, 이 도구는 대상 서비스를 설정 파일로 바꿔 가며 모든 룰을 점검합니다.

## 1. 대상 서비스 준비 (DB 없는 POC)

```yaml
spring:
  autoconfigure:
    exclude: kr.co.hectofinancial.common.detection.config.DetectionJdbcAutoConfiguration
aegis:
  force-monitor: true          # 룰 모드와 상관없이 기록만(차단·제한 없음). 룰을 지정하지 않으면 기본도 MONITOR
  rules:
    R04:
      threshold: 30            # 기본 2000 은 POC 로 보내기에 너무 많음. poc.env 의 R04_THRESHOLD 와 같게
      params:
        pathPatterns: ["/api/transactions"]     # R04 대상 조회 API
    R05:
      params:
        pathPatterns: ["/api/accounts/{id}"]    # R05 대상 경로, {id} 가 열거되는 값
        idVariable: id
```

- DB 가 없으면 증적은 앱 로그에 INFO 로 남습니다: `detection event (no evidence DB) DetectionEvent[... ruleId=R01, ruleMode=MONITOR, ... wouldBeAction=...]`. 이 줄을 `APP_LOG_FILE` 로 지정하면 도구가 시나리오별로 셉니다.
- R04, R05 는 `pathPatterns` 를 지정해야 동작합니다.
- 시험 PC 의 IP 가 `aegis.exclusions.ips` 에 있으면 아무것도 탐지되지 않습니다.
- 서비스가 프록시 뒤에 있으면 `aegis.identity.trusted-proxies` 가 맞아야 R03(IP 기준)이 시험 PC 의 IP 로 셉니다.

### 단계 상승까지 보려면 (ENFORCE 시험)

`force-monitor` 를 빼고 R01 만 ENFORCE 로 두고, 차단 시간을 줄인 시험 환경에서 `esc` 를 돌립니다. MONITOR 위반은 단계를 올리지 않으므로 MONITOR 에서는 `esc` 가 모두 앱 응답 그대로 나옵니다.

```yaml
aegis:
  rules:
    R01:
      mode: ENFORCE
  escalation:
    temp-block-seconds: 10     # 기본 600. 임시 차단이 풀릴 때까지 도구가 기다림(ESC_MAX_WAIT 이하일 때)
    long-block-seconds: 60     # 기본 86400. 시험 계정이 하루 동안 막히지 않게
```

## 2. 설정

```powershell
Copy-Item tools\poc\poc.env.example tools\poc\poc.env
```

`TARGET_URL`, 경로, 앱 헤더, 디바이스 ID 헤더, 기준값을 대상 서비스에 맞게 고칩니다. 고객(USER) 기준 룰을 보려면 테스트 계정의 인증 헤더를 `AUTH_HEADER_NAME`, `AUTH_HEADER_VALUE` 에 넣습니다. 값은 화면에 출력하지 않고, curl 에는 임시 파일(`-H @파일`)로 넘긴 뒤 지웁니다. 비워 두면 `r01u`, `r04` 는 건너뛰고 `esc` 는 디바이스 기준(429 까지)으로만 봅니다.

## 3. 실행

```powershell
tools\poc\aegis-poc.bat              # 전체, 시작 전 확인
tools\poc\aegis-poc.bat r01 r07      # 골라서
tools\poc\aegis-poc.bat -Yes all     # 확인 없이
tools\poc\aegis-poc.bat list         # 시나리오 목록
```

```bash
bash tools/poc/aegis-poc.sh -y all
bash tools/poc/aegis-poc.sh -c other.env r05
```

| 시나리오 | 보내는 것 | 주체 | 걸리는 시간 |
|---|---|---|---|
| `normal` | 1~4초 간격 15건, 경로 섞기 | 디바이스(+고객) | 약 40초 |
| `r07` | 필수 헤더 없음, curl UA, HeadlessChrome UA 각 3건 | IP, 디바이스 | 몇 초 |
| `r01` | 1초에 기준+5건, 4라운드 | 디바이스 | 약 5초 |
| `r05` | 순차 ID 기준+5건(간격 흔듦), 서로 다른 ID 기준+10건 | 디바이스 | 약 20초 |
| `r06` | 0.5초 간격 25건 | 디바이스 | 약 13초 |
| `r02` | 초당 8건 x 40초, 1분 창 안 | 디바이스 | 약 40초(+창 대기) |
| `r03` | 초당 16건, 요청마다 다른 디바이스 | IP | 약 40초(+창 대기) |
| `r04` | 조회 API 기준+5건 | 고객(토큰) | 몇 초 |
| `r01u` | 1초에 기준+5건, 2라운드 | 고객(토큰) | 약 2초 |
| `esc` | 1초 버스트 + 확인 요청을 라운드마다 반복 | 고객(토큰), 없으면 디바이스 | 라운드 수 + 차단 대기 |

`all` 은 위 순서대로 돌아 약 3~4분 걸립니다. 정상 사용자 확인을 맨 앞에, 시험 계정을 막을 수 있는 `esc` 를 맨 뒤에 둡니다. 시나리오마다 새 디바이스 ID 를 쓰지만 IP 와 시험 계정은 같으니, ENFORCE 에서 반복하면 앞 실행의 위반이 1시간 동안 누적됩니다.

## 4. 결과 읽기

시나리오마다 받은 상태 코드 집계, MONITOR·ENFORCE 기대 결과, 증적 로그 집계(`R01/DEVICE x4` 처럼 룰/주체별)가 나옵니다.

- 모든 요청의 User-Agent 뒤에 `aegis-poc/<실행ID>-<시나리오>` 가 붙습니다. 증적 줄의 `userAgent=` 에 남으므로 `grep 'aegis-poc/<실행ID>'` 로 이번 실행만 볼 수 있습니다. DB 를 쓰는 환경이면 관리 API 이벤트 조회에서 같은 값을 찾습니다.
- 증적은 룰 창마다 첫 위반 1건입니다. 쓰기 Redis 가 두 대면 동시에 들어온 요청이 노드마다 다른 순서로 세어져 창 하나에 2건이 남을 수 있습니다.
- ENFORCE 에서 첫 위반은 경고(응답 그대로)이고, 같은 주체가 1시간 안에 두 번째 위반을 하면 초과 요청부터 429, 네 번째에 임시 차단(429 `TEMPORARILY_BLOCKED`), 임시 차단이 하루 세 번이면 장기 차단(403 `BLOCKED`)입니다. 디바이스는 429 까지, IP 는 임시 차단까지만 올라갑니다.
- R04 창은 하루(UTC 기준, 한국 시간 09시에 바뀜)라 같은 계정으로 같은 날 다시 돌리면 증적이 없을 수 있습니다.
- 응답 `000` 은 연결 실패입니다.

## 주의

운영 환경에는 쓰지 마세요. ENFORCE 룰이 있으면 시험 PC 의 IP 와 테스트 계정이 실제로 차단됩니다. Redis 에 남은 차단은 `redis-cli --scan --pattern 'aegis:<앱이름>:blk:*'` 로 찾아 지울 수 있습니다(쓰기 노드마다).
