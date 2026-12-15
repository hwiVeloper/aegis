# rroundpay aegis POC 공격 스크립트

라운드페이 테스트 환경에 붙인 aegis(봇·자동화 공격 탐지)가 룰별로 공격을 잡는지, 우회가 되는지 확인하는 스크립트 묶음입니다.
같은 시험을 **bash(`*.sh`)** 와 **PowerShell(`*.ps1`)** 두 가지로 제공합니다. Git Bash 가 없는 Windows PC 에서는 `*.ps1` 을 쓰세요.
설정 파일(`rroundpay.env`), 케이스 ID, 판정, 로그 위치는 두 판이 같습니다.
공격 하나하나를 "케이스"로 만들어 보내고, 운영 API(`/internal/detection/events`)에서 그 케이스가 남긴 증적을 찾아 판정합니다.

## 1. 시작 전에 꼭 확인

- **별도 승인 또는 공지가 필요합니다.** 지난 모의해킹 RoE 의 트래픽 상한(초당 1건, 묶음 50건)은 이 POC 와 맞지 않습니다.
  R01(초당 폭주), R02(분당 300건), R03(IP 당 분당 600건) 시험은 일부러 그 이상을 보냅니다. 대상·시간대·최대 요청 수를 담당자와 정하고 시작하세요.
- **운영(`*.rroundpay.com`)으로는 보내지 않습니다.** 스크립트가 거부하고, `ALLOWED_HOSTS` 에 없는 호스트도 거부합니다.
- **조회(GET) API 만 씁니다.** 송금·결제처럼 상태를 바꾸는 API 를 `API_PATH` 등에 넣지 마세요.
- **실제 ID 를 열거하지 않습니다.** R05 는 `ENUM_START`(없는 큰 값)부터 셉니다.
- 모든 요청에 `X-Pentest-Id`, `X-Pentest-Scenario: AEGIS-<케이스>` 를 붙이고, UA 끝에 ` aegis-rr/<실행ID>-<케이스>` 를 붙입니다.
- **멈추는 법:** `rroundpay/STOP` 파일을 만들면 다음 요청 전에 멈춥니다. WAF 차단 페이지가 오거나 5xx·타임아웃이 3건 이어지면 스스로 멈춥니다.
- 토큰·운영 API 키는 `scripts/rroundpay.env` 에만 넣습니다(커밋되지 않음). 스크립트는 값을 화면·로그·URL 에 남기지 않습니다.

## 2. 준비

- bash 판: Git Bash(Windows) 또는 Linux/Mac 의 bash 4 이상, curl 7.84 이상. jq·python 은 필요 없습니다.
- PowerShell 판: Windows PowerShell 5.1 이상(Windows 10/11 기본), curl.exe 7.84 이상.
  Windows 10/11 에 들어 있는 `C:\Windows\System32\curl.exe` 를 쓰고, 버전이 낮으면 Git 의 curl 을 찾습니다.
  다른 curl 을 쓰려면 환경 변수 `RR_CURL` 에 경로를 지정합니다. 추가 모듈은 필요 없습니다.
- 설정 파일을 만듭니다.

  ```bash
  cd rroundpay/scripts
  cp rroundpay.env.example rroundpay.env
  ```

  ```powershell
  cd rroundpay\scripts
  Copy-Item rroundpay.env.example rroundpay.env
  ```

  메모장으로 고칠 때는 UTF-8 로 저장하세요.

  | 항목 | 뜻 |
  |---|---|
  | `TARGET_URL`, `ALLOWED_HOSTS` | 대상 테스트 서버와 보내도 되는 호스트 |
  | `API_PATH` | 대부분의 케이스가 두드리는 조회 API (예: `/rround/v1/ppaid/bal`) |
  | `R04_PATH` | R04 `pathPatterns` 에 든 조회 API |
  | `ENUM_PATH_TEMPLATE` | R05 경로, `{id}` 자리에 숫자 (없으면 R05 건너뜀) |
  | `R07_EXEMPT_PATH`, `EXCLUDED_PATH` | R07 헤더 면제 경로, 탐지 제외 경로 (우회 시험용) |
  | `APP_HEADERS`, `DEVICE_ID_HEADER`, `REQUIRED_HEADERS` | 정상 앱 헤더와 R07 필수 헤더 |
  | `AUTH_TOKEN_A`, `AUTH_TOKEN_B` | 회원 A·B 의 payToken (USER 기준 케이스용, 없으면 건너뜀) |
  | `ADMIN_URL`, `ADMIN_API_KEY` | 운영 API (판정에 필요. 이 PC 가 `aegis.admin.allowed-ips` 안이어야 함) |
  | `MAX_RUNTIME_MIN`, `MAX_REQUESTS`, `WORK_HOURS`, `WORK_DAYS` | 실행 가드 |

  운영 API 키가 있으면 룰 기준값·모드는 `/rules` 에서 자동으로 읽습니다.

## 3. 권장 순서

```bash
cd rroundpay/scripts
bash tune-rules.sh save                 # 1) 현재 룰 저장
bash tune-rules.sh set R01 mode=MONITOR # 2) 패턴 시험은 MONITOR 권장(시험 중 차단으로 결과가 섞이지 않게)
bash tune-rules.sh set R04 threshold=50 # 3) R04 는 기본 2000건이라 낮춰서, 그날 첫 시험으로(아래 주의)
bash r04-volume.sh -y                   #    30초 이상 지난 뒤 (룰 반영 주기)
bash run-all.sh --skip-r04              # 4) 기본 묶음 (처음에 한 번 확인)
bash tune-rules.sh set R01 mode=ENFORCE # 5) 단계 상승 시험(계정 A 임시 차단됨)
bash escalation.sh
bash release-blocks.sh                  # 6) 시험으로 생긴 차단 해제
bash tune-rules.sh restore              # 7) 룰 원복
```

PowerShell 판은 같은 순서를 `.\` 로 실행합니다(`bash tune-rules.sh save` → `.\tune-rules.ps1 save`).
스크립트 실행이 막혀 있는 PC(실행 정책)라면 PowerShell 창에서 한 번만 다음을 실행하고 같은 창에서 돌립니다.

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\tune-rules.ps1 save
.\run-all.ps1 --skip-r04
```

또는 `powershell -ExecutionPolicy Bypass -File .\run-all.ps1 -y --quick` 처럼 실행합니다. 스크립트를 `. .\파일.ps1` 로 dot-source 하지 마세요(끝날 때 창이 닫힘).

R04 주의: R04 는 하루 창에서 "기준값+1 번째" 요청 때만 증적을 남깁니다. 계정 A·B 가 그날 다른 시험으로 이미 새 기준값보다 많이
조회한 뒤에 기준값을 낮추면 그날은 R04 증적이 남지 않습니다(`API_PATH` 가 R04 경로에 들어 있으면 다른 시험도 사용량에 들어감).
그래서 R04 를 그날 가장 먼저 돌립니다. 실제 운영에서도 하루 중간에 기준값을 낮추면 이미 넘은 계정은 그날 기록되지 않는다는 뜻이니 참고하세요.

룰 변경과 차단 해제는 운영 API 를 거치므로 감사 기록(`DTC_RULE_HIST`, `DTC_ADMIN_AUDIT`)에 남고, 30초 안에 모든 서버에 반영됩니다.

## 4. 스크립트

모든 시험 스크립트는 같은 옵션을 받습니다: `-y`(확인 안 묻기), `-l`(케이스 목록), `-c 파일`(다른 설정), 케이스 ID(그 케이스만, 예: `bash r01-burst.sh R01-03`, `.\r01-burst.ps1 R01-03`).
표의 `.sh` 마다 이름이 같은 `.ps1` 이 있습니다(`lib.sh` ↔ `lib.ps1`).

| 파일 | 내용 | 걸리는 시간(대략) |
|---|---|---|
| `r01-burst.sh` | R01 초당 폭주 11종: 경계값, 초 경계 걸치기, HEAD, 경로 섞기, 디바이스 회전, 계정 교대 | 2분 |
| `r02-sustained.sh` | R02 분당 과다 5종: 경계값, 60초 창 걸치기, 디바이스 교체 | 8분 |
| `r03-ip.sh` | R03 같은 IP 대량 3종: 디바이스 회전, IP 헤더 위조 | 4분 |
| `r04-volume.sh` | R04 하루 조회량 3종: 계정 나누기, 쿼리스트링 바꾸기 (기준값을 낮춰서) | 기준값에 따라 |
| `r05-enum.sh` | R05 ID 열거 9종: 증가·감소, 2씩 건너뛰기, 무작위, 두 구간 교대, 디바이스 교체 | 4분 |
| `r06-timing.sh` | R06 기계적 간격 6종: 완전 일정, 지터 5%·40%, 느린 간격, 사람 흉내 | 3분 |
| `r07-client.sh` | R07 비정상 클라이언트 16종: 도구 UA, 대소문자·공백 변형, UA 없음, 헤더 누락·빈 값·가짜 값, 면제 경로 | 1분 |
| `evasion.sh` | 우회 6종: IP 헤더 위조, 내부 IP 사칭, 제외·면제 경로 + `..`, ID 표기 바꾸기, HEAD·OPTIONS | 2분 |
| `logsafety.sh` | 증적 오염 7종: ESC·U+2028·U+202E·탭, 경로의 CR LF, 1000바이트 UA, JSON 끼워 넣기 | 1분 |
| `admin-api.sh` | 운영 API 접근 통제 17종: 키, 운영자 ID, CI 를 URL 로, 조회 범위, 경로 표기 17가지, 허용 IP 위조 | 1분 |
| `escalation.sh` | ENFORCE 단계 상승 7종: 속도 제한, 임시 차단, 차단 뒤 새 디바이스·IP 위조·다른 계정 | 1분 |
| `run-all.sh` | 위를 차례로 실행하고 한 표로 요약 (`--quick` 은 R02·R03·R04 제외, `--escalation` 은 마지막에 단계 상승 추가) | 25분 |
| `release-blocks.sh` | 최근 N분 활성 차단을 보여 주고 확인 뒤 해제 (`-m 30`, `-l`) | |
| `tune-rules.sh` | 룰 `show` / `save` / `set R04 threshold=50` / `restore` | |
| `lib.sh`, `lib.ps1` | 공통 라이브러리 (직접 실행하지 않음) | |

PowerShell 판의 차이:

- `logsafety.ps1` 은 증적의 텍스트 칸(UA, 경로, detail, 헤더 이름·값)을 JSON 으로 읽은 뒤 문자 단위로 검사합니다. bash 판은 JSON 원문에서 이스케이프를 찾습니다.
  그래서 PowerShell 판은 C1 제어 문자(U+0080~U+009F)와 U+2029·U+202D 도 찾아냅니다.
- 같은 PC 에서 bash 판과 PowerShell 판을 동시에 돌리지 마세요. 같은 IP·같은 계정의 카운트가 섞입니다.

## 5. 판정

| 판정 | 뜻 |
|---|---|
| `PASS` | 기대대로. 잡아야 할 것은 잡았고, 잡지 말아야 할 것(경계값, 정상 사용자)은 안 잡음 |
| `LIMIT` | 알려진 한계로 우회됨. 그 룰로는 못 잡는 패턴이 맞고, 다른 룰이나 운영(기준값 조정 등)으로 보완할 대상 |
| `FINDING` | 취약 의심. 앱은 정상 응답했는데 탐지가 빠졌거나, 위조 값이 증적에 들어감. 개발·보안 담당 확인 필요 |
| `FAIL` | 기대와 다름. 설정(경로 패턴, 기준값) 또는 동작 확인 필요 |
| `SKIP` / `UNVERIFIED` | 조건 부족(토큰·경로 없음, 룰 꺼짐, MONITOR 등) 또는 탐지 확인 수단 없음 |
| `INFO` | 참고용 결과 |

탐지 확인은 운영 API 이벤트 조회가 기본입니다. 운영 API 를 못 쓰면 `APP_LOG_FILE`(증적 DB 가 없을 때 남는 "detection event" 줄)을 읽고,
둘 다 없으면 ENFORCE 룰만 응답 코드(429/403)로 판정합니다.

## 6. 결과 파일

`rroundpay/logs/<날짜>/<실행ID>/` (커밋되지 않음)

- `results.tsv`: 케이스, 룰, 기대, 판정, 보낸 수, 응답 코드, 이벤트, 비고
- `requests.log`: 요청마다 시각(KST), 케이스, 응답 코드, 소요 시간, 메서드, 경로 (헤더·토큰 없음)
- `stop_events.log`, `waf_blocks.log`: 가드로 멈춘 이유
- `logs/rules-backup-*.json`: `tune-rules.sh save`·`tune-rules.ps1 save` 저장본(두 판이 서로의 저장본으로 `restore` 가능), `logs/<날짜>/tools/tools.log`: 룰 변경·차단 해제 기록

## 7. 알려진 한계 (로컬 데모에서 LIMIT 로 확인된 것)

| 케이스 | 패턴 | 보완 |
|---|---|---|
| R01-03 | 초 경계에 걸쳐 1초 안에 기준값×2 | 고정 1초 창의 성질. R02(분당)가 지속 공격을 잡음. 첫 묶음은 직전 묶음 소요 시간에 맞춰 일찍 시작하고, 그래도 경계를 넘기면 둘째 묶음을 다음 초로 미루고 비고에 남김 |
| R01-07, R02-04, R05-08 | 인증 없이 디바이스 ID 를 계속 바꿈 | R03(IP 기준). 인증 뒤에는 USER 기준으로 잡힘(R01-10, R02-05, R05-09) |
| R01-11, R04-01 | 계정 여러 개로 나눠 보냄 | 계정 수만큼 기준값이 늘어남. R03(IP)·운영 모니터링 |
| R02-03 | 60초 창 경계 앞뒤로 나눠 보냄 | 고정 창의 성질. 기준값 여유를 두고 설정 |
| R05-03, R05-06 | 2씩 건너뛰기, 두 구간 교대(연속 판정 회피) | 서로 다른 ID 수(기본 10분 100개)로 잡힘(R05-04) |
| R06-03 | 간격에 ±40% 지터 | 속도 룰(R01·R02)로 보완 |
| R07-07, R07-08, R07-12 | UA 를 바꾸거나 브라우저로 위장, 필수 헤더를 아무 값으로 채움 | R07 은 흔한 도구를 거르는 1차 필터. 속도·열거 룰로 보완 |
| R07-09 | User-Agent 헤더 없음 | `aegis.identity.required-headers` 에 `User-Agent` 를 넣으면 누락으로 잡음 |

R07 IP 기준 기록(디바이스 헤더 없음)은 같은 IP·사유로 60초에 1건만 남으므로, 1분 안에 같은 케이스를 다시 돌리면 FAIL 로 보일 수 있습니다.
R01-08 과 R07-14 가 둘 다 이 기록을 쓰므로 `run-all` 은 R01 을 R07 보다 먼저 돌립니다. 따로 돌릴 때도 둘 사이에 1분을 두세요.
