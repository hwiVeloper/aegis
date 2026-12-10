# 자동화 공격 탐지 모듈 (detection-core) 와 데모 앱 (demo-app)

모바일 앱/웹뷰 API 에 대한 매크로·스크래핑·계정 열거(automation attack)를 탐지하고, 단계적으로 제한·차단하는 라이브러리와 그 사용 예제입니다.

| 모듈 | 내용 |
|---|---|
| `detection-core` | Spring Boot 자동 구성 라이브러리 (패키지 `com.example.detection`). 서블릿 필터 + MVC 인터셉터, Redis Lua 판정(2대 병렬), Oracle 증적, 운영 API |
| `demo-app` | 실서비스와 같은 구조(WAR, Redis 3연결, 외부 인증 필터)로 라이브러리를 붙여 본 데모 (패키지 `com.example.demo`) |

Docker 는 어디에도 쓰지 않습니다. 테스트와 로컬 실행은 JVM 안에서 띄우는 임베디드 Redis(Redis 5.0.14, Windows 바이너리 포함)와 H2(Oracle 호환 모드)로 돌아갑니다.

## 1. 로컬 실행 (외부 인프라 없음)

요구사항: JDK 17.

```powershell
# 이 PC 한정: JDK 17 GA(17+35)가 한글이 든 임시 폴더에서 파이프 생성에 실패하는 문제 우회.
# 프로젝트 파일에는 넣지 않았습니다. 본인 PC 에서 같은 오류가 날 때만 사용하세요.
$env:JAVA_TOOL_OPTIONS = "-Djdk.net.unixdomain.tmpdir=E:/tmp"

.\gradlew.bat :demo-app:bootRun --args="--spring.profiles.active=local"
```

`local` 프로파일은 `LocalInfraConfig` 가 임베디드 Redis 2대(127.0.0.1:16379, 16380)와 인메모리 H2 를 띄우고 `detection/schema-oracle.sql` 을 적용합니다. 종료는 Ctrl+C 로 하세요(강제 종료하면 Redis 프로세스가 남을 수 있음).

### 공격 시나리오 실행

앱이 떠 있는 상태에서 다른 터미널에서 실행합니다.

```powershell
powershell -ExecutionPolicy Bypass -File demo-app\scripts\attack.ps1
```

```bash
bash demo-app/scripts/attack.sh        # BASE_URL=http://host:8080 으로 대상 변경 가능
```

| 시나리오 | 기대 결과 (데모 시드: R01·R03·R07 ENFORCE, 나머지 MONITOR) |
|---|---|
| 1. 정상 앱 헤더로 1초 15회 x 4라운드 | 1라운드 전부 200(첫 위반은 경고만), 2라운드부터 11번째 요청부터 429 `RATE_LIMITED` |
| 2. 앱 헤더 없이 curl User-Agent | 403 `BLOCKED` (R07) |
| 3. `/api/accounts/1..150` 순차 조회 (초당 8회) | 200 이지만 R05(MONITOR) 이벤트가 기록됨 |

### 운영 API 로 이력 확인

```powershell
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" "http://localhost:8080/internal/detection/events?size=20"
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" "http://localhost:8080/internal/detection/blocks?activeOnly=true"
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" "http://localhost:8080/internal/detection/rules"
```

특정 고객의 이력은 **암호화 CI 를 헤더 `X-Encrypted-Ci` 로** 보냅니다 (URL 쿼리에 넣으면 400. 쿼리스트링이 WebtoB/프록시 접근 로그에 남기 때문). 서버가 HMAC 해시로 바꿔 조회하며 원문은 저장·응답하지 않습니다.

```powershell
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" -H "X-Encrypted-Ci: <암호화CI>" "http://localhost:8080/internal/detection/events?dimension=USER"
```

수동 차단/해제/룰 변경 (Windows PowerShell 5.1 의 `curl.exe` 에 한글 JSON 을 인자로 넘기면 인코딩이 깨지므로 아래는 ASCII 사유를 썼습니다. 한글 사유는 UTF-8 파일로 저장해 `--data-binary "@reason.json"` 으로 보내세요):

```powershell
# 수동 차단 (USER 는 encryptedCi 를 본문으로: 서버가 해시하고 원문은 저장하지 않음)
curl.exe -X POST -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" -H "Content-Type: application/json" `
  -d '{\"dimension\":\"USER\",\"encryptedCi\":\"<암호화CI>\",\"durationMinutes\":60,\"reason\":\"suspicious lookups\"}' `
  http://localhost:8080/internal/detection/blocks
# 해제 (사유 필수)
curl.exe -X POST -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" -H "Content-Type: application/json" `
  -d '{\"reason\":\"false positive\"}' http://localhost:8080/internal/detection/blocks/1/release
# 룰 모드/임계치 변경 (사유 필수, 변경 이력 DTC_RULE_HIST 기록)
curl.exe -X PUT -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" -H "Content-Type: application/json" `
  -d '{\"mode\":\"ENFORCE\",\"threshold\":500,\"reason\":\"tuning done\"}' http://localhost:8080/internal/detection/rules/R02
```

운영 API 제약: 이벤트 조회 기간은 최대 31일, `page * size` 는 최대 10,000(그 이상은 필터를 좁혀 조회), 한 페이지 최대 200건. 모든 호출(거부된 접근 포함)은 `DTC_ADMIN_AUDIT` 에 기록됩니다.

## 2. 테스트

```powershell
.\gradlew.bat test            # 전체 모듈. 건너뛰는(SKIPPED) 테스트는 없어야 합니다.
.\gradlew.bat :demo-app:test  # 종단 간 테스트만
```

- `detection-core` 테스트 픽스처(`RedisTestSupport`, `DbTestSupport`)가 JVM 당 1회 임베디드 Redis 2대와 H2 를 띄웁니다.
- `demo-app` 의 `EndToEndDetectionTest`, `FailedAuthDetectionTest`, `RedisFailoverE2ETest` 는 실제 HTTP(`RANDOM_PORT`)로 필터-인터셉터-Redis-증적 전 구간을 검증합니다. `RedisFailoverE2ETest` 는 자기 전용 Redis 2대를 띄워 한 대를 정지시킵니다.
- 1초 윈도우 버스트는 다음 초 경계 +50ms 에 맞춰 보냅니다. 테스트에서는 노드 타임아웃을 500ms 로 올립니다(운영 기본값은 50ms).

### 차원별 상한과 보류된 DEVICE 제한 (R35)

DEVICE 차원은 `THROTTLE` 까지만 올라갑니다(IP 는 `TEMP_BLOCK`, USER 는 `LONG_BLOCK`). 사전 인증 필터에서 **DEVICE 차원만의 THROTTLE 거절**은 바로 끊지 않고 보류합니다. 요청을 인증 후 단계까지 보내 USER 차원도 카운트하고, 두 판정 중 엄격한 쪽으로 응답합니다. 그래서 한 기기로 계속 공격하는 고객도 USER 단계가 올라가 4번째 윈도우에서 `TEMPORARILY_BLOCKED`(+ `DTC_BLOCK`) 에 이릅니다(`burst_escalatesAcrossWindows`). 보류하지 않는 경우: 차단 키(blk) 적중, IP 차원 거절, IP 만 있는 R07 거절(403) — 이들은 필터에서 즉시 끊습니다.

주의: 보류된 거절은 인증 후 인터셉터에 도달하는 요청에만 적용됩니다. 기존 인증이 먼저 401 로 응답한 요청, 매핑되지 않은 URL 등은 보류된 429 를 적용받지 않습니다(데이터 응답이 없으므로 허용). 식별 가능한 CI 가 없는 DEVICE 만의 버스트는 `RATE_LIMITED` 에 머뭅니다(`burst_deviceOnly_staysThrottled`). 비용: 제한 대상 요청도 기존 인증과 Redis 판정 1회를 추가로 거칩니다.

## 3. 빌드 / JEUS 배포 (WAR)

```powershell
.\gradlew.bat :demo-app:war      # JEUS 용 일반 WAR: demo-app\build\libs\demo-app-0.0.1-SNAPSHOT-plain.war
```

`bootWar`(`demo-app-0.0.1-SNAPSHOT.war`)는 단독 실행형이며 JEUS 에는 `-plain.war` 를 배포합니다.

- 톰캣 등 내장 서버는 `providedRuntime` 이라 WAR 에 들어가지 않습니다. 임베디드 Redis 와 H2 는 `developmentOnly` 라 WAR 에 포함되지 않습니다(`unzip -l` 로 `embedded-redis`, `h2` 가 없는지 확인). `LocalInfraConfig` 는 `@Profile("local")` 이라 운영에서는 로드되지 않습니다.
- `ServletInitializer` 가 WAR 부트스트랩 진입점입니다. 이미 JEUS 가 제공하는 서블릿 API/JDBC 드라이버가 있으면 중복 포함을 점검하세요(`ojdbc11` 이 WAR 의 `WEB-INF/lib` 에 들어갑니다).
- **DataSource:** JNDI 를 쓰려면 `spring.datasource.jndi-name=jdbc/detectionDS` (JEUS 콘솔에서 만든 이름). URL 방식이면 `spring.datasource.url/username/password`.
- **서버별 식별자:** 서버마다 `detection.server-id` 를 다르게 지정합니다(증적·폴백 파일명에 사용). 비우면 호스트명을 씁니다.
- **필터 디스패치:** 탐지 필터는 `REQUEST` 디스패치에만 걸립니다. JEUS/Spring 의 `ErrorPageFilter` 로 `ERROR` 디스패치가 다시 들어와도 중복 카운트하지 않습니다.
- **신뢰 프록시:** `detection.identity.trusted-proxies` 에 WebtoB/L4 의 CIDR 을 지정해야 `X-Forwarded-For` 의 실제 클라이언트 IP 를 씁니다. 지정하지 않으면 소켓 주소(= 프록시 IP)로 판정하므로 전 고객이 한 IP 로 보입니다.
- **타임아웃:** Oracle 쪽은 `oracle.jdbc.ReadTimeout`(밀리초)과 커넥션 풀의 대기 시간(pool wait timeout)을 반드시 설정하세요. 증적 기록은 비동기라 요청을 막지 않지만, 풀 고갈이 룰 갱신·차단 동기화·운영 API 를 멈출 수 있습니다.
- **스키마:** Oracle 에는 `detection-core/src/main/resources/detection/schema-oracle.sql` 을 DBA 가 적용합니다(`detection-core` jar 안에도 `detection/schema-oracle.sql` 로 들어 있음). 예: `sqlplus detection/<비밀번호>@//dbhost:1521/SERVICE @detection-core/src/main/resources/detection/schema-oracle.sql`. `DTC_EVENT`/`DTC_BLOCK` 등의 TIMESTAMP 컬럼에는 **UTC** 시각이 들어갑니다. 화면/리포트에서 KST 로 변환하세요.
- **Redis 연결(기본 프로파일):** `demo.redis.read|write1|write2.host/port`(데모 설정). 실서비스에서는 아래 이식 체크리스트처럼 공통 모듈의 연결을 사용합니다.

## 4. 실서비스 이식 체크리스트

1. **인증 연동:** 기존 인증이 끝난 뒤, 요청 attribute `detection.encryptedCi`(이름은 `detection.identity.encrypted-ci-attribute` 로 변경 가능)에 **암호화 CI 문자열**을 `request.setAttribute` 로 넣습니다. 데모의 `FakeAuthFilter`(헤더 `X-Test-Encrypted-Ci` → attribute, `Authorization: Bearer invalid` → 401)는 **실서버에서 제거**합니다. 탐지 필터는 인증 필터보다 먼저 실행되고(`detection.web.filter-order`, 기본 `HIGHEST_PRECEDENCE+10`), 사용자 차원 판정은 MVC 인터셉터(`detection.web.interceptor-order`, 기본 `LOWEST_PRECEDENCE-100`)에서 attribute 를 읽어 수행합니다. **이 인터셉터는 기존 인증 인터셉터(attribute 를 설정하는 쪽)보다 뒤에 실행되어야 합니다.** 앞서 실행되면 attribute 가 비어 USER 차원이 평가되지 않습니다. 기존 인터셉터의 order 와 비교해 값을 조정하세요. 인증 실패 요청도 IP·디바이스 차원으로는 계속 집계됩니다.
2. **Redis 3연결:** `DetectionRedisNodes` 빈을 공통 모듈의 3연결(읽기 VIP 1 + 쓰기 2)로 구성합니다. `RedisNodesConfig` 에서 `DetectionRedisNodes` 빈만 남기고 연결 팩토리 3개는 공통 모듈 빈으로 바꾸면 됩니다. 쓰기 노드의 `LettuceConnectionFactory` 가 필요합니다.
3. **Lettuce 설정(권장):** `ClientOptions.disconnectedBehavior(REJECT_COMMANDS)` + 짧은 연결 타임아웃(1초). 노드가 죽었을 때 명령이 대기열에 쌓이지 않고 즉시 실패해야 노드당 50ms 타임아웃과 fail-open 이 의도대로 동작합니다. 단 공통 모듈의 **공유 팩토리에 이 옵션을 걸면 호스트 앱의 다른 Redis 사용 동작이 바뀌므로**, 같은 서버 주소로 탐지 전용 `LettuceConnectionFactory` 를 따로 만들어 쓰는 것을 권장합니다(데모의 `RedisNodesConfig` 가 그 형태).
4. **Spring Boot Redis 자동 구성 충돌:** `RedisConnectionFactory` 가 3개이고 `@Primary` 가 없으면 Boot 의 `redisTemplate`/`stringRedisTemplate` 자동 구성이 만들어지지 않고(단일 후보 조건), `RedisReactiveAutoConfiguration`·`RedisRepositoriesAutoConfiguration` 은 단일 후보를 요구해 기동이 실패합니다. 데모처럼 제외하거나 공통 모듈이 이미 처리했는지 확인하세요(공통 모듈이 자체 템플릿을 제공하면 영향 없음). Redis 헬스 인디케이터는 `management.health.redis.enabled=false` 를 권장합니다: 쓰기 노드 한 대만 죽어도 `/actuator/health` 가 DOWN 이 되어 L4 가 멀쩡한 서버를 로테이션에서 빼 버릴 수 있습니다(탐지는 노드 한 대로도 동작).
5. **신뢰 프록시 CIDR:** `detection.identity.trusted-proxies` (WebtoB/L4 대역).
6. **헤더명:** 앱이 보내는 헤더가 다르면 `detection.identity.app-version-header`, `os-header`, `os-version-header`, `device-id-header` 로 맞춥니다 (기본 `X-App-Version`, `X-Device-Os`, `X-Os-Version`, `X-Device-Id`).
7. **HMAC 비밀키:** `detection.hmac-secret` — CI·디바이스 ID 해시(HMAC-SHA256)에 쓰는 키입니다. 코드/설정 파일에 두지 말고 환경변수·비밀 저장소에서 주입하고, 바꾸면 기존 이력과 주체 해시가 이어지지 않으므로 변경 계획을 세웁니다. 원문 CI·디바이스 ID 는 Redis·로그·DB 어디에도 남지 않습니다.
8. **운영 API 노출 위치:** `/internal/detection/**`(변경: `detection.admin.base-path`)는 사내망 전용으로 노출합니다. `detection.admin.api-key`(32자 이상 랜덤 권장; 비면 모든 요청 401), `detection.admin.allowed-ips`(IP/CIDR)로 제한하고, WebtoB 에서 외부 경로를 차단하세요. 이 경로는 탐지 대상에서 제외됩니다.
9. **룰은 MONITOR 로 시작:** 처음에는 모든 룰을 `MONITOR`(차단 없이 이벤트만, 예상 조치 `WOULD_BE_ACTION` 기록)로 두고 `DTC_EVENT` 로 오탐을 확인·임계치를 튜닝한 뒤 룰별로 `ENFORCE` 로 전환합니다 (운영 API `PUT /rules/{ruleId}`; 30초 안에 모든 서버에 반영). `detection.force-monitor=true` 는 전체 긴급 강등 스위치입니다.
10. **룰 시드:** yml 의 `detection.rules.*` 는 `DTC_RULE` 이 비어 있을 때만 시드로 쓰입니다. 이후에는 DB(운영 API)가 원본입니다. 데모 시드: R01·R03·R07 `ENFORCE`, 나머지 `MONITOR`; R04 경로 `/api/accounts, /api/accounts/*, /api/transactions`, R05 경로 `/api/accounts/{id}`(`idVariable: id`), R07 헤더 예외 `/web/**`(웹뷰).

## 5. 룰·단계 요약

| 룰 | 차원 | 기본값 |
|---|---|---|
| R01 | USER/DEVICE | 1초 10회 초과 |
| R02 | USER/DEVICE | 1분 300회 초과 |
| R03 | IP | 1분 600회 초과 |
| R04 | USER | 조회 API 1일 2,000회 초과 |
| R05 | USER/DEVICE | 10분 내 서로 다른 ID 100개 초과 또는 ±1 연속 20회 |
| R06 | USER/DEVICE | 최근 20회 호출 간격 변동계수 < 0.1 이고 평균 < 2초 |
| R07 | DEVICE/USER/IP | 필수 헤더 누락 또는 차단 User-Agent(웹뷰 경로 예외) |

단계(차원별 독립): 1시간 내 위반 1회 `WARN`(통과), 2~3회 `THROTTLE`(429 `RATE_LIMITED`), 4회 이상 `TEMP_BLOCK`(10분, 429 `TEMPORARILY_BLOCKED`), 24시간 내 TEMP_BLOCK 3회 `LONG_BLOCK`(24시간). 자동 상승 상한: USER→LONG_BLOCK, IP→TEMP_BLOCK, DEVICE→THROTTLE. 응답: `{"code": "RATE_LIMITED" | "TEMPORARILY_BLOCKED" | "BLOCKED", "message": "...", "retryAfterSeconds": n}` (`BLOCKED` 는 403, 나머지는 429).

## 6. Redis 메모리 추정

Redis 키는 접두사 `det:` 를 쓰고 모든 키에 TTL 이 있습니다. 판정 Lua 는 **쓰기 노드 2대에 모두 실행**되므로 각 노드가 같은 규모의 키를 보관합니다.

**전제:** 구현된 키 구조(`evaluate.lua`) 기준의 계산 추정이며 실측값이 아닙니다. 키 하나는 키 이름(약 90바이트, 해시 64자 포함) + 엔트리/객체/만료 정보 오버헤드(약 100바이트)로 약 200바이트로 잡았습니다. 정상 사용자 기준이며, 룰 기본값과 Redis 5 기본 설정(`hll-sparse-max-bytes 3000`)을 가정합니다.

활성 고객 1명(USER 1 + DEVICE 1 + IP 1)당:

| 키 종류 | 대상 | 설명 | 대략 바이트 | TTL |
|---|---|---|---|---|
| `r:R01:*` | USER, DEVICE | 1초 윈도우 카운터 (활성인 동안 1개) | 200 x 2 = 400 | 2초 |
| `r:R02:*` | USER, DEVICE | 1분 윈도우 카운터 | 200 x 2 = 400 | 61초 |
| `r:R03:*` | IP | 1분 윈도우 카운터 (NAT 공유 시 고객당 몫은 더 작음) | 200 | 61초 |
| `r:R04:*` | USER | 1일 윈도우 카운터 (조회 경로 호출 시). **동시 활성이 아니라 일일 활성(DAU) 기준**으로 24시간+1초 남음 | 200 | 1일+1초 |
| `e:R05:*` (HLL) | USER, DEVICE | 서로 다른 ID 수(희소 HLL, 100개 이하일 때 수백 바이트) | 500 x 2 = 1,000 | 10분+1초 |
| `es:*` | USER, DEVICE | ±1 연속 호출 추적(소형) | 250 x 2 = 500 | 10분 |
| `iv:*` | USER, DEVICE | 최근 20회 호출 시각 리스트 (최대 20개) | 500 x 2 = 1,000 | 10분 고정 |
| 합계 (정상 사용자, R04 포함) | | | 약 3,700 (약 3.6KB) | |

위반이 있는 고객에게만 추가로 생기는 키: `vc:`(위반 횟수), `mvc:`(MONITOR 위반 횟수), `tc:`(TEMP_BLOCK 횟수), `bh:`(차단 중 요청 수), `blk:`(차단 표식), 이벤트 중복 방지 마커 `*f:` 등 — 키당 약 200바이트, 고객당 최대 약 1.5KB 이며 위반 고객 비율이 낮아 전체에서는 무시할 수준입니다.

동시 활성 고객 10만 명 기준:

| 항목 | 계산 | 노드당 메모리 |
|---|---|---|
| 정상 사용자 키 (R04 제외, 3.5KB) | 3.5KB x 100,000 | 약 350MB |
| R04 일 카운터 (DAU 100만 명 가정) | 200B x 1,000,000 (일 경계에 이전 날 키가 잠시 남아 최대 2배) | 약 200MB (최대 400MB) |
| 위반 고객 키 (활성 고객의 1% 가정) | 1.5KB x 1,000 | 약 1.5MB |
| 단편화·할당자 여유(약 30%) | | 약 170MB |
| **합계** | | **약 0.75GB** (2대 각각, DAU 100만 / 동시 활성 10만 가정) |

민감도와 주의:
- **R04 는 DAU 에 비례**합니다(위 표). 일 윈도우 버킷은 UTC 기준 `floor(now / 86400s)` 라 **한국 시간 오전 9시에 카운터가 초기화**됩니다. 운영자는 "일 2,000회" 가 KST 자정이 아니라 09:00 KST 기준임을 알아야 합니다.
- **R05 HLL**: 열거형 호출은 임계치 판정·거절 **이전에** `PFADD` 가 실행되므로, 열거하는 주체(공격자)는 거절된 뒤에도 계속 HLL 에 값이 쌓여 밀집(dense) 인코딩(키당 약 12KB)으로 승격됩니다. 임계치를 올리지 않아도 해당됩니다. 정상 고객은 조회 ID 가 적어 희소 인코딩에 머뭅니다. 열거 주체가 많은 경우 `주체 수 x 12KB x (USER+DEVICE)` 를 별도로 더하세요(예: 열거 주체 1,000 명이면 약 24MB, 최악으로 전 고객 10만 명이면 약 2.4GB).
- 활성 고객 수가 달라지면 R04 를 제외하고 거의 선형으로 늘어납니다.

**실측 방법(권장):** 운영 투입 전 스테이징에서 `redis-cli --scan --pattern 'det:*' | head` 로 키를 확인하고, `INFO memory` 의 `used_memory` 와 `DBSIZE` 를 부하 전후로 비교하거나 `MEMORY USAGE <key>` 로 키 종류별 크기를 확인해 위 표를 보정하세요. 위 추정으로 공통 모듈 Redis 의 여유 용량을 산정하세요. **공유 Redis 의 `maxmemory-policy` 는 Redis 담당자와 협의 없이 바꾸지 마세요**(전역 설정이라 호스트 키에 영향을 주고, 정리 정책에 따라 `blk:` 차단 키가 제거되어 차단이 풀릴 수 있습니다). `noeviction` 에서 메모리가 가득 차면 Lua 쓰기가 실패하고 탐지는 fail-open 으로 통과시킵니다(설계된 실패 모드이며 `detection.redis.node.errors` 로 보입니다).

## 7. 증적 · 보관 · 메트릭

- **증적(Oracle):** 요청 스레드는 메모리 큐(기본 10,000)에 넣기만 하고, 별도 스레드가 500건 또는 1초마다 배치 INSERT 합니다. 큐 포화·DB 오류 시 `logs/detection-evidence-<serverId>.log`(JSON Lines, `detection.evidence.fallback-file` 로 변경)에 남깁니다. 종료 시 큐를 비우고 내려갑니다.
- **재적재:** 폴백 파일을 Oracle 로 되돌리려면 운영 API `POST /internal/detection/evidence/reimport`. 이벤트 ID(UUID)의 유니크 제약으로 중복은 걸러집니다.
- **보관/정리:** 기본 365일(`detection.evidence.retention-days`, 최소 1). 매일 03:30(`detection.schedule.purge-cron`, JVM 기본 시간대) 정리 배치가 도는데, 서버 여러 대가 동시에 실행하지 않도록 Redis 락을 씁니다. 사내 보관 규정이 다르면 설정만 바꿉니다.
- **주기:** 룰 갱신 30초(`detection.schedule.rule-refresh-ms`), 차단 동기화 60초(`block-sync-ms`; Oracle 의 유효 차단을 양쪽 Redis 에 다시 써서 노드 재시작 후에도 복구).
- **메트릭(Micrometer, `/actuator/metrics/<이름>`):** `detection.decisions`(tag `action`; 요청당 최종 판정 1회), `detection.violations`(tag `rule`, `enforce`), `detection.redis.node.errors`(tag `node`), `detection.evaluation.duration`(Redis 판정 시간), `detection.evidence.fallback`(폴백 파일로 우회한 이벤트 수), `detection.evidence.queue.size`(증적 큐 길이). 태그 값은 룰ID·조치·노드명뿐이며 고객/IP/경로는 쓰지 않습니다.
- **알림:** Redis 노드 장애, 증적 폴백, 차단 시작, 룰 변경은 `DetectionAlertNotifier` 로 전달됩니다. 기본 구현은 로그입니다(장애성 알림은 60초에 1회로 제한). 사내 알림 시스템에 연결하려면 이 인터페이스의 빈을 등록하세요.
- **fail-open:** 탐지 로직의 어떤 예외도 요청을 실패시키지 않습니다. Redis 2대가 모두 실패/타임아웃이면 통과시키고 오류를 기록·알림합니다.
