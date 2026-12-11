# 탐지 모듈 공통 라이브러리화 설계

- 작성일: 2026-12-11
- 선행 설계: `2026-12-10-automation-attack-detection-design.md` (탐지 동작·룰·단계는 그대로이며, 이 문서는 "어느 프로젝트에나 붙이는 방법"만 다룬다)

## 1. 목적과 배경

`detection-core` 를 사내 Maven 저장소에 jar 로 배포해, 각 서비스(API 서버)가 **의존성 추가 + yml 설정(+ 필요 시 빈 1개)** 만으로 탐지·차단·증적을 갖추게 한다. 금융권 보안 점검 요건(자동화 공격 탐지·차단, 봇/AI 에이전트 대응, 탐지 이력 증적)을 서비스마다 같은 방식으로 충족하는 것이 목적이다.

현재 코드는 한 서비스(데모 앱)에 맞춰져 있어 다음이 막힌다.

- 테이블 이름이 `DTC_*` 로 고정 (13개 파일). 서비스들은 `TB_` 같은 접두어 규칙을 쓴다.
- Redis 연결은 호스트가 `DetectionRedisNodes` 빈을 직접 코드로 만들어야 한다. 서비스들은 공통 모듈이 이미 `redisConnectionFactory`(VIP 읽기) + `redisConnectionFactory1/2`(실 IP 쓰기) 식으로 3개씩(연결 팩토리·`RedisTemplate`·`cacheManager`) 만들어 쓴다. 실 IP Redis 끼리는 동기화되지 않는다.
- 헤더는 이름만 바꿀 수 있고 종류(앱 버전·OS·OS 버전·디바이스 ID 4개)가 고정. 서비스마다 헤더 종류와 이름이 다르다.
- 암호화 CI 는 요청 attribute 로만 받는다. 기존 인증 코드에 한 줄을 넣어야 한다.
- DataSource 가 여러 개인 프로젝트에서 어느 것을 쓸지 정할 수 없다.

## 2. 목표 / 비목표 / 반목표

**목표**
- 코드 수정 없이 yml 로: 테이블 접두어·스키마, 기존 Redis 연결 팩토리 빈 이름, 헤더 목록, DataSource 빈 이름을 지정.
- 기존 인증 코드를 고치지 않는 연동 경로(빈 1개 구현) 제공. 기존 attribute 방식도 유지.
- 잘못된 설정은 기동 시 명확한 메시지로 알린다(빈 이름 오타, Lettuce 아님, 접두어 형식 등).
- 사내 Maven 저장소 배포(jar + sources + POM), IDE 자동완성(설정 메타데이터).

**비목표**
- Oracle 외 DB 지원(사내 표준 Oracle 12c 이상).
- Redis Cluster / Sentinel 지원(단일 서버 N대, 각각 독립 쓰기 전제).
- 헤더 값 규칙(최소 앱 버전, OS 허용 목록 등) — 새 탐지 룰이므로 별도 과제.
- 이미 운영 중인 데이터의 이관(아직 운영 배포 전이므로 스키마를 직접 바꾼다).

**반목표 (기술적으로 돌아가도 실패로 본다)**
- 원문 CI·디바이스 ID·`Authorization`/`Cookie` 값이 증적·로그·Redis 에 남는 것.
- 탐지 라이브러리 때문에 기존 서비스의 캐시·인증·스케줄러 동작이 바뀌는 것.
- 설정을 빠뜨렸는데 조용히 엉뚱하게 동작하는 것(예: 테이블 없음, Redis 노드 0개인데 탐지가 켜진 것처럼 보임).

## 3. 결정된 접근 (사용자 선택 포함)

### 3.1 Redis — 기존 빈 재사용 (사용자 선택: A)

검토한 방식:
- **A. 기존 연결 팩토리 빈을 이름으로 참조 (선택)** — 서비스 패턴 그대로, 연결 수 증가 없음. 대가: 노드 장애 시 공유 연결의 Lettuce 가 명령을 버퍼에 쌓을 수 있음(요청 지연은 노드 타임아웃으로 이미 상한).
- B. 라이브러리 전용 연결 생성 — 격리는 완벽하나 연결 증가·주소 이중 관리.

설계:
- 탐지는 **실 IP 쓰기 연결만** 쓴다. 모든 판정이 쓰기 노드 전부에서 Lua 로 원자 실행되고 엄격한 쪽을 따르기 때문이다(선행 설계 A-1). VIP 읽기 연결, `RedisTemplate`, `cacheManager` 는 쓰지 않는다.
- 설정:
  ```yaml
  detection:
    redis:
      write-connection-factories: [redisConnectionFactory1, redisConnectionFactory2]
  ```
- 라이브러리가 이 이름들로 빈을 찾아 `DetectionRedisNodes` 를 만든다(노드 이름 = 빈 이름). 호스트가 `DetectionRedisNodes` 빈을 직접 정의하면 그쪽이 우선한다(기존 방식 호환).
- 기동 검증(실패 시 기동 중단, 메시지에 빈 이름 포함): 이름의 빈이 없음 / `LettuceConnectionFactory` 가 아님 / 같은 이름 중복 / 목록이 비어 있음.
- 기동 경고(WARN, 기동은 계속): 연결 팩토리의 Lettuce `ClientOptions.disconnectedBehavior` 가 `REJECT_COMMANDS` 가 아니면 "노드 장애 시 명령이 버퍼에 쌓일 수 있음"을 알린다. 1대만 지정되면 "이중 쓰기 아님" 경고.
- `read-connection-factory` 설정은 두지 않는다. `DetectionRedisNodes.readNode()` 의 유일한 사용처는 차단 동기화 작업이 `bh:` 적중 횟수를 읽어 `BLOCK.HIT_COUNT` 에 옮기는 부분이다. **(설계자 판단)** 이를 모든 쓰기 노드에서 읽어 **최댓값**을 쓰도록 바꾸고(두 노드가 같은 요청을 각각 세므로 정상 시 값이 같고, 한쪽이 내려가 있던 동안의 누락을 피함), `readNode()` 는 인터페이스에서 제거한다. 응답 없는 노드는 건너뛰고, 모두 실패하면 기존 값 유지.
- 설정 키가 없거나 빈 목록이면 둘 다 "미설정"으로 본다 **(설계자 판단)**: 호스트 `DetectionRedisNodes` 빈도 없으면 탐지 엔진이 뜨지 않고(fail-open), 기동 시 WARN "Redis 노드 미설정으로 탐지 비활성"을 남긴다. 기동 실패는 목록에 값이 있는데 잘못된 경우(빈 없음·Lettuce 아님·중복)에만.
- 호스트가 `DetectionRedisNodes` 빈을 정의하면 그것이 이기고, 목록 설정은 검증하지 않고 INFO 로 "호스트 빈 사용, 설정 무시"를 남긴다.
- `disconnectedBehavior` 를 읽을 수 없는 경우(ClientOptions 미설정)도 Lettuce 기본값이 버퍼링이므로 WARN 을 낸다.
- 공유 연결 전제의 테스트: 통합 테스트는 `shareNativeConnection=true`(Lettuce 기본) 팩토리로 평가·차단 쓰기·작업 잠금(`RedisJobLock`)·적중 횟수 읽기를 모두 검증한다. 타임아웃으로 버려진 호출이 공유 연결을 망가뜨리지 않는지(이후 호출 정상) 확인한다.
- Redis 키 접두어: 기본값을 `det:` 에서 `det:{spring.application.name}:` 으로 바꾼다(이름이 없으면 `det:`). 여러 서비스가 같은 Redis 를 써도 IP 카운터·차단 키·작업 잠금 키가 섞이지 않게 하기 위함. 기동 시 한 번 확정하며, 이름의 `[A-Za-z0-9._-]` 외 문자는 `_` 로 바꾼다 **(설계자 판단)**. `detection.redis.key-prefix` 로 덮어쓸 수 있다. 같은 서비스의 서버들은 같은 WAR·같은 이름이므로 일치한다. 운영 배포 전이라 기존 `det:` 키와의 이전은 고려하지 않는다.

### 3.2 테이블 접두어·스키마

```yaml
detection:
  jdbc:
    table-prefix: TB_DTC_     # 기본 DTC_
    schema: OWNER_NAME        # 선택. 지정 시 OWNER_NAME.TB_DTC_EVENT
    data-source: detectionDataSource   # 선택. 비우면 단일/Primary DataSource
```
- 테이블 = 접두어 + `EVENT`, `BLOCK`, `RULE`, `RULE_HIST`, `ADMIN_AUDIT`.
- 모든 SQL 은 한 곳(테이블 이름 해석 객체)에서 이름을 받아 조립한다. 코드에 `DTC_` 리터럴이 남지 않아야 한다.
- 검증: 접두어·스키마는 `[A-Za-z][A-Za-z0-9_$#]*` (SQL 주입 차단), 가장 긴 테이블 이름이 30바이트 이하(Oracle 12.1 호환) → 접두어 최대 19자. 위반 시 기동 실패.
- DDL: `schema-oracle.sql` 을 자리표시자(`${PREFIX}`, 스키마 지정 시 `${SCHEMA}.`) 템플릿으로 바꾸고 **(설계자 판단: 둘 다 템플릿)**, 테스트도 같은 템플릿을 치환해 H2 에 적재한다. 또한 인덱스 이름도 접두어 기반 + 30바이트 이내로 정한다. README 에 치환 방법(한 줄 명령)을 적는다.
- 기동 확인 **(사용자 결정 2026-12-11: 테이블이 없으면 aegis 를 로드하지 않는다 — 증적 테이블이 가장 중요하므로)**: DataSource 가 있으면 탐지 훅이 동작하기 전에 각 테이블에 라이브러리가 쓰는 컬럼 전부로 `SELECT <컬럼들> FROM <테이블> WHERE 1=0` 을 실행한다.
  - 테이블·컬럼이 없음(SQL 문법 오류 계열: ORA-00942/ORA-00904, `BadSqlGrammarException`) → **aegis 비활성**: 필터·인터셉터는 아무 판정 없이 통과, Redis 호출 없음, 스케줄 작업(룰 갱신·차단 동기화·보관 삭제·재적재) 시작 안 함, 증적 쓰기 안 함, 운영 API 는 503 `DETECTION_INACTIVE`. ERROR 로그(빠진 테이블·컬럼 이름 포함) + 알림 `detectionInactive` 1회. 기동 자체는 성공(서비스는 정상 운영).
  - DB 접속 실패 등 판단 불가 → **활성으로 둔다**(fail-open, 증적은 폴백 파일) + WARN, 60초마다 다시 확인해 "테이블 없음"이 확정되면 그때 비활성으로 전환. 확인이 성공하면 재확인 중단.
  - 비활성은 재기동으로만 풀린다(테이블을 만든 뒤 재기동).
  - DataSource 자체가 없으면 지금처럼 로그 폴백으로 동작한다(라이브러리 단독 테스트용; 실서비스는 항상 DataSource 가 있다).
- `data-source` 지정 시 그 이름의 DataSource 빈만 쓴다. 미지정이고 DataSource 가 여러 개인데 Primary 가 없으면 기동 실패 메시지로 `detection.jdbc.data-source` 지정을 안내한다.

### 3.3 헤더 — 종류와 이름 모두 서비스별 설정

헤더는 세 용도로 나눈다.

```yaml
detection:
  identity:
    device-id-header: X-Device-Id     # DEVICE 차원 기준, HMAC 해시로만 저장
    required-headers:                 # R07: 하나라도 없거나 비면 위반
      - X-App-Version
      - X-Device-Os
      - X-Device-Id
    evidence-headers:                 # 증적에 함께 남길 헤더
      - X-App-Version
      - X-Device-Os
      - X-Os-Version
```
- 기존 `app-version-header`, `os-header`, `os-version-header` 설정은 제거한다(운영 배포 전). `ClientIdentity` 의 `appVersion/os/osVersion` 필드도 `evidence-headers` 값의 맵(`clientHeaders`)으로 바뀐다.
- 기본값 **(설계자 판단)**: `device-id-header: X-Device-Id`, `required-headers: []`, `evidence-headers: []`. 서비스마다 이름이 달라 기본 이름을 필수로 두면 다른 서비스의 모든 요청이 R07 위반이 되기 때문이다. `required-headers` 가 비면 R07 은 User-Agent 검사만 하고, 기동 시 INFO 로 알린다. 디바이스 헤더가 요청에 없으면 지금처럼 DEVICE 차원을 건너뛴다(필수로 하려면 `required-headers` 에 넣는다).
- R07 의 `headerExemptPaths`(헤더 검사 제외 경로)는 그대로 `required-headers` 검사에 적용된다.
- R07 위반 사유는 `MISSING_HEADER:<헤더이름>` (헤더 이름은 64바이트에서 자름).
- 증적: `EVENT` 테이블의 `APP_VERSION`, `OS`, `OS_VERSION` 컬럼을 없애고 `CLIENT_HEADERS VARCHAR2(1000)` 하나에 `{"X-App-Version":"5.2.1",...}` JSON 으로 저장. 값은 64바이트에서 자르고 제어 문자 제거. 전체가 1000바이트를 넘으면 뒤 항목부터 버리고 `"_truncated":true` 를 넣는다. `USER_AGENT` 컬럼은 그대로 둔다.
- 금지 헤더: `evidence-headers` 에 `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `device-id-header` 와 같은 이름(대소문자 무시)이 있으면 기동 실패. `required-headers` 에는 제한 없음(존재만 확인하고 값은 저장하지 않음).
- 운영 API 의 이벤트 조회 응답은 `appVersion/os/osVersion` 대신 `clientHeaders`(맵)를 준다.
- 폴백 파일·재적재 형식도 같은 필드로 바꾼다.

### 3.4 인증 연동 — 빈 1개 구현 또는 attribute

연동 지점은 **매 API 요청에서 기존 코드가 토큰을 검증해 암호화 CI 를 얻는 곳**이다(토큰 발급 시점이 아님). 로그인 요청에는 CI 가 없으므로 IP·DEVICE 차원만 판정되며 이는 의도된 동작이다.

- 새 확장점:
  ```java
  public interface EncryptedCiResolver {
      /** 인증된 요청의 암호화 CI, 없으면 null. 예외를 던지면 USER 차원을 건너뛴다(fail-open). */
      String resolve(HttpServletRequest request);
  }
  ```
- 기본 구현: 지금처럼 요청 attribute(`detection.identity.encrypted-ci-attribute`)를 읽는다.
- 호스트가 이 빈을 정의하면 그것을 쓴다. 예: Spring Security `SecurityContextHolder` 의 principal 에서 꺼내기, JWT claim 에서 꺼내기. 이 경우 기존 인증 코드는 그대로 둔다.
- USER 판정 인터셉터는 MVC 인터셉터이고 Spring Security 필터는 그보다 먼저 끝나므로, SecurityContext 기반 구현이면 인터셉터 순서 조정이 필요 없다. attribute 방식일 때만 "기존 인증 인터셉터보다 뒤" 순서가 필요하다(README 유지).
- README 에 예시 2개: (1) Spring Security principal, (2) 기존 JWT 필터에서 attribute 설정.

### 3.6 알림 연동 — 서비스가 직접 구현 (사용자 요청 2026-12-11)

탐지·차단·장애 같은 일이 생기면 서비스가 사내 알림 API 호출 등을 직접 구현할 수 있게 한다. 구현이 없으면 로그만 남기고 넘어간다.

- 확장점은 기존 `DetectionAlertNotifier` 인터페이스. 모든 메서드를 `default` 빈 구현으로 바꿔, 서비스는 필요한 것만 재정의한다.
- 알림 종류(메서드):
  - `detected(DetectionEvent event)` — **신규.** 증적으로 기록되는 탐지 이벤트마다(룰 임계 첫 초과, MONITOR 포함). 원문 CI·디바이스 ID 는 들어 있지 않다(해시만).
  - `blockStarted(...)` — 시스템 차단(임시·장기) 시작.
  - `manualBlockChanged(BlockRecord record, boolean released, String operator)` — **신규.** 운영 API 로 수동 차단·해제.
  - `ruleChanged(...)`, `redisUnavailable(...)`, `evidenceFallback(...)`, `adminAuditFailed(...)` — 기존.
  - `detectionInactive(String reason)` — **신규.** 3.2 의 테이블 확인 실패로 aegis 가 비활성이 됨.
- 서비스가 `DetectionAlertNotifier` 빈을 하나 이상 정의하면 라이브러리는 **로그 알림은 항상 남기고**, 서비스 구현은 **별도 스레드에서 비동기로** 호출한다(요청 스레드에서 사내 API 를 부르지 않기 위함).
  - 전용 데몬 스레드 1개, 큐 1000. 가득 차면 버리고 개수를 세어, 다음 WARN(60초당 1회)에 "버린 알림 N건"을 남긴다.
  - 서비스 구현이 던진 예외는 잡아서 WARN(60초당 1회, 알림 종류 포함)으로만 남긴다. 탐지·차단 동작에 영향 없음.
  - 하나의 알림이 오래 걸려도 큐만 밀릴 뿐 요청은 영향받지 않는다. 종료 시 큐에 남은 알림은 최대 5초까지 처리 후 버린다.
- 서비스 구현이 없으면 지금처럼 로그 알림(`LoggingAlertNotifier`, 60초 스로틀)만 동작한다.
- README 에 사내 API 호출 예시(RestClient, 타임아웃 설정 포함)를 둔다.

### 3.5 배포·패키지

- Gradle `maven-publish` 로 jar + sources jar + POM 배포. 저장소 URL·계정은 `~/.gradle/gradle.properties` 또는 환경변수에서 읽고 저장소에 두지 않는다.
- Spring 관련 의존성 버전은 Spring Boot BOM 을 따르고 강제 버전을 넣지 않는다(호스트의 3.5.x 버전을 따름). POM 에 Spring Boot 버전 고정 의존이 새지 않게 한다.
- 설정 메타데이터(`spring-configuration-metadata.json`)에 모든 `detection.*` 항목 설명·기본값 포함(IDE 자동완성).
- 패키지명: `kr.co.hectofinancial.common.detection` (사용자 결정 2026-12-11). 하위 패키지 구조(`engine`, `rule`, `block` …)는 그대로 옮긴다. 데모 앱은 `kr.co.hectofinancial.common.detection.demo` 가 아니라 별도 `kr.co.hectofinancial.demo` 로 둬서 컴포넌트 스캔에 라이브러리가 잡히지 않게 한다.
- groupId: `kr.co.hectofinancial.common` (사용자 결정 2026-12-11).
- artifactId: `aegis` (사용자 결정 2026-12-11) → 의존성 `kr.co.hectofinancial.common:aegis`. Gradle 모듈 디렉터리도 `detection-core` → `aegis` 로 바꾸고 README·설계서의 모듈 이름 언급을 맞춘다. 설정 접두어 `detection.*` 는 artifactId 와 무관하게 유지한다 **(설계자 판단)**: 기능을 직접 설명하고, 이름을 바꿔도 각 서비스 yml 이 흔들리지 않게 하기 위함.
- `demo-app` 은 새 방식(빈 이름 참조, 헤더 목록, `EncryptedCiResolver` 또는 attribute)으로 바꿔 참고 예제 겸 E2E 테스트로 유지. 데모의 `DetectionRedisNodes` 직접 정의 코드는 삭제.

## 4. 제약

- Spring Boot 3.5.x, **Java 21**(사용자 결정 2026-12-11; 라이브러리는 Java 21 바이트코드이므로 Java 21 이상에서 도는 서비스만 쓸 수 있다), 서블릿 MVC, WAR(JEUS) 배포.
- README 는 다른 개발자가 레포만 보고 적용할 수 있는 **가이드 문서** 형식으로 쓴다(사용자 요청 2026-12-11). Docker 사용 금지. 테스트는 내장 Redis + H2(Oracle 모드).
- 선행 설계의 보안 규칙 유지: 원문 CI·디바이스 ID 비저장, fail-open, `@EnableScheduling` 미사용, 호스트 빈 재정의 존중(`@ConditionalOnMissingBean`).
- `detection.web.defer-device-throttle` 기본값 `true` 유지(사용자 결정 2026-12-11).

## 5. 빌더에게 맡기는 것

- 테이블 이름 해석 객체의 이름과 위치, SQL 조립 방식.
- 인덱스 이름 규칙(30바이트 이내라는 조건만 지킬 것).
- `CLIENT_HEADERS` JSON 직렬화 방식(라이브러리 전용 ObjectMapper 사용 원칙은 유지).
- 기동 검증 메시지 문구(설정 키 이름과 빈 이름이 반드시 들어갈 것).
- README 이식 장(4장)을 새 설정 기준으로 다시 쓰기.
