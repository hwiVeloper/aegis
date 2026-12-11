# aegis 공통 라이브러리화 구현 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 탐지 모듈을 `kr.co.hectofinancial.common:aegis` jar 로 만들어, 어느 서비스든 의존성 추가 + yml(+ 필요 시 빈 1개)만으로 붙게 한다.

**Architecture:** 동작(룰·단계·Lua·증적)은 그대로 두고 "붙이는 면"만 바꾼다. Redis 는 호스트의 기존 Lettuce 연결 팩토리를 빈 이름으로 참조하고, 테이블 이름은 접두어·스키마 설정에서 한 객체가 만들어 모든 SQL 에 넘기며, 헤더는 용도별 목록 설정으로, 암호화 CI 는 `EncryptedCiResolver` 확장점으로 받는다. 마지막에 Maven 배포 설정과 데모·README 를 새 방식에 맞춘다.

**Tech Stack:** Java 21, Spring Boot 3.5.16 (plain modules, R40), Lettuce, Spring JDBC, Jackson, Gradle 8.14.4 `java-library` + `java-test-fixtures` + `maven-publish`, JUnit 5/AssertJ/Mockito, embedded-redis 1.4.4, H2 (Oracle 모드).

**Spec:** `docs/superpowers/specs/2026-12-11-detection-common-module-design.md` (선행: `docs/superpowers/specs/2026-12-10-automation-attack-detection-design.md`)

## Global Constraints

- Spring Boot **3.5.16**, Java **21**(toolchain 21, 사용자 결정 2026-12-11), Gradle wrapper **8.14.4**. Docker·Testcontainers 사용 금지. 테스트는 내장 Redis(`RedisTestSupport`) + H2(`DbTestSupport`, `MODE=Oracle`).
- 이 PC 에서 모든 Gradle 명령은 환경변수 `JAVA_HOME=C:/jdk-21` 와 `JAVA_TOOL_OPTIONS=-Djdk.net.unixdomain.tmpdir=E:/tmp` 를 붙여 실행한다(셸에 남은 JAVA_HOME 이 17 일 수 있음; 프로젝트 파일에는 넣지 않는다).
- Task 1 이후 루트 패키지 `kr.co.hectofinancial.common.detection`, 라이브러리 모듈 디렉터리 `aegis`, groupId `kr.co.hectofinancial.common`, artifactId `aegis`. 데모 패키지 `kr.co.hectofinancial.demo`.
- 설정 접두어는 `detection.*` 그대로.
- 원문 CI·디바이스 ID·`Authorization`/`Cookie`/`Set-Cookie`/`Proxy-Authorization` 값은 Redis·로그·DB·폴백 파일 어디에도 남기지 않는다. CI·디바이스 ID 는 HMAC-SHA256 hex 로만.
- 탐지 경로의 어떤 예외도 요청을 실패시키지 않는다(fail-open). 기동 실패는 "값이 있는데 잘못된 설정"에만 쓴다.
- `@EnableScheduling`/`@Scheduled` 금지(R19). 호스트 빈 재정의 존중(`@ConditionalOnMissingBean`).
- `detection.web.defer-device-throttle` 기본값 `true` 유지.
- 운영 배포 전이므로 기존 스키마·키·폴백 파일 형식과의 하위 호환은 만들지 않는다.
- 커밋 메시지 끝: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. `git add -A` 금지, `docs/architecture/` 는 커밋하지 않는다.
- 각 태스크 끝에서 `./gradlew clean test :demo-app:war` 가 통과하고 건너뛴 테스트 0.
- README 는 다른 개발자가 레포만 보고 적용할 수 있는 가이드 문서 형식(사용자 요청).

## Review Focus

1. **공유 연결:** 호스트 캐시와 같은 `LettuceConnectionFactory`(`shareNativeConnection=true`)를 쓸 때, 탐지 호출이 타임아웃으로 버려져도 같은 팩토리의 이후 일반 명령(GET/SET)이 정상이어야 한다 → Task 2 테스트.
2. **3개 팩토리 패턴:** 호스트에 `redisConnectionFactory`(VIP)·`redisConnectionFactory1/2` 가 다 있을 때 라이브러리는 목록에 적힌 이름만 쓰고 VIP 는 절대 건드리지 않는다. Boot 의 `RedisAutoConfiguration` 이 있어도 마찬가지 → Task 2 테스트.
3. **DataSource 여러 개:** Primary 없이 2개면 기동이 실패하고 메시지에 `detection.jdbc.data-source` 가 들어간다. 지정하면 그 빈만 쓴다 → Task 3 테스트.
4. **헤더 값 오염:** 줄바꿈·제어 문자·수 KB 값·한글 값이 들어와도 증적 저장이 깨지지 않고(1000바이트 이내, `_truncated`), 원문 디바이스 ID 가 증적에 남지 않는다 → Task 4 테스트.
5. **검증 안 된 CI:** 호스트의 `EncryptedCiResolver` 가 `Authorization` 헤더를 직접 파싱하는 구현이어도, 인증 전 단계(필터)에서는 호출되지 않아야 한다(위조 토큰으로 남의 CI 를 차단시키는 공격 방지) → Task 5 테스트.

---

### Task 1: 패키지·모듈·좌표 이름 변경

이름 변경과 Java 21 전환이다. 동작 변경 없음.

**Files:**
- Move: `detection-core/` → `aegis/` (`git mv`)
- Move: `aegis/src/{main,test,testFixtures}/java/com/example/detection/**` → `.../kr/co/hectofinancial/common/detection/**`
- Move: `demo-app/src/{main,test}/java/com/example/demo/**` → `.../kr/co/hectofinancial/demo/**`
- Modify: `settings.gradle` (`include 'aegis', 'demo-app'`, `rootProject.name = 'aegis-parent'`), `build.gradle`(`group = 'kr.co.hectofinancial.common'`, toolchain `JavaLanguageVersion.of(21)`), `demo-app/build.gradle`(`project(':aegis')`, `testFixtures(project(':aegis'))`)
- Modify: `aegis/src/main/resources/META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`
- Modify: 문자열로 클래스·패키지를 가리키는 곳 전부(`afterName`, 로거 이름, `application*.yml` 의 `logging.level.com.example…`, 테스트의 `@SpringBootApplication(scanBasePackages…)` 등)
- Modify: `README.md` 의 모듈·패키지 이름

- [ ] **Step 1:** `git mv` 로 디렉터리 이동, 모든 `package`/`import` 의 `com.example.detection` → `kr.co.hectofinancial.common.detection`, `com.example.demo` → `kr.co.hectofinancial.demo` 치환.
- [ ] **Step 2:** 남은 참조 검사. Run: `git grep -n "com\.example" -- ':!docs/superpowers'` Expected: 출력 없음.
- [ ] **Step 3:** Run: `./gradlew clean test :demo-app:war` Expected: BUILD SUCCESSFUL, aegis 383 + demo-app 11 테스트, 실패·건너뜀 0, `plain WAR ok`.
- [ ] **Step 4:** 컴파일 대상 확인 Run `javap -v` 로 `aegis` 클래스 하나의 `major version: 65`(Java 21).
- [ ] **Step 5:** Commit `refactor: rename to kr.co.hectofinancial.common:aegis, build on Java 21`

---

### Task 2: Redis — 기존 연결 팩토리 빈 이름 참조

**Files:**
- Create: `aegis/src/main/java/.../config/DetectionRedisAutoConfiguration.java`
- Create: `aegis/src/main/java/.../engine/NamedBeanRedisNodes.java`
- Modify: `engine/DetectionRedisNodes.java` (`readNode()` 삭제), `block/BlockRedisWriter.java` (`readHitCount`), `config/DetectionProperties.java` (`Redis`), `config/DetectionAutoConfiguration.java`, `config/DetectionBlockAutoConfiguration.java`, `META-INF/spring/…AutoConfiguration.imports`
- Modify (tests): `block/BlockTestSupport.java`, `engine/DualNodeEvaluatorIT.java`, demo `config/RedisNodesConfig.java` 의 `readNode()` 구현 삭제
- Test: `config/DetectionRedisAutoConfigurationTest.java`, `engine/SharedConnectionFactoryIT.java`, `block/BlockServiceIT.java`(적중 횟수)

**Interfaces:**
- Produces: `DetectionRedisNodes { List<NamedNode> writeNodes(); }` (메서드 1개). 프로퍼티 `detection.redis.write-connection-factories: List<String>` (기본 빈 목록), `detection.redis.key-prefix: String` (기본 `null` = 자동). 빈 `detectionKeyPrefix`(타입 `DetectionKeyPrefix`, record `String value()`) — 모든 키 접두어 사용처(`DetectionScriptRunner`, `BlockRedisWriter`, `RedisJobLock`)가 `props.getRedis().getKeyPrefix()` 대신 이 빈을 쓴다.

- [ ] **Step 1: 실패하는 테스트 작성** — `DetectionRedisAutoConfigurationTest` (ApplicationContextRunner, 내장 Redis 2대를 가리키는 `LettuceConnectionFactory` 3개를 `redisConnectionFactory`/`redisConnectionFactory1`/`redisConnectionFactory2` 로 등록):
  - `namesSelectWriteNodes`: `write-connection-factories=redisConnectionFactory1,redisConnectionFactory2` → `DetectionRedisNodes.writeNodes()` 의 이름이 `["redisConnectionFactory1","redisConnectionFactory2"]` 이고 팩토리가 그 빈과 동일 인스턴스.
  - `vipNeverUsed`: 위 설정에서 `redisConnectionFactory` 빈 인스턴스가 어떤 노드에도 없음.
  - `missingBeanFailsStartup`: `…=redisConnectionFactory1,nope` → 컨텍스트 실패, 메시지에 `nope` 과 `detection.redis.write-connection-factories` 포함.
  - `nonLettuceFailsStartup`: `LettuceConnectionFactory` 가 아닌 mock `RedisConnectionFactory` 빈 이름 지정 → 실패, 메시지에 빈 이름과 `LettuceConnectionFactory`.
  - `duplicateFailsStartup`: 같은 이름 2번 → 실패.
  - `unsetMeansDisabled`: 키 없음 → `DetectionRedisNodes`·`DetectionEngine` 빈 없음, 컨텍스트는 정상, 출력에 WARN `Redis 노드 미설정` 포함(`OutputCaptureExtension`).
  - `emptyMeansDisabled`: `…=` (빈 값) → 위와 동일.
  - `hostBeanWins`: 호스트가 `DetectionRedisNodes` 빈 정의 + 목록에 없는 이름 지정 → 기동 성공, 호스트 빈 사용, INFO `호스트 DetectionRedisNodes 사용`.
  - `singleNodeWarns`: 이름 1개 → 기동 성공, WARN `이중 쓰기 아님`.
  - `bufferingWarns`: `ClientOptions` 미설정 팩토리 → WARN 에 빈 이름과 `REJECT_COMMANDS` 포함. `disconnectedBehavior(REJECT_COMMANDS)` 로 만든 팩토리는 WARN 없음.
  - `keyPrefixFromAppName`: `spring.application.name=pay api` → `DetectionKeyPrefix.value()` 가 `det:pay_api:`. 이름 없음 → `det:`. `detection.redis.key-prefix=x:` → `x:`.
- [ ] **Step 2:** Run `./gradlew :aegis:test --tests '*DetectionRedisAutoConfigurationTest'` Expected: 컴파일 실패 또는 FAIL.
- [ ] **Step 3: 구현** —
  - 목록 바인딩은 `Binder` 로 읽는 커스텀 `Condition`(`OnWriteFactoriesConfigured`)으로 판정한다(`@ConditionalOnProperty` 는 인덱스형 목록을 못 본다).
  - `DetectionRedisAutoConfiguration` 은 `@AutoConfiguration(after = RedisAutoConfiguration.class, before = {DetectionAutoConfiguration.class, DetectionBlockAutoConfiguration.class, DetectionPurgeAutoConfiguration.class})`, 빈 `DetectionRedisNodes` 는 `@ConditionalOnMissingBean` + 위 조건. 이름 해석은 `BeanFactory.getBean(name, RedisConnectionFactory.class)` 로, 실패 시 `IllegalStateException` 에 설정 키·빈 이름을 넣는다.
  - 미설정 WARN·호스트 빈 INFO·단일 노드 WARN·버퍼링 WARN 은 `SmartInitializingSingleton` 하나에서 기동 시 1회 남긴다. 버퍼링 판정: `getClientConfiguration().getClientOptions()` 가 비었거나 `disconnectedBehavior != REJECT_COMMANDS`.
  - 키 접두어: `Environment` 의 `spring.application.name` 을 기동 시 1회 읽어 `[^A-Za-z0-9._-]` → `_`.
- [ ] **Step 4: 적중 횟수** — `BlockServiceIT` 에 `hitCountIsMaxOverWriteNodes`(노드1 `bh:` = 3, 노드2 = 5 → 동기화 후 `HIT_COUNT` 5), `hitCountSkipsDownNode`(노드2 정지 → 노드1 값 사용), `hitCountAllDownKeepsStored`(둘 다 실패 → 기존 `HIT_COUNT` 유지) 추가. `BlockRedisWriter.readHitCount` 를 모든 쓰기 노드 병렬 조회(`BoundedCalls`) 후 성공값 최댓값으로 바꾸고, 모두 실패하면 지금처럼 예외.
- [ ] **Step 5: 공유 연결** — `SharedConnectionFactoryIT`: `shareNativeConnection=true` 팩토리 2개를 노드로 쓰고, (a) 평가 100회 병렬 후 같은 팩토리로 `StringRedisTemplate` SET/GET 정상, (b) `CLIENT PAUSE 300` 으로 노드 타임아웃을 유발해 탐지 호출이 버려진 뒤 일시정지가 풀리면 같은 팩토리의 GET 이 1초 안에 정상 응답, (c) `RedisJobLock` 획득·해제가 공유 팩토리에서 정상.
- [ ] **Step 6:** Run `./gradlew clean test :demo-app:war` Expected: 전부 통과, 건너뜀 0.
- [ ] **Step 7:** Commit `feat(redis): reference host Lettuce factories by bean name; drop read node`

---

### Task 3: JDBC — 테이블 접두어·스키마·DataSource 선택

**Files:**
- Create: `config/DetectionJdbcAutoConfiguration.java`, `evidence/DetectionTables.java`(또는 빌더가 정한 공용 위치), `ops/DetectionSchemaCheck.java`, `ops/DetectionActivation.java`
- Modify(비활성 처리): `web/PreAuthDetectionFilter.java`, `web/PostAuthDetectionInterceptor.java`, `ops/DetectionScheduler.java` 를 등록하는 곳, `evidence/AsyncEvidenceWriter.java`, `admin/AdminAccessFilter.java`
- Modify: `admin/AdminAuditRepository.java`, `block/BlockRepository.java`, `block/BlockRecord.java`(주석), `evidence/EvidenceJdbcRepository.java`, `ops/EvidencePurgeJob.java`, `rule/JdbcRuleProvider.java`, `rule/RuleAdminService.java`, `rule/RuleJson.java`, 자동 구성 5개(Evidence/Rule/Block/Purge/Admin), `config/DetectionProperties.java`(`Jdbc`)
- Modify: `aegis/src/main/resources/detection/schema-oracle.sql` → 템플릿
- Modify: `testFixtures/.../support/DbTestSupport.java`, 테이블 이름을 쓰는 테스트들
- Test: `config/DetectionJdbcAutoConfigurationTest.java`, `evidence/DetectionTablesTest.java`, `evidence/PrefixedTablesIT.java`

**Interfaces:**
- Produces: `record DetectionTables(String event, String block, String rule, String ruleHist, String adminAudit)` + `static DetectionTables of(String schema, String prefix)`(검증 포함). `record DetectionDatabase(DataSource dataSource, DetectionTables tables)` 빈. 프로퍼티 `detection.jdbc.table-prefix`(기본 `DTC_`), `detection.jdbc.schema`(기본 빈 값), `detection.jdbc.data-source`(기본 빈 값). 저장소 생성자는 `DataSource` 대신(또는 함께) `DetectionTables` 를 받는다. `DbTestSupport.dataSource(String schema, String prefix)` 추가(같은 템플릿을 치환해 적용, 조합별 1회).
- 다른 JDBC 자동 구성은 `@ConditionalOnBean(DataSource.class)` 대신 `@ConditionalOnBean(DetectionDatabase.class)` + `after = DetectionJdbcAutoConfiguration.class`.

- [ ] **Step 1: 실패하는 테스트**
  - `DetectionTablesTest`: `of("", "TB_DTC_").event()` = `TB_DTC_EVENT`; `of("OWN", "TB_DTC_").ruleHist()` = `OWN.TB_DTC_RULE_HIST`; 접두어 `tb-x`, `1A`, `A;DROP`, 20자 접두어, 스키마 `a.b` → `IllegalArgumentException`, 메시지에 설정 키 포함; 19자 접두어는 통과.
  - `DetectionJdbcAutoConfigurationTest`: DataSource 1개 → 그 빈 사용; 2개 + `@Primary` → Primary; 2개 Primary 없음 → 기동 실패, 메시지에 `detection.jdbc.data-source`; `data-source=second` → `second` 인스턴스; 없는 이름 → 기동 실패; DataSource 0개 → `DetectionDatabase` 없음, 폴백 싱크 유지(기존 동작).
  - `PrefixedTablesIT`: `DbTestSupport.dataSource("", "TB_DTC_")` 로 증적 배치 저장·조회, 수동 차단·해제·동기화 조회, 룰 시드·변경·이력, 감사 기록, 보관 삭제가 모두 `TB_DTC_*` 에만 쓰는지(기본 `DTC_*` 테이블 행 수 불변). 스키마 지정 케이스 1개(`CREATE SCHEMA AEGIS_OWN` + `of("AEGIS_OWN","TB_")` 로 증적 저장·조회).
  - `DetectionSchemaCheckIT`(설계서 3.2, 사용자 결정): (a) 정상 스키마 → `DetectionActivation.isActive()` true. (b) `EVENT` 테이블 없음 → 기동 성공, `isActive()` false, ERROR 로그에 테이블 이름, `detectionInactive` 알림 1회, MockMvc 요청 600회가 모두 200(필터·인터셉터 통과)이고 두 Redis 노드에 `det:` 키 0개, 스케줄러에 작업 0개, 운영 API → 503 `DETECTION_INACTIVE`. (c) `EVENT` 에 라이브러리가 쓰는 컬럼 하나가 없는 스키마 → (b)와 동일하게 비활성, 로그에 컬럼 이름. (d) 첫 확인 때 접속 실패(연결을 던지는 DataSource 프록시) → 활성 유지 + WARN, 재확인(테스트용 짧은 주기)에서 테이블 없음 확정 → 비활성 전환; 재확인에서 정상 → 재확인 중단.
- [ ] **Step 2:** 실행해 실패 확인.
- [ ] **Step 3: 구현** — 모든 SQL 문자열을 `DetectionTables` 에서 받은 이름으로 조립(정적 상수 SQL 은 생성자에서 만드는 인스턴스 필드로). 검증 정규식 `[A-Za-z][A-Za-z0-9_$#]*`, 가장 긴 이름(`RULE_HIST`/`ADMIN_AUDIT`) 포함 30바이트 이하 → 접두어 최대 19자. 스키마 확인은 `SELECT <라이브러리가 쓰는 컬럼 전부> FROM <t> WHERE 1=0`, 탐지 훅·스케줄 작업이 시작되기 전에 1회. 문법 오류 계열(`BadSqlGrammarException`/`SQLSyntaxErrorException`)만 "없음"으로 확정, 그 외 예외는 판단 불가 → 활성 + 60초(`detection.jdbc.schema-recheck-ms`, 기본 60000) 재확인. `DetectionActivation` 하나를 필터·인터셉터·스케줄러·증적 쓰기·운영 API 가 확인한다. 비활성 전환 후 이미 시작된 스케줄 작업은 멈춘다. 알림은 이 태스크에서는 기존 `DetectionAlertNotifier` 에 `default void detectionInactive(String reason) {}` 만 추가해 호출한다(Task 7 이 나머지를 정리).
- [ ] **Step 4: DDL 템플릿** — 테이블 `${SCHEMA}${PREFIX}EVENT` 등(`${SCHEMA}` 는 `OWNER.` 또는 빈 문자열), 제약·인덱스 이름은 `${PREFIX}EV_PK`, `${PREFIX}EV_IX1`… 처럼 접미어 6자 이하. `APP_VERSION/OS/OS_VERSION` 은 Task 4 에서 바꾸므로 여기서는 손대지 않는다.
- [ ] **Step 5:** 검사 Run `git grep -n "DTC_" -- aegis/src/main/java` Expected: 기본값 `"DTC_"` 상수 한 곳만. (Task 4 가 EVENT 컬럼을 바꾸면 스키마 확인 컬럼 목록도 함께 바뀌어야 한다 — 컬럼 목록은 SQL 과 같은 곳에서 나오게 할 것.)
- [ ] **Step 6:** Run `./gradlew clean test :demo-app:war` Expected: 전부 통과.
- [ ] **Step 7:** Commit `feat(jdbc): configurable table prefix, schema and DataSource; inactive when tables are missing`

---

### Task 4: 헤더 — 종류·이름 서비스별 설정, 증적 `CLIENT_HEADERS`

**Files:**
- Create: `identity/ClientHeaders.java` (정제·JSON 직렬화)
- Modify: `config/DetectionProperties.java`(`Identity`: `appVersionHeader/osHeader/osVersionHeader` 삭제, `requiredHeaders`/`evidenceHeaders` 추가), `identity/ClientIdentity.java`, `identity/DefaultClientIdentityResolver.java`, `rule/ClientAnomalyRule.java`, `engine/DetectionEngine.java`(2곳), `evidence/DetectionEvent.java`, `evidence/EvidenceJdbcRepository.java`, `schema-oracle.sql`(EVENT 컬럼), 테스트들(`DetectionEngineTest`, `ClientAnomalyRuleTest`, `DefaultClientIdentityResolverTest`, `EvidenceTestData`, `SystemBlockRecordingIT`, `DetectionDecisionMetricsTest`, `DetectionAdminControllerIT`)
- Test: `identity/ClientHeadersTest.java`, `config/DetectionPropertiesTest.java`

**Interfaces:**
- Produces: `record ClientIdentity(String clientIp, String userHash, String deviceHash, Map<String,String> clientHeaders, List<String> missingHeaders, String userAgent)`. `clientHeaders` = `evidence-headers` 순서대로의 정제된 값(없는 헤더는 키 없음). `missingHeaders` = 없거나 공백인 `required-headers` 이름(설정 순서). `DetectionEvent` 의 `appVersion, os, osVersion` → `Map<String,String> clientHeaders`. 운영 API 이벤트 JSON 필드 `clientHeaders`.
- 프로퍼티 기본값: `device-id-header: X-Device-Id`, `required-headers: []`, `evidence-headers: []`.

- [ ] **Step 1: 실패하는 테스트**
  - `ClientHeadersTest`: 값 `"5.2.1\r\nX: y"` → 제어 문자 제거된 `"5.2.1X: y"`; 200바이트 한글 값 → UTF-8 64바이트 이하이며 글자 중간에서 잘리지 않음; 항목 30개 × 64바이트 → JSON 1000바이트 이하, 뒤 항목부터 빠지고 `"_truncated":"true"` 포함, 앞 항목 순서 유지; 빈 맵 → `null`(컬럼 NULL).
  - `DetectionPropertiesTest`: `evidence-headers` 에 `authorization`, `Cookie`, `SET-COOKIE`, `Proxy-Authorization`, `x-device-id`(= device-id-header, 대소문자 무시) 각각 → 기동 실패 메시지에 헤더 이름; 헤더 이름 `"X App"`(공백) → 실패; `required-headers` 에 `X-Device-Id` 는 허용.
  - `DefaultClientIdentityResolverTest`: required `[X-App-Version, X-Channel]`, 요청에 `X-App-Version` 만 → `missingHeaders == [X-Channel]`; evidence `[X-App-Version, X-Os-Version]` → `clientHeaders` 에 두 키(값 정제됨), 디바이스 ID 원문은 `clientHeaders` 에 없음.
  - `ClientAnomalyRuleTest`: `missingHeaders=[X-Channel]` → `MISSING_HEADER:X-Channel`; 비었으면 UA 검사만; `headerExemptPaths` 경로면 헤더 검사 생략; 헤더 이름이 64바이트 초과면 사유의 이름을 64바이트로 자름.
  - `EvidenceJdbcRepositoryIT`: `clientHeaders` 저장→조회 왕복 동일(순서 포함), 폴백 파일 → 재적재 왕복 동일.
  - `DetectionAdminControllerIT`: 이벤트 조회 JSON 에 `clientHeaders` 객체, `appVersion` 필드 없음.
- [ ] **Step 2:** 실행해 실패 확인.
- [ ] **Step 3: 구현** — 헤더 이름 검증은 RFC 7230 token `[!#$%&'*+.^_`|~0-9A-Za-z-]+`. 직렬화는 라이브러리 전용 ObjectMapper(R22). `required-headers` 가 비면 기동 시 INFO 1회. 스키마 `EVENT` 에서 `APP_VERSION, OS, OS_VERSION` 삭제, `CLIENT_HEADERS VARCHAR2(1000)` 추가.
- [ ] **Step 4:** Run `./gradlew clean test :demo-app:war` Expected: 전부 통과(데모 yml 은 Task 7 에서 바꾸므로 여기서는 데모 테스트가 기대하는 R07 동작이 유지되도록 데모 `application.yml` 에 `required-headers: [X-App-Version, X-Device-Os, X-Device-Id]` 만 우선 추가).
- [ ] **Step 5:** Commit `feat(identity): configurable required/evidence headers stored as CLIENT_HEADERS`

---

### Task 5: 인증 연동 — `EncryptedCiResolver`

**Files:**
- Create: `identity/EncryptedCiResolver.java`, `identity/AttributeEncryptedCiResolver.java`
- Modify: `identity/ClientIdentityResolver.java`, `identity/DefaultClientIdentityResolver.java`, `web/PreAuthDetectionFilter.java`, `config/DetectionAutoConfiguration.java`
- Modify: `aegis/build.gradle` (`testImplementation 'org.springframework.boot:spring-boot-starter-security'`)
- Test: `identity/DefaultClientIdentityResolverTest.java`, `web/SecurityContextCiIT.java`

**Interfaces:**
- Produces: `public interface EncryptedCiResolver { String resolve(HttpServletRequest request); }` — javadoc: "인증이 끝난 요청에서만 호출된다. 검증된 출처의 값만 돌려줄 것. 없으면 null, 예외 시 USER 차원을 건너뛴다." 기본 빈 `AttributeEncryptedCiResolver`(`@ConditionalOnMissingBean(EncryptedCiResolver.class)`, attribute 이름은 `detection.identity.encrypted-ci-attribute`).
- `ClientIdentityResolver` 에 `ClientIdentity resolvePreAuth(HttpServletRequest)` 추가: `default` 구현은 `resolve(req)` 결과에서 `userHash` 를 비운 것. `DefaultClientIdentityResolver` 는 이를 재정의해 `EncryptedCiResolver` 를 아예 호출하지 않는다. `PreAuthDetectionFilter` 는 `resolvePreAuth` 만 쓴다.

- [ ] **Step 1: 실패하는 테스트**
  - `DefaultClientIdentityResolverTest`: 호출 횟수를 세는 `EncryptedCiResolver` → `resolvePreAuth` 0회, `resolve` 1회; resolver 가 `RuntimeException` → `userHash == null`, 예외 전파 없음; `"ci-1"` → `userHash` 가 `SubjectHasher.hash("ci-1")`.
  - `SecurityContextCiIT`(MockMvc, starter-security, 탐지 자동 구성 + 내장 Redis): 테스트 `SecurityFilterChain` 이 `X-Test-Token` 헤더를 검증해 principal(`ci-A`)을 넣고, 호스트 빈 `EncryptedCiResolver` 는 `SecurityContextHolder` principal 을 반환. (a) 같은 토큰으로 R02 임계 초과 요청 → USER 차원 이벤트가 `SubjectHasher.hash("ci-A")` 로 기록, 인터셉터 순서 조정 설정 없음; (b) `Authorization` 헤더를 직접 파싱하는 악성 resolver 를 등록하고 인증 실패(401) 요청만 반복 → USER 차원 이벤트 0건, resolver 호출 0회.
- [ ] **Step 2:** 실행해 실패 확인.
- [ ] **Step 3:** 구현. resolver 예외는 `LogThrottle` 로 60초당 1회 WARN(값은 로그에 남기지 않음).
- [ ] **Step 4:** Run `./gradlew clean test :demo-app:war` Expected: 전부 통과.
- [ ] **Step 5:** Commit `feat(identity): EncryptedCiResolver extension point, never consulted before auth`

---

### Task 6: 배포 설정 · 설정 메타데이터

**Files:**
- Modify: `aegis/build.gradle`, `build.gradle`, Create: `gradle.properties`(`version=1.0.0-SNAPSHOT`)
- Modify: `config/DetectionProperties.java`(모든 필드 javadoc)
- Test: `config/ConfigurationMetadataTest.java`

- [ ] **Step 1: 실패하는 테스트** — `ConfigurationMetadataTest`: 클래스패스의 `META-INF/spring-configuration-metadata.json` 을 읽어 `detection.redis.write-connection-factories`, `detection.redis.key-prefix`, `detection.jdbc.table-prefix`, `detection.jdbc.schema`, `detection.jdbc.data-source`, `detection.identity.device-id-header`, `detection.identity.required-headers`, `detection.identity.evidence-headers`, `detection.identity.encrypted-ci-attribute`, `detection.web.defer-device-throttle` 각각에 비어 있지 않은 `description` 이 있는지, 그리고 `description` 이 없는 `detection.*` 항목이 0개인지 확인.
- [ ] **Step 2:** 실행해 실패 확인 후 javadoc 보강.
- [ ] **Step 3: 배포** — `maven-publish`: 발행물 `mavenJava`(`from components.java`, `withSourcesJar()`), test fixtures 변형은 발행에서 제외(`components.java.withVariantsFromConfiguration(configurations.testFixturesApiElements) { skip() }`, RuntimeElements 동일). POM: `dependencyManagement { generatedPomCustomization { enabled = false } }` + `versionMapping { usage('java-api') { fromResolutionResult() }; usage('java-runtime') { fromResolutionResult() } }`, `name/description`. 저장소: `aegisRepoUrl`/`aegisRepoUser`/`aegisRepoPassword` Gradle 속성 또는 `AEGIS_REPO_URL`/`AEGIS_REPO_USER`/`AEGIS_REPO_PASSWORD` 환경변수, URL 없으면 원격 저장소를 등록하지 않음(로컬 발행만 가능).
- [ ] **Step 4: 검증** — Run `./gradlew :aegis:generatePomFileForMavenJavaPublication :aegis:publishToMavenLocal` 후 `aegis/build/publications/mavenJava/pom-default.xml` 에 `<dependencyManagement>` 없음, 모든 `<dependency>` 에 `<version>` 있음, `embedded-redis`·`h2` 없음, groupId `kr.co.hectofinancial.common`, artifactId `aegis`. `~/.m2/repository/kr/co/hectofinancial/common/aegis/1.0.0-SNAPSHOT/` 에 jar·sources jar·pom 존재. 이 검사를 Gradle 태스크 `verifyPublication` 으로 만들어 `check` 에 연결.
- [ ] **Step 5:** Run `./gradlew clean test :demo-app:war :aegis:verifyPublication` Expected: 전부 통과.
- [ ] **Step 6:** Commit `build: publish aegis to the internal Maven repository with config metadata`

---

### Task 7: 알림 연동 — 서비스가 직접 구현하는 `DetectionAlertNotifier`

설계서 3.6. 구현이 없으면 로그만 남기고 넘어간다.

**Files:**
- Modify: `ops/DetectionAlertNotifier.java`(모든 메서드 `default` 빈 구현 + 신규 `detected`, `manualBlockChanged`), `ops/LoggingAlertNotifier.java`, `config/DetectionFallbackAutoConfiguration.java`/`DetectionAutoConfiguration.java`(등록 방식), 호출 지점: 증적 기록 경로(`DetectionEngine` → `DetectionEventSink`), `block/BlockService.java`(수동 차단·해제)
- Create: `ops/AsyncAlertDispatcher.java`, `ops/CompositeAlertNotifier.java`
- Test: `ops/AsyncAlertDispatcherTest.java`, `ops/AlertWiringTest.java`, `block/BlockServiceIT.java`(수동 알림)

**Interfaces:**
- Produces: 라이브러리 내부에서 쓰는 알림 빈은 하나(`CompositeAlertNotifier`, 빈 이름 `detectionAlertNotifier`): 항상 `LoggingAlertNotifier` + 서비스가 정의한 `DetectionAlertNotifier` 빈 전부(`ObjectProvider.orderedStream()`, 라이브러리 자신의 빈 제외)를 `AsyncAlertDispatcher` 로 감싼 것. 서비스가 빈을 정의해도 라이브러리 빈이 사라지지 않아야 하고, 라이브러리 클래스 주입이 모호해지지 않아야 한다(한정자 또는 전용 타입 주입).
- 프로퍼티: `detection.alert.queue-capacity`(1000), `detection.alert.shutdown-wait-ms`(5000).

- [ ] **Step 1: 실패하는 테스트**
  - `AsyncAlertDispatcherTest`: 서비스 구현은 호출 스레드가 아닌 `aegis-alert` 스레드에서 실행; 구현이 `RuntimeException` → 호출자에 전파 없음, WARN 1회(같은 종류 60초 내 반복 시 추가 WARN 없음); 큐 2로 만들고 첫 알림에서 블록시킨 상태로 5건 → 2건 대기, 나머지 버림, 블록 해제 후 다음 WARN 에 `버린 알림 3건`; 구현이 5초 넘게 걸려도 알림 호출은 10ms 안에 반환; 종료 시 남은 알림 처리 후 최대 `shutdown-wait-ms` 대기.
  - `AlertWiringTest`(ApplicationContextRunner): 서비스 빈 없음 → 로그만, 오류 없음; 서비스 빈 2개(`detected` 만 재정의, `blockStarted` 만 재정의) → 각각 자기 알림만 받음, 로그 알림도 계속; 서비스 빈이 있어도 `detectionAlertNotifier` 빈 존재.
  - 엔진 경로: MONITOR 룰 첫 초과 → `detected` 1회, 이벤트의 `subjectHash` 는 해시이고 원문 디바이스 ID 없음; 같은 윈도 반복 초과 → 추가 호출 없음(증적과 같은 빈도).
  - `BlockServiceIT`: 수동 차단 → `manualBlockChanged(record, false, operator)`, 해제 → `(…, true, operator)`.
  - Task 3 `DetectionSchemaCheckIT` 의 비활성 케이스가 `detectionInactive` 를 서비스 빈까지 전달하는지 검증 추가.
- [ ] **Step 2:** 실행해 실패 확인.
- [ ] **Step 3:** 구현. `LogThrottle` 재사용, `DisposableBean` 으로 종료.
- [ ] **Step 4:** Run `./gradlew clean test :demo-app:war` Expected: 전부 통과.
- [ ] **Step 5:** Commit `feat(alert): host-implemented DetectionAlertNotifier, called asynchronously`

---

### Task 8: 데모 앱 · README 가이드 문서

**Files:**
- Modify: demo `config/RedisNodesConfig.java` → 공통 모듈 패턴 재현: `LettuceConnectionFactory` 3개 `redisConnectionFactory`(VIP 역할)·`redisConnectionFactory1`·`redisConnectionFactory2`(쓰기, `REJECT_COMMANDS`), `DetectionRedisNodes` 빈 삭제
- Modify: `demo-app/src/main/resources/application.yml`, `application-local.yml`(`write-connection-factories`, `jdbc.table-prefix: TB_DTC_`, `identity.required-headers/evidence-headers`), `LocalInfraConfig`(H2 에 템플릿을 `TB_DTC_` 로 치환해 적용)
- Modify: demo 테스트(`AbstractE2E`, `EndToEndDetectionTest`, `FailedAuthDetectionTest`, `RedisFailoverE2ETest`), `attack.ps1`/`attack.sh` 헤더 이름이 바뀌었다면 맞춤
- Modify: `README.md` 가이드 문서로 전면 재작성

- [ ] **Step 1: 테스트** — `EndToEndDetectionTest` 에 `vipFactoryUntouched`(VIP 팩토리 키스페이스에 `det:` 키 0개), `eventsUseClientHeaders`(이벤트 조회에 `clientHeaders.X-App-Version`), `tablesArePrefixed`(H2 `TB_DTC_EVENT` 에 행 존재) 추가.
- [ ] **Step 2:** 데모 수정 후 Run `./gradlew clean test :demo-app:war` Expected: 전부 통과, `plain WAR ok`.
- [ ] **Step 3: README 를 가이드 문서로 전면 재작성** (사용자 요청: 다른 개발자가 레포만 보고 적용) — 목차: 1. aegis 란(요건·무엇을 막는지·요청 흐름) 2. 빠른 시작(5단계 체크리스트) 3. 설치(의존성·DDL) 4. 설정 레퍼런스(표: 키·기본값·설명) 5. 인증 연동 6. 알림 연동(`DetectionAlertNotifier` 예시: RestClient 로 사내 API 호출, 연결/읽기 타임아웃, 구현이 없으면 로그만) 7. 운영(MONITOR→ENFORCE, 운영 API, 비상 스위치) 8. 장애 시 동작(Redis·DB, 테이블 없음 → 비활성) 9. 문제 해결(기동 로그 메시지별 원인·조치) 10. 로컬 데모 실행 11. 라이브러리 배포. 다음 내용을 빠짐없이 포함: ① 의존성(Gradle·Maven 예시, `kr.co.hectofinancial.common:aegis:1.0.0-SNAPSHOT`) ② DDL 템플릿 치환 한 줄(PowerShell `-replace`, sh `sed`) ③ yml 전체 예시(Redis 빈 이름, 테이블 접두어·스키마·DataSource, 헤더 3종, hmac-secret 환경변수, server-id, trusted-proxies, 운영 API) ④ 인증 연동 두 방법(`EncryptedCiResolver` 로 SecurityContext/JWT claim 에서 꺼내기 예시 코드, attribute 방식과 인터셉터 순서) — "토큰 발급 시점이 아니라 매 요청의 토큰 검증 지점" 명시 ⑤ 기동 로그로 확인할 것(WARN/INFO 메시지 목록) ⑥ MONITOR → ENFORCE 단계 운영. 배포 명령(`publish`, 필요한 속성 이름) 추가.
- [ ] **Step 4:** 검사 Run `git grep -n "detection-core\|com\.example\|app-version-header\|readNode" -- README.md aegis demo-app` Expected: 출력 없음.
- [ ] **Step 5:** Commit `docs,demo: demo mirrors the common-module Redis pattern; README porting guide for aegis`
