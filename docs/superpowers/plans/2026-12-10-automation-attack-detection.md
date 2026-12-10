# 자동화 공격 · 봇/AI 에이전트 탐지·대응 모듈 구현 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 이중화 앱 서버 + 비동기화 Redis 2대 + Oracle 환경에서 자동화 공격과 봇/AI 에이전트 요청을 탐지하고 단계적으로 대응하며, 그 증적을 Oracle에 남기는 Spring Boot 탐지 모듈과 데모 앱을 만든다.

**Architecture:** 인증 전 서블릿 필터(IP·DEVICE)와 인증 후 HandlerInterceptor(USER)의 2단계 훅이 `DetectionEngine`을 호출한다. 엔진은 요청 하나의 모든 룰 판정·단계 상승·차단 확인을 하나의 Lua 스크립트로 묶어 Redis 쓰기 노드 2대에 Lettuce 비동기로 병렬 실행하고, 더 엄격한 결과를 채택한다. 증적은 메모리 큐 → Oracle 배치 INSERT(실패 시 파일 폴백), 룰·장기/수동 차단의 원본은 Oracle이다.

**Tech Stack:** Java 17, Spring Boot 3.5.16 (spring-boot-starter-web, -data-redis(Lettuce), -jdbc, -actuator), Oracle JDBC(ojdbc11), Jackson, JUnit 5, AssertJ, Mockito, Testcontainers(redis:7.2-alpine, gvenzl/oracle-free:23-slim-faststart), Gradle 8.14.4 멀티 모듈.

**Spec:** `docs/superpowers/specs/2026-12-10-automation-attack-detection-design.md`

## Amendment A1 (2026-12-10, 요청자 결정) — 아래 태스크 본문보다 우선한다

- **Docker를 어디에도 쓰지 않는다.** docker-compose, Testcontainers 모두 제거.
- **테스트용 Redis:** `com.github.codemonstur:embedded-redis`(testFixturesApi). `RedisTestSupport`가 JVM당 1회 빈 포트 2개로 `RedisServer` 2대를 띄우고 shutdown hook으로 내린다. Windows 바이너리가 없거나 EVAL/cjson이 동작하지 않으면 BLOCKED로 보고. `CLIENT PAUSE 500 ALL` 대신 `CLIENT PAUSE 500`. 노드 정지는 `RedisServer.stop()`.
- **테스트용 DB:** H2 Oracle 호환 모드(testFixturesApi `com.h2database:h2`), URL `jdbc:h2:mem:<이름>;MODE=Oracle;DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=TRUE`. `OracleTestSupport` 대신 `DbTestSupport`(DataSource + 스키마 적용 + truncateAll). `schema-oracle.sql`은 수정 없이 H2(Oracle 모드)와 실제 Oracle 양쪽에서 돌아야 한다.
- 통합 테스트는 여전히 건너뛰지 않고 실제로 실행되어야 한다.
- **배포 형태:** 실서비스는 **JEUS에 WAR 배포**. `demo-app`은 `war` 플러그인 + `ServletInitializer extends SpringBootServletInitializer` + `providedRuntime spring-boot-starter-tomcat`. `detection-core`는 WAR에 포함되는 일반 jar이며 내장 서버를 가정하지 않는다.
- **데모 로컬 실행:** `demo-app`의 `local` 프로파일에서 `LocalInfraConfig`(@Profile("local"))가 내장 Redis 2대 + H2를 프로세스 안에서 띄운다. 기본 프로파일은 외부 Redis 3연결과 DataSource(JNDI 또는 URL)를 설정에서 받는다. README에 JEUS 배포 메모 포함.
- **이 PC의 JDK 문제:** JDK 17 GA(17+35)는 한글이 든 임시 폴더 경로에서 파이프 생성에 실패한다. 모든 Gradle 명령은 환경변수 `JAVA_TOOL_OPTIONS=-Djdk.net.unixdomain.tmpdir=E:/tmp`를 붙여 실행한다(`E:/tmp` 존재). 프로젝트 파일에는 하드코딩하지 않고 README에만 적는다.

## Global Constraints

- Spring Boot **3.5.16**, Java **17**, Gradle wrapper **8.14.4** (로컬 캐시 `~/.gradle/wrapper/dists/gradle-8.14.4-bin`에 있음).
- 루트 패키지 `com.example.detection`. 모듈: `detection-core`(자동 구성 라이브러리), `demo-app`.
- 서블릿 기반 Spring MVC 전제(WebFlux 미지원).
- CI·디바이스 ID 원문/암호문은 Redis 키·로그·DB 어디에도 남기지 않는다. 항상 `HMAC-SHA256(비밀키)` hex로만 저장한다.
- 탐지 로직의 어떤 예외도 요청을 실패시키지 않는다(fail-open).
- Redis 키 접두사 `det:`, 모든 키에 TTL.
- 쓰기 노드당 Lua 실행 타임아웃 기본 **50ms**.
- 응답 코드: `RATE_LIMITED`(429), `TEMPORARILY_BLOCKED`(429), `BLOCKED`(403). `STEP_UP_REQUIRED`는 enum에만 예약.
- 차원별 자동 상승 상한: USER→`LONG_BLOCK`, IP→`TEMP_BLOCK`, DEVICE→`THROTTLE`.
- 룰 초기값(시드): R01 1초 10회, R02 1분 300회, R03 IP 1분 600회, R04 조회 API 1일 2,000회, R05 10분 서로 다른 ID 100개 또는 ±1 연속 20회, R06 최근 20회 간격 변동계수 < 0.1 & 평균 < 2초, R07 필수 헤더 누락/차단 UA.
- 단계 초기값: 1시간 내 위반 1회 WARN, 2~3회 THROTTLE, 4회 이상 TEMP_BLOCK(10분), 24시간 내 TEMP_BLOCK 3회 LONG_BLOCK(24시간).
- 증적 큐 10,000 / 배치 500건 또는 1초 / 보관 기본 365일. 룰 갱신 30초, 차단 동기화 60초.
- Docker Desktop이 실행 중이어야 통합 테스트가 돈다. 통합 테스트는 Docker 없을 때 건너뛰지 말고 실패해야 한다(`disabledWithoutDocker` 사용 금지).

## Review Focus

1. **Redis 한쪽 노드 다운/재시작** — 남은 노드 결과로 판정이 이어지고, 재시작된 노드의 0 카운트가 판정을 완화하지 않아야 한다. → Task 5 `oneNodeDown_usesSurvivor`, `restartedNodeWithZeroCounts_mergeKeepsStricter`.
2. **두 노드 모두 장애 / Lua 타임아웃** — 요청은 통과(fail-open), 알림 1회 이상, 응답 지연이 타임아웃 근처에서 끊겨야 한다. → Task 5 `bothNodesDown_failOpen`, Task 7 `engineThrows_requestPasses`.
3. **X-Forwarded-For 위조** — 신뢰 프록시가 아닌 곳에서 온 XFF는 무시해야 한다. → Task 2 `untrustedPeer_ignoresXff`, `spoofedLeftmostEntry_ignored`.
4. **웹뷰 요청의 필수 헤더 누락** — 예외 경로로 지정된 웹뷰 경로는 R07 헤더 검사를 받지 않아야 한다. → Task 3 `exemptPath_skipsHeaderCheck`.
5. **공격 중 증적 폭주** — 같은 윈도우에서 계속 초과해도 이벤트는 처음 1건만, 차단 중 요청은 이벤트 대신 hit 카운터만 올라가야 한다. → Task 4 `continuedExcess_notFirst`, `blocked_countsHitsOnly`.

---

## 파일 구조

```
settings.gradle, build.gradle, gradlew*, gradle/wrapper/*, docker-compose.yml, README.md, .gitignore
detection-core/
  build.gradle
  src/main/java/com/example/detection/
    core/        Dimension, Stage, RuleId, RuleMode, Action, ResponseCode
    config/      DetectionProperties, DetectionAutoConfiguration
    identity/    ClientIdentity, SubjectHasher, ClientIpResolver, ClientIdentityResolver, DefaultClientIdentityResolver
    rule/        RuleDefinition, RuleParams, RuleProvider, PropertiesRuleProvider, JdbcRuleProvider, RuleAdminService, ClientAnomalyRule, RequestPathMatcher
    engine/      CheckType, CheckSpec, SubjectCheck, EscalationPolicy, Violation, SubjectResult, NodeResult, MergedResult,
                 DetectionRedisNodes, NamedNode, DetectionScriptRunner, VerdictMerger, DualNodeEvaluator,
                 RequestInfo, Decision, DecisionPolicy, DetectionEngine, DetectionEventSink, BlockRecorder
    web/         PreAuthDetectionFilter, PostAuthDetectionInterceptor, DetectionResponseWriter, DetectionWebConfigurer
    evidence/    DetectionEvent, EvidenceJdbcRepository, EvidenceFallbackLog, AsyncEvidenceWriter, EvidenceReimporter
    block/       BlockRecord, BlockRepository, BlockRedisWriter, BlockService, BlockSyncJob
    admin/       DetectionAdminController, AdminAccessFilter, AdminAuditRepository, dto/*
    ops/         DetectionAlertNotifier, LoggingAlertNotifier, DetectionMetrics, RedisJobLock, EvidencePurgeJob
  src/main/resources/
    META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports
    detection/evaluate.lua
    detection/schema-oracle.sql
  src/testFixtures/java/com/example/detection/support/
                 RedisTestSupport(2 컨테이너), OracleTestSupport(싱글톤 컨테이너 + 스키마) — demo-app 테스트도 재사용
  src/test/java/com/example/detection/
                 각 패키지 테스트
demo-app/
  build.gradle
  src/main/java/com/example/demo/
    DemoApplication, config/RedisNodesConfig, auth/FakeAuthFilter, api/DemoController
  src/main/resources/application.yml
  src/test/java/com/example/demo/EndToEndDetectionTest.java
  scripts/attack.sh
```

---

### Task 1: 프로젝트 골격 + 설정 바인딩

**Files:**
- Create: `settings.gradle`, `build.gradle`, `.gitignore`, `docker-compose.yml`, `detection-core/build.gradle`, `demo-app/build.gradle`, gradle wrapper 파일
- Create: `detection-core/src/main/java/com/example/detection/core/{Dimension,Stage,RuleId,RuleMode,Action,ResponseCode}.java`
- Create: `detection-core/src/main/java/com/example/detection/config/DetectionProperties.java`, `DetectionAutoConfiguration.java`, `AutoConfiguration.imports`
- Test: `detection-core/src/test/java/com/example/detection/config/DetectionPropertiesTest.java`

**Interfaces:**
- Produces:
  - `enum Dimension { USER, DEVICE, IP; String prefix() }` → `"U:"`, `"D:"`, `"I:"`
  - `enum Stage { NORMAL(0), WARN(1), THROTTLE(2), TEMP_BLOCK(3), LONG_BLOCK(4), MANUAL_BLOCK(5); int level(); static Stage ofLevel(int); boolean isBlock() }` — `isBlock()`은 TEMP/LONG/MANUAL에서 true
  - `enum RuleId { R01, R02, R03, R04, R05, R06, R07 }`
  - `enum RuleMode { MONITOR, ENFORCE }`
  - `enum Action { ALLOW, WARN, THROTTLE, TEMP_BLOCK, LONG_BLOCK, MANUAL_BLOCK, REJECT, MONITOR_ONLY; static Action fromStage(Stage s) }` — NORMAL→ALLOW, WARN→WARN, THROTTLE→THROTTLE, TEMP_BLOCK→TEMP_BLOCK, LONG_BLOCK→LONG_BLOCK, MANUAL_BLOCK→MANUAL_BLOCK
  - `enum ResponseCode { RATE_LIMITED(429), TEMPORARILY_BLOCKED(429), BLOCKED(403), STEP_UP_REQUIRED(401); int status() }`
  - `@ConfigurationProperties("detection") DetectionProperties` — 아래 필드와 기본값(중첩 static class, getter/setter):
    - `enabled=true`, `forceMonitor=false`, `serverId=`(빈 값이면 호스트명), `hmacSecret`(필수, 빈 값이면 기동 실패)
    - `identity`: `encryptedCiAttribute="detection.encryptedCi"`, `appVersionHeader="X-App-Version"`, `osHeader="X-Device-Os"`, `osVersionHeader="X-Os-Version"`, `deviceIdHeader="X-Device-Id"`, `trustedProxies=[]`(CIDR)
    - `redis`: `nodeTimeoutMs=50`, `keyPrefix="det:"`
    - `escalation`: `throttleAt=2`, `tempBlockAt=4`, `violationWindowSeconds=3600`, `tempBlockSeconds=600`, `longBlockAfterTemps=3`, `tempCountWindowSeconds=86400`, `longBlockSeconds=86400`
    - `exclusions`: `paths=["/actuator/**","/error"]`, `ips=[]`, `subjectHashes=[]`
    - `rules`: `Map<RuleId, RuleSeed>` — `RuleSeed{enabled=true, mode=MONITOR, threshold, windowSeconds, params(RuleParams)}`; 기본값은 Global Constraints의 룰 초기값과 같게 코드에 둔다. **초기 모드는 전부 MONITOR**(스펙: 모니터링으로 시작해 튜닝).
    - `evidence`: `queueCapacity=10000`, `batchSize=500`, `flushIntervalMs=1000`, `fallbackFile="logs/detection-evidence.log"`, `retentionDays=365`
    - `schedule`: `ruleRefreshMs=30000`, `blockSyncMs=60000`
    - `admin`: `enabled=true`, `basePath="/internal/detection"`, `apiKey`, `allowedIps=[]`

- [ ] **Step 1: git init + Gradle wrapper 생성**

Run: `git init && "$HOME/.gradle/wrapper/dists/gradle-8.14.4-bin/92wwslzcyst3phie3o264zltu/gradle-8.14.4/bin/gradle" wrapper --gradle-version 8.14.4`
Expected: `gradlew`, `gradle/wrapper/gradle-wrapper.properties` 생성. `.gitignore`에 `build/`, `.gradle/`, `logs/`, `*.iml`, `.idea/`.

- [ ] **Step 2: 빌드 스크립트 작성**

루트 `build.gradle`: `org.springframework.boot` 3.5.16 `apply false`, `io.spring.dependency-management` 1.1.7, 서브프로젝트 공통 Java 17 toolchain, JUnit Platform. `detection-core`는 `java-library` + **`java-test-fixtures`** + Boot BOM(`mavenBom SpringBootPlugin.BOM_COORDINATES`), 의존성: `spring-boot-starter-web`, `-data-redis`, `-jdbc`, `-actuator`(Micrometer 필요), `spring-boot-configuration-processor`(annotationProcessor), `com.oracle.database.jdbc:ojdbc11`(runtimeOnly), 테스트: `spring-boot-starter-test`, testFixturesApi: `org.testcontainers:junit-jupiter`, `org.testcontainers:oracle-free`, `spring-boot-starter-data-redis`, `spring-boot-starter-jdbc`. `demo-app`은 Boot 플러그인 + `implementation project(':detection-core')` + `testImplementation testFixtures(project(':detection-core'))`.
Boot 3.5.16 의존성 해석에 실패하면 멈추고 보고한다(다른 버전으로 임의 변경 금지).
`docker-compose.yml`: `redis-1`(redis:7.2-alpine, 6381:6379), `redis-2`(6382:6379), `oracle`(gvenzl/oracle-free:23-slim-faststart, 1521:1521, `ORACLE_PASSWORD=oracle`, `APP_USER=detection`, `APP_USER_PASSWORD=detection`).

- [ ] **Step 3: 실패하는 테스트 작성**

```java
@Test void bindsDefaults() {
  new ApplicationContextRunner()
    .withUserConfiguration(EnableProps.class)
    .withPropertyValues("detection.hmac-secret=s")
    .run(ctx -> {
      DetectionProperties p = ctx.getBean(DetectionProperties.class);
      assertThat(p.getRedis().getNodeTimeoutMs()).isEqualTo(50);
      assertThat(p.getEscalation().getTempBlockAt()).isEqualTo(4);
      assertThat(p.getRules().get(RuleId.R01).getThreshold()).isEqualTo(10);
      assertThat(p.getRules().get(RuleId.R01).getWindowSeconds()).isEqualTo(1);
      assertThat(p.getRules().get(RuleId.R03).getThreshold()).isEqualTo(600);
      assertThat(p.getRules().values()).allMatch(r -> r.getMode() == RuleMode.MONITOR);
    });
}
@Test void overridesRuleThreshold() { /* detection.rules.R02.threshold=500 → 500 */ }
@Test void stageOfLevelRoundTrips() { for (Stage s : Stage.values()) assertThat(Stage.ofLevel(s.level())).isEqualTo(s); }
```

- [ ] **Step 4: 실패 확인** — Run: `./gradlew :detection-core:test --tests '*DetectionPropertiesTest'` → 컴파일 실패.
- [ ] **Step 5: enum·`DetectionProperties` 구현**, `DetectionAutoConfiguration`은 `@AutoConfiguration @EnableConfigurationProperties(DetectionProperties.class) @ConditionalOnProperty(prefix="detection", name="enabled", matchIfMissing=true)`로 비워 둔다(이후 태스크가 빈을 추가).
- [ ] **Step 6: 통과 확인** — 같은 명령 → PASS. `./gradlew build -x test` 성공.
- [ ] **Step 7: Commit** — `git add -A && git commit -m "chore: scaffold detection-core and demo-app modules"`

---

### Task 2: 호출 주체 식별

**Files:**
- Create: `identity/{ClientIdentity,SubjectHasher,ClientIpResolver,ClientIdentityResolver,DefaultClientIdentityResolver}.java`
- Test: `identity/SubjectHasherTest.java`, `ClientIpResolverTest.java`, `DefaultClientIdentityResolverTest.java`

**Interfaces:**
- Consumes: `DetectionProperties.Identity`, `Dimension`
- Produces:
  - `record ClientIdentity(String clientIp, String userHash, String deviceHash, String appVersion, String os, String osVersion, String userAgent)` — `userHash`/`deviceHash`는 null 가능. `Optional<String> subjectKey(Dimension d)` → `d.prefix()+값`, 값이 null이면 empty. `boolean hasUser()`, `boolean hasDevice()`.
  - `final class SubjectHasher { SubjectHasher(String secret); String hash(String raw) }` — HMAC-SHA256 소문자 hex 64자. `raw`가 null/blank면 null.
  - `final class ClientIpResolver { ClientIpResolver(List<String> trustedProxyCidrs); String resolve(HttpServletRequest req) }`
  - `interface ClientIdentityResolver { ClientIdentity resolve(HttpServletRequest req) }`
  - `class DefaultClientIdentityResolver implements ClientIdentityResolver` — 암호화 CI는 `req.getAttribute(encryptedCiAttribute)`(String), 나머지는 설정 헤더명, UA는 `User-Agent`.

`ClientIpResolver` 알고리즘: `remoteAddr`가 신뢰 CIDR에 없으면 `remoteAddr` 반환(XFF 무시). 있으면 `X-Forwarded-For`를 콤마로 나눠 **오른쪽부터** 보며 신뢰 CIDR이 아닌 첫 IP 반환. 모두 신뢰 대역이면 가장 왼쪽 값. IPv4/IPv6 CIDR 매칭은 `InetAddress` 바이트 마스크로 구현(외부 라이브러리 금지).

- [ ] **Step 1: 실패하는 테스트 작성**

```java
// SubjectHasherTest
@Test void sameInputSameHash() { var h = new SubjectHasher("k"); assertThat(h.hash("ci")).isEqualTo(h.hash("ci")).hasSize(64); }
@Test void differentSecretDifferentHash() { assertThat(new SubjectHasher("a").hash("ci")).isNotEqualTo(new SubjectHasher("b").hash("ci")); }
@Test void blankReturnsNull() { assertThat(new SubjectHasher("k").hash(" ")).isNull(); }

// ClientIpResolverTest  (trusted = 10.0.0.0/8)
@Test void untrustedPeer_ignoresXff()  // remote 203.0.113.9, XFF "1.1.1.1" → "203.0.113.9"
@Test void trustedPeer_takesRightmostUntrusted()  // remote 10.0.0.5, XFF "1.1.1.1, 198.51.100.7, 10.0.0.9" → "198.51.100.7"
@Test void spoofedLeftmostEntry_ignored()  // remote 10.0.0.5, XFF "6.6.6.6, 198.51.100.7" → "198.51.100.7"
@Test void noTrustedProxiesConfigured_usesRemoteAddr()
@Test void ipv6Cidr_matches()  // trusted fd00::/8, remote fd00::1, XFF "2001:db8::1" → "2001:db8::1"

// DefaultClientIdentityResolverTest
@Test void resolvesHashedUserAndDevice()  // attribute "enc-ci", header X-Device-Id "dev1" → userHash == hasher.hash("enc-ci"), deviceHash == hasher.hash("dev1"), 원문은 어떤 필드에도 없음
@Test void preAuth_noAttribute_userHashNull()
@Test void subjectKey_prefixes()  // subjectKey(USER) == "U:"+userHash, subjectKey(IP) == "I:"+ip
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests 'com.example.detection.identity.*'` → FAIL
- [ ] **Step 3: 구현** (위 시그니처)
- [ ] **Step 4: 통과 확인** — 같은 명령 → PASS
- [ ] **Step 5: Commit** — `feat(identity): resolve hashed subject identity and trusted client IP`

---

### Task 3: 룰 모델, 경로 매칭, R07 비정상 클라이언트

**Files:**
- Create: `rule/{RuleParams,RuleDefinition,RuleProvider,PropertiesRuleProvider,RequestPathMatcher,ClientAnomalyRule}.java`
- Test: `rule/RequestPathMatcherTest.java`, `ClientAnomalyRuleTest.java`, `PropertiesRuleProviderTest.java`

**Interfaces:**
- Consumes: `DetectionProperties.rules`, `ClientIdentity`, `RuleId`, `RuleMode`
- Produces:
  - `record RuleParams(List<String> pathPatterns, String idVariable, Integer seqThreshold, Integer samples, Double cvThreshold, Long maxMeanMs, List<String> userAgentPatterns, List<String> headerExemptPaths)` — 해당 없는 필드는 null. Jackson 직렬화 가능(Task 9에서 JSON 컬럼).
  - `record RuleDefinition(RuleId id, boolean enabled, RuleMode mode, long threshold, long windowSeconds, RuleParams params)`; `boolean enforce(boolean forceMonitor)` → `enabled && mode==ENFORCE && !forceMonitor`
  - `interface RuleProvider { RuleDefinition get(RuleId id); List<RuleDefinition> all(); }`
  - `class PropertiesRuleProvider implements RuleProvider` — `DetectionProperties.rules`에서 생성(Task 9에서 DB 시드용으로도 사용).
  - `final class RequestPathMatcher { boolean matches(List<String> patterns, String path); Optional<String> extract(List<String> patterns, String path, String variable) }` — Spring `PathPatternParser` 사용, 패턴은 생성 시 캐시.
  - `final class ClientAnomalyRule { ClientAnomalyRule(RequestPathMatcher m); Optional<String> check(ClientIdentity id, String path, RuleDefinition r07) }` — 반환값은 사유 문자열: `"MISSING_HEADER:APP_VERSION"`, `"MISSING_HEADER:OS"`, `"MISSING_HEADER:DEVICE_ID"`, `"BAD_UA:<매칭 패턴>"`. UA 패턴은 대소문자 무시 부분 일치. `path`가 `headerExemptPaths`에 맞으면 헤더 검사만 건너뛰고 UA 검사는 한다. `r07.enabled()==false`면 empty.

R07 기본 `userAgentPatterns`: `curl`, `python-requests`, `python-urllib`, `Go-http-client`, `Java-http-client`, `Apache-HttpClient`, `HeadlessChrome`, `Selenium`, `Playwright`, `Puppeteer`, `PhantomJS`, `wget`, `Scrapy`. (앱이 쓰는 okhttp는 넣지 않는다.)

- [ ] **Step 1: 실패하는 테스트 작성**

```java
// RequestPathMatcherTest
@Test void extractsIdVariable() { assertThat(m.extract(List.of("/api/accounts/{id}"), "/api/accounts/123", "id")).contains("123"); }
@Test void noMatch_empty()
@Test void wildcard_matches() { assertThat(m.matches(List.of("/api/accounts/**"), "/api/accounts/1/tx")).isTrue(); }

// ClientAnomalyRuleTest
@Test void missingAppVersion_flagged()       // → "MISSING_HEADER:APP_VERSION"
@Test void curlUa_flagged()                   // UA "curl/8.4.0" → "BAD_UA:curl"
@Test void headlessChromeCaseInsensitive()    // UA "Mozilla/5.0 ... headlesschrome/120" → "BAD_UA:HeadlessChrome"
@Test void exemptPath_skipsHeaderCheck()      // headerExemptPaths ["/web/**"], 헤더 전부 없음, path "/web/home", 정상 UA → empty
@Test void exemptPath_stillChecksUa()         // 위와 같지만 UA "python-requests/2.31" → "BAD_UA:python-requests"
@Test void normalApp_passes()
@Test void disabled_passes()

// PropertiesRuleProviderTest
@Test void allSevenRulesPresent() { assertThat(provider.all()).extracting(RuleDefinition::id).containsExactlyInAnyOrder(RuleId.values()); }
@Test void enforce_falseWhenForceMonitor()
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests 'com.example.detection.rule.*'` → FAIL
- [ ] **Step 3: 구현**
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(rule): rule model, path matcher, and abnormal client rule (R07)`

---

### Task 4: 판정 Lua 스크립트 + 단일 노드 실행기

**Files:**
- Create: `engine/{CheckType,CheckSpec,SubjectCheck,EscalationPolicy,Violation,SubjectResult,NodeResult,DetectionScriptRunner}.java`
- Create: `detection-core/src/main/resources/detection/evaluate.lua`
- Create: `detection-core/src/testFixtures/java/com/example/detection/support/RedisTestSupport.java`
- Test: `engine/DetectionScriptRunnerIT.java`

**Interfaces:**
- Consumes: `Dimension`, `Stage`, `RuleId`
- Produces:
  - `enum CheckType { RATE, ENUM, INTERVAL, FLAG }`
  - `record CheckSpec(RuleId rule, CheckType type, boolean enforce, long threshold, long windowSeconds, String value, Integer seqThreshold, Integer samples, Double cvThreshold, Long maxMeanMs)` — `value`는 ENUM의 ID, 나머지 타입은 null.
  - `record SubjectCheck(String subjectKey, Dimension dimension, Stage cap, List<CheckSpec> checks)`
  - `record EscalationPolicy(int throttleAt, int tempBlockAt, long violationWindowSeconds, long tempBlockSeconds, int longBlockAfterTemps, long tempCountWindowSeconds, long longBlockSeconds)`; `static EscalationPolicy from(DetectionProperties.Escalation)`
  - `record Violation(RuleId rule, boolean enforce, boolean first, double observed, double threshold)`
  - `record SubjectResult(String subjectKey, Stage blockedStage, long blockTtlMs, Stage prevStage, Stage stage, Stage shadowStage, List<Violation> violations)` — `blockedStage`는 요청 시점에 이미 차단 중이면 그 단계, 아니면 `NORMAL`.
  - `record NodeResult(String nodeName, List<SubjectResult> subjects)`
  - `class DetectionScriptRunner { DetectionScriptRunner(ObjectMapper om, String keyPrefix, Executor executor); CompletableFuture<NodeResult> run(NamedNode node, long nowMs, List<SubjectCheck> checks, EscalationPolicy p) }`
  - `record NamedNode(String name, RedisConnectionFactory factory)` (이 태스크에서 생성, Task 5의 `DetectionRedisNodes`가 사용)

**실행 방식:** `run`은 호출 스레드를 절대 블로킹하지 않는다 — 연결 획득을 포함한 전 과정을 생성자에서 받은 전용 `Executor`(데몬 스레드 풀, 기본 크기 8)에서 시작하고, 동기 예외는 실패한 future로 바꾼다. `factory`가 `LettuceConnectionFactory`여야 한다(아니면 `IllegalStateException`). `factory.getConnection().getNativeConnection()`을 `RedisClusterAsyncCommands<byte[],byte[]>`로 캐스팅해 `evalsha(sha, ScriptOutputType.VALUE, new byte[0][], argJsonBytes)` 호출. `RedisNoScriptException`이면 `eval`로 1회 재시도. SHA는 스크립트 로드 시 계산해 캐시. 반환은 `RedisFuture` → `toCompletableFuture()` → JSON 파싱. **cjson은 빈 테이블을 `{}`로 인코딩하므로 `violations`가 객체면 빈 리스트로 취급**한다. 스크립트는 KEYS를 쓰지 않고 내부에서 키를 만든다(단일 인스턴스 전제, 클러스터 아님).

**Lua 입력(ARGV[1], JSON):** `{"now":ms,"prefix":"det:","esc":{EscalationPolicy 필드},"subjects":[{"key","cap":level,"checks":[{rule,type,enforce,threshold,window,value,seq,samples,cv,maxMean}]}]}`
**Lua 출력(JSON):** `{"subjects":[{"key","blocked":level,"blockTtl":ms,"prev":level,"stage":level,"shadow":level,"violations":[{rule,enforce,first,observed,threshold}]}]}`

**Lua 알고리즘 (주체마다):**
1. `blk = GET prefix.."blk:"..key`. 있으면 `INCR prefix.."bh:"..key`(TTL = 블록 PTTL과 동일하게 PEXPIRE), `blocked=blk`, `blockTtl=PTTL`, `stage=prev=blk` 로 반환하고 **카운팅 생략**.
2. `vc = GET "vc:"..key` (없으면 0) → `prev = stageOf(vc)`, 여기서 `stageOf(n) = n==0 → 0, n<throttleAt → 1, n<tempBlockAt → 2, else → 3`.
3. 각 check:
   - **RATE**: `k = "r:"..rule..":"..key..":"..floor(now/1000/window)`; `c = INCR k`; c==1이면 `PEXPIRE k window*1000+1000`. `c > threshold`면 위반, `first = (c == threshold+1)`, observed=c.
   - **ENUM**: (a) `h = "e:"..rule..":"..key..":"..floor(now/1000/window)`; `PFADD h value`; 신규면 `PEXPIRE`; `d = PFCOUNT h`; `d > threshold`면 위반, first는 `SET "ef:"..h 1 NX PX window*1000` 성공 여부. (b) `value`가 정수면 `HGET "es:"..key last`와 비교해 차이가 ±1이면 `streak+1`, 아니면 1; `HSET`, `PEXPIRE window*1000`. `streak >= seq`면 위반(observed=streak, threshold=seq), first = `streak == seq`. (a)(b) 둘 다 걸리면 위반 2건으로 반환.
   - **INTERVAL**: `l = "iv:"..key`; `LPUSH l now`; `LTRIM l 0 samples`; `PEXPIRE l 600000`. 길이가 `samples+1` 미만이면 통과. 간격 `samples`개의 평균 μ, 표준편차 σ, `cv = σ/μ`(μ==0이면 cv=0). `μ < maxMean && cv < cvThreshold`면 위반(observed=cv, threshold=cvThreshold), first = `SET "ivf:"..key 1 NX PX window*1000` 성공 여부.
   - **FLAG**: 항상 위반(observed=1, threshold=0), first = `SET "f:"..rule..":"..key 1 NX PX window*1000` 성공 여부.
4. 위반 중 `first && enforce`인 건수 n만큼 `vc = INCRBY "vc:"..key n`(신규면 `EXPIRE violationWindow`). `first && !enforce` 건수 m만큼 `INCRBY "mvc:"..key m`(EXPIRE 동일).
5. `stage = min(stageOf(vc), cap)`, `shadow = min(stageOf(mvc), cap)`.
6. 이번 요청에서 n>0이고 `stage == 3(TEMP_BLOCK)`이면: `SET "blk:"..key 3 PX tempBlock*1000`, `tc = INCR "tc:"..key`(신규면 `EXPIRE tempCountWindow`). `tc >= longBlockAfterTemps && cap >= 4`면 `SET "blk:"..key 4 PX longBlock*1000`, `stage = 4`.
7. 결과 반환 (`blocked=0`, `blockTtl=0`).

- [ ] **Step 1: `RedisTestSupport` 작성** — `static GenericContainer<?> REDIS_A, REDIS_B`(redis:7.2-alpine, 6379 노출, 클래스 로딩 시 1회 start), `static NamedNode node(GenericContainer<?>)`(새 `LettuceConnectionFactory` + `afterPropertiesSet()`), `static void flushAll()`.

- [ ] **Step 2: 실패하는 테스트 작성** (`DetectionScriptRunnerIT`, `@BeforeEach flushAll()`, policy = 기본값, 시계는 테스트가 `now`를 직접 지정)

```java
@Test void rate_firstCrossingOnly() {
  // R01 RATE threshold 10 window 1, enforce=true, 같은 now로 12회 실행
  // 11번째: violations=[R01 first=true observed=11], stage=WARN
  // 12번째: violations=[R01 first=false observed=12], stage=WARN
}
@Test void continuedExcess_notFirst()          // 위와 같은 의도: 같은 윈도우 내 초과 반복 시 first=false만 나옴
@Test void escalation_warnThrottleTemp() {
  // 서로 다른 윈도우(now += 1000)에서 매번 11회씩 → 위반 1회째 WARN, 2회째 THROTTLE, 3회째 THROTTLE, 4회째 TEMP_BLOCK
}
@Test void blocked_countsHitsOnly() {
  // TEMP_BLOCK 이후 요청 → blockedStage=TEMP_BLOCK, blockTtlMs in (0, 600000], violations 비어 있음,
  // GET det:bh:U:x == 요청 수, det:r:* 카운터 증가 없음
}
@Test void longBlock_afterThreeTemps()          // 블록 키를 DEL로 지워 가며 TEMP 3회 유발 → stage=LONG_BLOCK, PTTL ≈ 86400000
@Test void cap_deviceNeverBlocks()              // cap=THROTTLE, 위반 10회 → stage=THROTTLE, det:blk 키 없음
@Test void cap_ipStopsAtTemp()                  // cap=TEMP_BLOCK, TEMP 3회 유발 → LONG 아님
@Test void monitor_shadowOnly()                 // enforce=false 위반 4회 → stage=NORMAL, shadowStage=TEMP_BLOCK, 블록 키 없음
@Test void enum_distinctOverThreshold()         // threshold 100, 서로 다른 value 101개 → 101번째 first=true
@Test void enum_sequentialStreak()              // seq 20, value 1..20 → 20번째 위반 observed=20 first=true
@Test void interval_regularBotDetected()        // samples 20, now를 500ms 간격으로 21회 → R06 위반, observed(cv)==0.0
@Test void interval_humanJitterPasses()         // 간격 300~3000ms 무작위(시드 고정) → 위반 없음
@Test void flag_firstPerWindow()                // R07 FLAG 2회 → 첫 번째만 first=true
@Test void emptyViolations_parsedAsEmptyList()
```

- [ ] **Step 3: 실패 확인** — Docker Desktop 실행 확인 후 `./gradlew :detection-core:test --tests '*DetectionScriptRunnerIT'` → FAIL(클래스 없음)
- [ ] **Step 4: `evaluate.lua`와 레코드·`DetectionScriptRunner` 구현**
- [ ] **Step 5: 통과 확인** → PASS (테스트가 SKIPPED가 아니라 실제 실행되었는지 리포트에서 확인)
- [ ] **Step 6: Commit** — `feat(engine): atomic Lua evaluation for rate, enumeration, interval, and escalation`

---

### Task 5: 양쪽 노드 병렬 실행 + 엄격한 결과 병합

**Files:**
- Create: `engine/{DetectionRedisNodes,VerdictMerger,MergedResult,DualNodeEvaluator}.java`
- Create: `ops/{DetectionAlertNotifier,LoggingAlertNotifier}.java` (여기서 처음 필요)
- Test: `engine/VerdictMergerTest.java`, `engine/DualNodeEvaluatorIT.java`

**Interfaces:**
- Consumes: `DetectionScriptRunner`, `NamedNode`, `NodeResult`, `SubjectResult`
- Produces:
  - `interface DetectionRedisNodes { List<NamedNode> writeNodes(); RedisConnectionFactory readNode(); }`
  - `final class VerdictMerger { static List<SubjectResult> merge(List<NodeResult> results) }` — 주체 키별로 `blockedStage`/`stage`/`prevStage`/`shadowStage` 최댓값, `blockTtlMs` 최댓값, `violations`는 `rule` 기준 합집합(같은 rule이면 `first`는 OR, `observed`는 최댓값, `enforce`는 OR).
  - `record MergedResult(List<SubjectResult> subjects, int succeededNodes) { boolean failed() { return succeededNodes == 0; } }`
  - `class DualNodeEvaluator { DualNodeEvaluator(DetectionRedisNodes, DetectionScriptRunner, long timeoutMs, DetectionAlertNotifier); MergedResult evaluate(long nowMs, List<SubjectCheck> checks, EscalationPolicy p) }` — 모든 쓰기 노드에 `run`을 동시에 시작, 각 future에 `orTimeout(timeoutMs)`, 전부 `allOf` 대기 후 성공분만 병합. 실패 노드마다 WARN 로그. 0개 성공이면 `alert.redisUnavailable(...)` 호출 후 `failed()` 결과.
  - `interface DetectionAlertNotifier { void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause); void redisUnavailable(String detail); void evidenceFallback(int count, String reason); void ruleChanged(RuleId id, String operator); }`; `LoggingAlertNotifier`는 로거 `detection.alert`에 WARN.

- [ ] **Step 1: 실패하는 테스트 작성**

```java
// VerdictMergerTest (순수 단위)
@Test void restartedNodeWithZeroCounts_mergeKeepsStricter()  // A: stage THROTTLE, B: NORMAL → THROTTLE
@Test void blockOnOneNode_blocks()                           // A: blocked TEMP ttl 5000, B: NORMAL → blocked TEMP ttl 5000
@Test void violationsUnionedByRule()                         // A: [R01 first=false obs 12], B: [R01 first=true obs 11, R02 ...] → R01 first=true obs 12, R02 포함
@Test void singleNode_passthrough()

// DualNodeEvaluatorIT (RedisTestSupport 사용)
@Test void bothNodesWritten()           // 1회 평가 후 두 컨테이너 모두에 det:r:* 키 존재
@Test void oneNodeDown_usesSurvivor()   // 한쪽 노드를 닫힌 포트(죽은 주소)로 구성 → succeededNodes=1, 결과 정상
@Test void bothNodesDown_failOpen()     // 둘 다 죽은 주소 → failed()==true, alert.redisUnavailable 1회(Mockito verify)
@Test void timeoutRespected()           // timeoutMs=50, 별도 연결로 노드 B에 CLIENT PAUSE 500 ALL → 결과는 노드 A 기준(succeededNodes=1), 전체 소요 < 400ms
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*VerdictMergerTest' --tests '*DualNodeEvaluatorIT'` → FAIL
- [ ] **Step 3: 구현**
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(engine): evaluate on both Redis write nodes in parallel and merge stricter result`

---

### Task 6: 판정 엔진과 조치 결정

**Files:**
- Create: `engine/{RequestInfo,Decision,DecisionPolicy,DetectionEngine,DetectionEventSink,BlockRecorder}.java`
- Create: `evidence/DetectionEvent.java` (레코드만; 저장은 Task 8)
- Test: `engine/DecisionPolicyTest.java`, `engine/DetectionEngineTest.java`

**Interfaces:**
- Consumes: `ClientIdentity`, `RuleProvider`, `RequestPathMatcher`, `ClientAnomalyRule`, `DualNodeEvaluator`, `EscalationPolicy`, `DetectionAlertNotifier`
- Produces:
  - `record RequestInfo(String method, String path, String traceId)`
  - `record Decision(Action action, ResponseCode code, long retryAfterSeconds) { static Decision allow(); boolean rejects(); }` — `rejects()`는 code != null.
  - `final class DecisionPolicy { static Decision decide(SubjectResult r, Map<RuleId,RuleDefinition> rules, EscalationPolicy p); static Decision strictest(List<Decision> ds) }`
    - `blockedStage==TEMP_BLOCK` → `(TEMP_BLOCK, TEMPORARILY_BLOCKED, ceil(blockTtlMs/1000))`; `LONG_BLOCK`/`MANUAL_BLOCK` → `(해당 Action, BLOCKED, ceil(ttl/1000))`
    - enforce 위반이 있고 `stage`가 LONG_BLOCK → `(LONG_BLOCK, BLOCKED, longBlockSeconds)`, TEMP_BLOCK → `(TEMP_BLOCK, TEMPORARILY_BLOCKED, tempBlockSeconds)`, THROTTLE → `(THROTTLE, RATE_LIMITED, 위반 룰 windowSeconds 최댓값)`, WARN → `(WARN, null, 0)`
    - 그 외 `allow()`
    - `strictest`: 거절 > 비거절, 거절끼리는 403 > 429, 같으면 retryAfter 큰 쪽.
  - `record DetectionEvent(String eventId, Instant occurredAt, String serverId, Dimension dimension, String subjectHash, String clientIp, String deviceHash, String appVersion, String os, String osVersion, String userAgent, String method, String path, RuleId ruleId, RuleMode ruleMode, Double observed, Double threshold, Stage prevStage, Stage newStage, Action action, Action wouldBeAction, String traceId, String detail)` — `eventId`는 `UUID.randomUUID().toString()`, `subjectHash`는 접두사 없는 해시(IP 차원은 IP 문자열).
  - `interface DetectionEventSink { void publish(DetectionEvent e); }`
  - `interface BlockRecorder { void recordSystemBlock(Dimension d, String subjectHash, Stage stage, RuleId cause, long ttlMs); }`
  - `class DetectionEngine`:
    - 생성자: `(RuleProvider, RequestPathMatcher, ClientAnomalyRule, DualNodeEvaluator, EscalationPolicy, DetectionEventSink, BlockRecorder, DetectionAlertNotifier, Clock, String serverId, boolean forceMonitor, Set<String> excludedSubjectHashes)`
    - `Decision evaluatePreAuth(RequestInfo req, ClientIdentity id, Consumer<String> deferR07)` — 주체: IP(cap TEMP_BLOCK, 체크 R03), DEVICE(cap THROTTLE, 체크 R01·R02·R05·R06). R07 위반 시: DEVICE가 있으면 DEVICE 체크에 FLAG 추가, 없으면 `deferR07.accept(reason)` 하고 넘어간다.
    - `Decision evaluatePostAuth(RequestInfo req, ClientIdentity id, String deferredR07)` — USER가 있으면 주체 USER(cap LONG_BLOCK, 체크 R01·R02·R04(경로 일치 시)·R05(경로·ID 추출 시)·R06, deferredR07 있으면 FLAG). USER가 없고 deferredR07이 있으면: R07이 enforce면 `(REJECT, BLOCKED, 0)` 반환 + 이벤트(action REJECT, dimension IP) 1건, 아니면 MONITOR_ONLY 이벤트만.
    - 공통: 비활성 룰과 `excludedSubjectHashes`의 주체는 체크에서 뺀다. 체크가 하나도 없으면 Redis 호출 없이 `allow()`. 평가가 `failed()`면 `allow()`.
    - 이벤트 생성: `first==true`인 위반마다 1건. `enforce`면 `action = 그 주체의 Decision.action`(WARN 포함), 아니면 `action=MONITOR_ONLY, wouldBeAction = stage→Action 매핑(shadowStage)`. `prevStage/newStage`는 SubjectResult 값. `detail`은 R07 사유 또는 null.
    - `stage`가 이번 요청으로 TEMP_BLOCK/LONG_BLOCK이 되었으면(`prevStage` < `stage` 이고 `stage.isBlock()`) `blockRecorder.recordSystemBlock(...)` + `alert.blockStarted(...)`.

- [ ] **Step 1: 실패하는 테스트 작성** (`DetectionEngineTest`는 `DualNodeEvaluator`를 Mockito로 대체하고 `ArgumentCaptor<List<SubjectCheck>>`로 보낸 체크를 검증)

```java
// DecisionPolicyTest
@Test void tempBlocked_429WithTtl()          // blocked TEMP ttl 1500 → TEMPORARILY_BLOCKED, retryAfter 2
@Test void longBlocked_403()
@Test void throttleStage_enforceViolation_429()  // stage THROTTLE + R02(window 60) 위반 → RATE_LIMITED retryAfter 60
@Test void warnStage_allows()
@Test void monitorViolationOnly_allows()     // stage THROTTLE이어도 enforce 위반 없으면 allow
@Test void strictest_prefers403()

// DetectionEngineTest
@Test void preAuth_buildsIpAndDeviceChecks()   // IP: cap TEMP_BLOCK [R03]; DEVICE: cap THROTTLE [R01,R02,R06] (R05는 경로 불일치로 제외)
@Test void preAuth_noDevice_defersR07()        // UA curl, 디바이스 없음 → deferR07 호출, FLAG 체크 없음
@Test void postAuth_userGetsR04OnlyOnLookupPaths()
@Test void postAuth_extractsEnumId()           // path /api/accounts/42 → R05 CheckSpec value "42"
@Test void postAuth_ipOnlyR07Enforce_rejects403()  // USER 없음 + deferred + R07 ENFORCE → REJECT/BLOCKED, 이벤트 1건(dimension IP)
@Test void forceMonitor_allChecksNonEnforce()
@Test void evaluatorFailed_allows()
@Test void firstViolation_publishesOneEvent_withAction()
@Test void escalationToTemp_recordsBlockAndAlerts()
@Test void excludedSubject_skipsRedis()
@Test void eventNeverContainsRawCi()           // 모든 문자열 필드에 원문 "enc-ci-raw" 미포함
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*DecisionPolicyTest' --tests '*DetectionEngineTest'` → FAIL
- [ ] **Step 3: 구현**
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(engine): detection engine with staged decisions and evidence events`

---

### Task 7: 웹 연결 (인증 전 필터 + 인증 후 인터셉터)

**Files:**
- Create: `web/{PreAuthDetectionFilter,PostAuthDetectionInterceptor,DetectionResponseWriter,DetectionWebConfigurer}.java`
- Modify: `config/DetectionAutoConfiguration.java` (엔진·필터·인터셉터·리졸버 빈 등록)
- Test: `web/DetectionWebTest.java` (`@WebMvcTest` 대신 `MockMvcBuilders.standaloneSetup` + 필터 추가, 엔진은 Mockito)

**Interfaces:**
- Consumes: `DetectionEngine`, `ClientIdentityResolver`, `RequestPathMatcher`, `DetectionProperties.exclusions`
- Produces:
  - 요청 attribute 상수: `PreAuthDetectionFilter.ATTR_SKIP = "detection.skip"`, `ATTR_DEFERRED_R07 = "detection.deferredR07"`, `ATTR_TRACE_ID = "detection.traceId"`
  - `PreAuthDetectionFilter extends OncePerRequestFilter` — `FilterRegistrationBean`으로 order `Ordered.HIGHEST_PRECEDENCE + 10`(설정 `detection.web.filter-order`로 변경 가능). 제외 경로/IP면 `ATTR_SKIP=true` 후 통과. traceId는 `X-Request-Id` 헤더 또는 UUID.
  - `PostAuthDetectionInterceptor implements HandlerInterceptor` — `preHandle`에서 `ATTR_SKIP`이면 true. `DetectionWebConfigurer implements WebMvcConfigurer`가 order `detection.web.interceptor-order`(기본 `Ordered.LOWEST_PRECEDENCE - 100`)로 등록하고 `admin.basePath/**`는 제외.
  - `DetectionResponseWriter { void write(HttpServletResponse res, Decision d) }` — status = `d.code().status()`, `Content-Type: application/json;charset=UTF-8`, retryAfter>0이면 `Retry-After` 헤더, 본문 `{"code":"RATE_LIMITED","message":"...","retryAfterSeconds":60}`. 메시지: RATE_LIMITED "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.", TEMPORARILY_BLOCKED "비정상 요청이 감지되어 일시적으로 이용이 제한되었습니다.", BLOCKED "비정상 요청이 감지되어 이용이 제한되었습니다. 고객센터로 문의해 주세요."
  - 엔진 호출을 `try/catch(Throwable)`로 감싸 예외 시 ERROR 로그 후 통과(fail-open).

- [ ] **Step 1: 실패하는 테스트 작성**

```java
@Test void allow_reachesController()
@Test void preAuthThrottle_returns429WithRetryAfter()   // 엔진 RATE_LIMITED retryAfter 60 → 429, Retry-After: 60, $.code == "RATE_LIMITED", 컨트롤러 미호출
@Test void postAuthBlocked_returns403()
@Test void engineThrows_requestPasses()                // 엔진이 RuntimeException → 200
@Test void excludedPath_skipsBothPhases()              // /actuator/health → 엔진 호출 0회
@Test void deferredR07_passedToPostAuth()              // preAuth에서 deferR07("BAD_UA:curl") → postAuth에 "BAD_UA:curl" 전달
@Test void postAuthSeesAttributeSetByLaterFilter()     // 필터 체인: PreAuth → (테스트용) 인증필터가 attribute 설정 → 인터셉터에서 userHash != null
@Test void adminPath_notIntercepted()
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*DetectionWebTest'` → FAIL
- [ ] **Step 3: 구현** + 자동 구성에 빈 등록: `SubjectHasher`, `ClientIpResolver`, `ClientIdentityResolver`(`@ConditionalOnMissingBean`), `RequestPathMatcher`, `ClientAnomalyRule`, `DetectionScriptRunner`, `DualNodeEvaluator`(`DetectionRedisNodes` 빈이 있을 때만 — `@ConditionalOnBean(DetectionRedisNodes.class)`), `DetectionEngine`, 필터·인터셉터. `RuleProvider`는 이 시점엔 `PropertiesRuleProvider`(`@ConditionalOnMissingBean`), `DetectionEventSink`/`BlockRecorder`는 로그만 남기는 임시 빈(`@ConditionalOnMissingBean`) — Task 8·10에서 실제 빈이 대체.
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(web): two-phase detection hooks with fail-open and JSON rejection responses`

---

### Task 8: Oracle 스키마 + 증적 비동기 저장·폴백·재적재

**Files:**
- Create: `detection-core/src/main/resources/detection/schema-oracle.sql`
- Create: `evidence/{EvidenceJdbcRepository,EvidenceFallbackLog,AsyncEvidenceWriter,EvidenceReimporter}.java`
- Create: `detection-core/src/testFixtures/java/com/example/detection/support/OracleTestSupport.java`
- Modify: `config/DetectionAutoConfiguration.java` (`DataSource` 빈 존재 시 증적 빈 등록)
- Test: `evidence/EvidenceJdbcRepositoryIT.java`, `AsyncEvidenceWriterIT.java`, `EvidenceReimporterIT.java`

**스키마 (`schema-oracle.sql`, 문장 구분 `;`, PL/SQL 없음):**
- `DTC_EVENT`: `EVENT_ID VARCHAR2(36) PK`, `OCCURRED_AT TIMESTAMP NOT NULL`, `SERVER_ID VARCHAR2(64)`, `DIMENSION VARCHAR2(8)`, `SUBJECT_HASH VARCHAR2(64)`, `CLIENT_IP VARCHAR2(45)`, `DEVICE_HASH VARCHAR2(64)`, `APP_VERSION VARCHAR2(32)`, `OS VARCHAR2(32)`, `OS_VERSION VARCHAR2(32)`, `USER_AGENT VARCHAR2(512)`, `HTTP_METHOD VARCHAR2(10)`, `REQUEST_PATH VARCHAR2(512)`, `RULE_ID VARCHAR2(8)`, `RULE_MODE VARCHAR2(8)`, `OBSERVED NUMBER`, `THRESHOLD NUMBER`, `PREV_STAGE VARCHAR2(16)`, `NEW_STAGE VARCHAR2(16)`, `ACTION VARCHAR2(16)`, `WOULD_BE_ACTION VARCHAR2(16)`, `TRACE_ID VARCHAR2(64)`, `DETAIL VARCHAR2(256)`. 인덱스: `(OCCURRED_AT)`, `(SUBJECT_HASH, OCCURRED_AT)`, `(RULE_ID, OCCURRED_AT)`.
- `DTC_BLOCK`: `BLOCK_ID NUMBER GENERATED BY DEFAULT AS IDENTITY PK`, `DIMENSION`, `SUBJECT_HASH`, `BLOCK_TYPE VARCHAR2(16)`(TEMP_BLOCK/LONG_BLOCK/MANUAL_BLOCK), `CAUSE_RULE VARCHAR2(8)`, `STARTED_AT`, `EXPIRES_AT`(NULL=무기한), `RELEASED_AT`, `RELEASED_BY VARCHAR2(64)`, `RELEASE_REASON VARCHAR2(512)`, `CREATED_BY VARCHAR2(64)`, `CREATE_REASON VARCHAR2(512)`, `HIT_COUNT NUMBER DEFAULT 0`. 인덱스 `(SUBJECT_HASH)`, `(RELEASED_AT, EXPIRES_AT)`.
- `DTC_RULE`: `RULE_ID PK`, `ENABLED NUMBER(1)`, `RULE_MODE`, `THRESHOLD NUMBER`, `WINDOW_SECONDS NUMBER`, `PARAMS_JSON VARCHAR2(4000)`, `UPDATED_BY`, `UPDATED_AT`.
- `DTC_RULE_HIST`: `HIST_ID IDENTITY PK`, `RULE_ID`, `BEFORE_JSON VARCHAR2(4000)`, `AFTER_JSON VARCHAR2(4000)`, `CHANGED_BY`, `REASON VARCHAR2(512)`, `CHANGED_AT`.
- `DTC_ADMIN_AUDIT`: `AUDIT_ID IDENTITY PK`, `OPERATOR_ID`, `ACTION_TYPE VARCHAR2(32)`, `TARGET VARCHAR2(256)`, `PARAMS_SUMMARY VARCHAR2(1000)`, `RESULT VARCHAR2(16)`, `CLIENT_IP`, `CREATED_AT`.

**Interfaces:**
- Consumes: `DetectionEvent`, `DetectionEventSink`, `DetectionAlertNotifier`, `DetectionProperties.evidence`
- Produces:
  - `class EvidenceJdbcRepository { void insertBatch(List<DetectionEvent> events); int insertIgnoringDuplicates(List<DetectionEvent> events); long countAll(); }` — `insertIgnoringDuplicates`는 건별 INSERT에서 `DuplicateKeyException`을 세어 건너뛰고 신규 건수 반환.
  - `class EvidenceFallbackLog { EvidenceFallbackLog(Path file, ObjectMapper om); void write(List<DetectionEvent> events); List<DetectionEvent> readAll(); }` — JSON Lines, append, `synchronized`.
  - `class AsyncEvidenceWriter implements DetectionEventSink, SmartLifecycle` — `ArrayBlockingQueue(queueCapacity)`; `publish`는 `offer` 실패 시 즉시 폴백 파일에 1건 기록 + `alert.evidenceFallback(1,"QUEUE_FULL")`. 단일 데몬 스레드가 `batchSize`건 또는 `flushIntervalMs`마다 `drainTo` → `insertBatch`, 예외 시 그 배치를 폴백 파일로 + `alert.evidenceFallback(n,"DB_ERROR")`. `stop()`은 큐를 끝까지 비운다.
  - `class EvidenceReimporter { record Result(int read, int inserted, int duplicates) {} Result reimport() }` — 폴백 파일 전체를 읽어 `insertIgnoringDuplicates`, 성공 시 파일을 `<name>.<yyyyMMddHHmmss>.done`으로 이름 변경.

- [ ] **Step 1: `OracleTestSupport` 작성** — `static OracleContainer ORACLE = new OracleContainer("gvenzl/oracle-free:23-slim-faststart")`(싱글톤 start), `static DataSource dataSource()`, 최초 1회 `schema-oracle.sql` 실행, `static void truncateAll()`.
- [ ] **Step 2: 실패하는 테스트 작성**

```java
// EvidenceJdbcRepositoryIT
@Test void insertBatch_persistsAllColumns()      // 이벤트 1건 저장 후 SELECT로 RULE_ID, ACTION, SUBJECT_HASH, WOULD_BE_ACTION 검증
@Test void duplicates_ignoredOnReimportPath()    // 같은 eventId 2회 → inserted 1, 예외 없음

// AsyncEvidenceWriterIT
@Test void batchesWithinFlushInterval()          // 이벤트 3건 publish → 2초 안에 countAll()==3 (Awaitility 대신 1초 간격 폴링 루프 최대 5회)
@Test void dbDown_fallsBackToFile()              // 깨진 DataSource(잘못된 URL)로 구성 → 3건 publish 후 폴백 파일에 3줄, alert.evidenceFallback(3,"DB_ERROR")
@Test void queueFull_fallsBackImmediately()      // queueCapacity=1, 워커 미시작 상태에서 2건 → 파일 1줄
@Test void stop_drainsQueue()

// EvidenceReimporterIT
@Test void reimport_insertsAndRenamesFile()      // 폴백 파일 2건(그중 1건은 DB에 이미 있음) → Result(2,1,1), 원본 파일 없음, .done 파일 존재
```

- [ ] **Step 3: 실패 확인** — `./gradlew :detection-core:test --tests 'com.example.detection.evidence.*'` → FAIL
- [ ] **Step 4: 구현** + 자동 구성: `@ConditionalOnBean(DataSource.class)`로 `EvidenceJdbcRepository`, `EvidenceFallbackLog`, `AsyncEvidenceWriter`(→ `DetectionEventSink`), `EvidenceReimporter` 등록.
- [ ] **Step 5: 통과 확인** → PASS
- [ ] **Step 6: Commit** — `feat(evidence): Oracle schema, async batch evidence writer with file fallback and reimport`

---

### Task 9: 룰 DB 관리 (시드·주기 갱신·변경 이력)

**Files:**
- Create: `rule/{JdbcRuleProvider,RuleAdminService}.java`
- Modify: `config/DetectionAutoConfiguration.java`
- Test: `rule/JdbcRuleProviderIT.java`, `rule/RuleAdminServiceIT.java`

**Interfaces:**
- Consumes: `PropertiesRuleProvider`(시드), `DTC_RULE`, `DTC_RULE_HIST`, `ObjectMapper`, `DetectionAlertNotifier`
- Produces:
  - `class JdbcRuleProvider implements RuleProvider` — `void seedIfMissing()`(시드에 있고 DB에 없는 RULE_ID만 INSERT, `UPDATED_BY='SYSTEM'`), `void refresh()`(전체 SELECT → `volatile Map` 교체; 실패 시 직전 값 유지 + WARN), `@Scheduled(fixedDelayString="${detection.schedule.rule-refresh-ms:30000}")`로 `refresh` 호출. 기동 시 `seedIfMissing()` → `refresh()`.
  - `record RuleUpdate(Boolean enabled, RuleMode mode, Long threshold, Long windowSeconds, RuleParams params)` — null 필드는 변경 없음.
  - `class RuleAdminService { RuleDefinition update(RuleId id, RuleUpdate u, String operatorId, String reason) }` — `reason` 공백이면 `IllegalArgumentException`. 한 트랜잭션에서 `DTC_RULE` UPDATE + `DTC_RULE_HIST` INSERT(전/후 JSON), 커밋 후 `provider.refresh()` + `alert.ruleChanged`.
- 자동 구성: `DataSource`가 있으면 `JdbcRuleProvider`가 `RuleProvider` 빈이 된다(`PropertiesRuleProvider`는 시드 전용 비-빈 객체로 생성). `@EnableScheduling`은 자동 구성에서 켠다.

- [ ] **Step 1: 실패하는 테스트 작성**

```java
// JdbcRuleProviderIT
@Test void seedsSevenRulesOnEmptyTable()
@Test void seedDoesNotOverwriteExisting()   // DB R01 threshold 50 → 재시드 후에도 50
@Test void refresh_picksUpExternalChange()  // 직접 UPDATE 후 refresh() → 새 값
@Test void refreshFailure_keepsLastKnown()

// RuleAdminServiceIT
@Test void update_writesHistoryWithBeforeAfter()   // R02 mode MONITOR→ENFORCE → DTC_RULE_HIST 1행, BEFORE_JSON에 "MONITOR", AFTER_JSON에 "ENFORCE", CHANGED_BY=operator
@Test void update_requiresReason()
@Test void update_appliesImmediatelyToProvider()
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*JdbcRuleProviderIT' --tests '*RuleAdminServiceIT'` → FAIL
- [ ] **Step 3: 구현**
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(rule): DB-managed rules with seeding, periodic refresh, and change history`

---

### Task 10: 차단 이력·수동 차단/해제·Redis 동기화

**Files:**
- Create: `block/{BlockRecord,BlockRepository,BlockRedisWriter,BlockService,BlockSyncJob}.java`
- Create: `ops/RedisJobLock.java`
- Modify: `config/DetectionAutoConfiguration.java`
- Test: `block/BlockServiceIT.java` (Oracle + Redis 2대)

**Interfaces:**
- Consumes: `DetectionRedisNodes`, `BlockRecorder`, `Dimension`, `Stage`, `RuleId`, `Clock`
- Produces:
  - `record BlockRecord(long blockId, Dimension dimension, String subjectHash, Stage blockType, RuleId causeRule, Instant startedAt, Instant expiresAt, Instant releasedAt, String releasedBy, String releaseReason, String createdBy, String createReason, long hitCount)`
  - `class BlockRepository { long insert(BlockRecord r); List<BlockRecord> findActive(Instant now); Page<BlockRecord> search(BlockSearch q); Optional<BlockRecord> findById(long id); void markReleased(long id, Instant at, String by, String reason); void updateHitCount(long id, long hits); }` — 활성 = `RELEASED_AT IS NULL AND (EXPIRES_AT IS NULL OR EXPIRES_AT > now)`. `record BlockSearch(Dimension dimension, String subjectHash, Boolean activeOnly, Instant from, Instant to, int page, int size)`.
  - `class BlockRedisWriter { void writeBlock(String subjectKey, Stage stage, long ttlMs); void clearSubject(String subjectKey); long readHitCount(String subjectKey); }` — `writeBlock`/`clearSubject`는 **모든 쓰기 노드**에 실행(한쪽 실패는 WARN 후 계속). `clearSubject`는 `blk:`, `bh:`, `vc:`, `mvc:`, `tc:` 키 삭제. `readHitCount`는 `readNode()`에서 `GET bh:`. 무기한 블록은 ttl을 `longBlockSeconds`로 쓰고 동기화 잡이 갱신한다.
  - `class BlockService implements BlockRecorder`:
    - `recordSystemBlock(...)` → `DTC_BLOCK` INSERT(`CREATED_BY='SYSTEM'`, `EXPIRES_AT=now+ttl`). Redis는 Lua가 이미 썼으므로 쓰지 않는다.
    - `BlockRecord manualBlock(Dimension d, String subjectHash, Duration duration /*null=무기한*/, String reason, String operatorId)` → Oracle INSERT(`MANUAL_BLOCK`) 후 `writeBlock`.
    - `BlockRecord release(long blockId, String reason, String operatorId)` → `markReleased` 후 `clearSubject`. 이미 해제됐으면 `IllegalStateException`. reason 공백이면 `IllegalArgumentException`.
  - `class BlockSyncJob` — `@Scheduled(fixedDelayString="${detection.schedule.block-sync-ms:60000}")` `sync()`: `findActive` 중 `LONG_BLOCK`/`MANUAL_BLOCK`을 남은 TTL로 `writeBlock`, 모든 활성 블록의 `readHitCount` → `updateHitCount`. 두 앱 서버가 동시에 돌아도 멱등.
  - `class RedisJobLock { boolean tryLock(String name, Duration ttl); }` — 모든 쓰기 노드에 `SET det:lock:<name> <serverId> NX PX`. 획득 조건: 응답한 노드가 1개 이상이고, 응답한 노드 **전부**가 OK. 응답한 노드 중 하나라도 nil(이미 잠김)이면 실패로 보고, 이번에 OK 받은 노드의 키는 값이 자기 serverId일 때만 지운다. 연결 오류 노드는 "응답 안 함"으로 친다(한쪽 장애 시 살아 있는 쪽만으로 획득).

- [ ] **Step 1: 실패하는 테스트 작성**

```java
@Test void manualBlock_writesOracleAndBothRedisNodes()   // DTC_BLOCK 1행 MANUAL_BLOCK, 두 노드 det:blk:U:h == "5"
@Test void manualBlock_thenEngineRequest_isBlocked()     // DetectionScriptRunner로 같은 주체 평가 → blockedStage MANUAL_BLOCK
@Test void release_clearsCountersOnBothNodes()           // vc/blk/tc 키 사라짐, RELEASED_BY/RELEASE_REASON 기록
@Test void release_requiresReason()
@Test void releaseTwice_fails()
@Test void systemBlock_recordedWithExpiry()
@Test void sync_restoresLongBlockAfterNodeFlush()        // LONG 블록 기록 후 노드 B FLUSHALL → sync() → 노드 B det:blk 복구
@Test void sync_updatesHitCount()                         // det:bh:U:h = 7 → sync() 후 HIT_COUNT 7
@Test void jobLock_secondCallerFails()
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*BlockServiceIT'` → FAIL
- [ ] **Step 3: 구현** + 자동 구성(`DataSource`와 `DetectionRedisNodes`가 모두 있을 때 `BlockService`가 `BlockRecorder` 빈)
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(block): block history, manual block/release, and Oracle-to-Redis block sync`

---

### Task 11: 운영 API + 접근 통제 + 감사 기록

**Files:**
- Create: `admin/{DetectionAdminController,AdminAccessFilter,AdminAuditRepository}.java`, `admin/dto/{ManualBlockRequest,ReleaseRequest,RuleUpdateRequest,EventSearchResponse,PageResponse}.java`
- Modify: `evidence/EvidenceJdbcRepository.java` (조회 메서드 추가), `config/DetectionAutoConfiguration.java`
- Test: `admin/DetectionAdminControllerIT.java` (`@SpringBootTest(webEnvironment=MOCK)` + Oracle + Redis 2대, 테스트용 `DetectionRedisNodes` 빈)

**Interfaces:**
- Consumes: `BlockService`, `BlockRepository`, `RuleAdminService`, `RuleProvider`, `EvidenceJdbcRepository`, `EvidenceReimporter`, `SubjectHasher`
- Produces:
  - `EvidenceJdbcRepository.search(EventSearch q) : PageResponse<DetectionEvent>` — `record EventSearch(Instant from, Instant to, RuleId ruleId, Dimension dimension, String subjectHash, Action action, int page, int size)`; `size` 최대 200. `from/to` 없으면 최근 24시간.
  - 엔드포인트(`${detection.admin.base-path}` 하위, 모든 응답 JSON):
    - `GET /events?from&to&ruleId&dimension&subjectHash&encryptedCi&action&page&size` — `encryptedCi`가 오면 서버가 `SubjectHasher.hash`로 바꿔 `subjectHash`로 쓴다. 응답에 원문을 넣지 않는다.
    - `GET /blocks?activeOnly&dimension&subjectHash&encryptedCi&page&size`
    - `POST /blocks` — `ManualBlockRequest(Dimension dimension, String subjectHash, String encryptedCi, String ip, Long durationMinutes, String reason)`; USER는 hash 또는 encryptedCi, IP는 ip 필수. 응답 201 + BlockRecord.
    - `POST /blocks/{id}/release` — `ReleaseRequest(String reason)`
    - `GET /rules`, `PUT /rules/{ruleId}` — `RuleUpdateRequest(Boolean enabled, RuleMode mode, Long threshold, Long windowSeconds, RuleParams params, String reason)`
    - `POST /evidence/reimport` → `EvidenceReimporter.Result`
  - `AdminAccessFilter extends OncePerRequestFilter` — base-path 하위만 처리. `X-Admin-Api-Key`가 `detection.admin.api-key`와 상수 시간 비교로 일치, `X-Operator-Id` 비어 있지 않음, `allowedIps`가 비어 있지 않으면 `ClientIpResolver` 결과가 포함되어야 함. 실패 시 401(키/운영자) 또는 403(IP) JSON. 통과 시 attribute `detection.operatorId` 설정.
  - `AdminAuditRepository.record(String operatorId, String actionType, String target, String paramsSummary, String result, String clientIp)` — 컨트롤러의 **모든** 메서드(조회 포함)가 성공·실패 모두 기록. `paramsSummary`에는 `encryptedCi` 값을 넣지 않고 `"encryptedCi=***"`로 가린다. actionType: `EVENT_SEARCH`, `BLOCK_SEARCH`, `MANUAL_BLOCK`, `RELEASE`, `RULE_LIST`, `RULE_UPDATE`, `REIMPORT`.
  - `detection.admin.enabled=false`면 컨트롤러·필터 미등록.

- [ ] **Step 1: 실패하는 테스트 작성**

```java
@Test void noApiKey_401()
@Test void missingOperator_401()
@Test void ipNotAllowed_403()
@Test void searchEvents_byEncryptedCi_matchesHash()     // 이벤트 subjectHash=hasher.hash("enc") 저장 → ?encryptedCi=enc 로 1건
@Test void manualBlockAndRelease_fullCycle()            // POST /blocks → 201, GET /blocks?activeOnly=true 1건, release → activeOnly 0건
@Test void releaseWithoutReason_400()
@Test void ruleUpdate_changesModeAndRecordsHistory()
@Test void everyCallAudited_ciMasked()                  // 위 호출들 후 DTC_ADMIN_AUDIT 행 수 == 호출 수, PARAMS_SUMMARY에 "enc" 원문 없음
@Test void adminDisabled_404()
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*DetectionAdminControllerIT'` → FAIL
- [ ] **Step 3: 구현** (검증 실패는 `@RestControllerAdvice`(admin 패키지 한정)로 400 JSON `{"code":"INVALID_REQUEST","message":...}`)
- [ ] **Step 4: 통과 확인** → PASS
- [ ] **Step 5: Commit** — `feat(admin): operations API with access control and audit trail`

---

### Task 12: 메트릭 + 증적 보관 기간 삭제 배치

**Files:**
- Create: `ops/{DetectionMetrics,EvidencePurgeJob}.java`
- Modify: `engine/DualNodeEvaluator.java`, `engine/DetectionEngine.java`, `evidence/AsyncEvidenceWriter.java` (각 생성자 마지막 인자로 `DetectionMetrics` 추가, 기존 테스트의 생성 코드도 함께 수정), `config/DetectionAutoConfiguration.java`
- Test: `ops/DetectionMetricsTest.java`, `ops/EvidencePurgeJobIT.java`

**Interfaces:**
- Consumes: `MeterRegistry`, `RedisJobLock`, `EvidenceJdbcRepository`
- Produces:
  - `class DetectionMetrics { DetectionMetrics(MeterRegistry r); void violation(RuleId id, boolean enforce); void decision(Action a); void redisNodeError(String node); Timer.Sample startEvaluation(); void stopEvaluation(Timer.Sample s); void evidenceFallback(int n); void bindQueueSize(Supplier<Number> s); }` — 미터 이름: `detection.violations{rule,enforce}`, `detection.decisions{action}`, `detection.redis.node.errors{node}`, `detection.evaluation.duration`, `detection.evidence.fallback`, `detection.evidence.queue.size`.
  - `class EvidencePurgeJob { int purge(); }` — `@Scheduled(cron="${detection.schedule.purge-cron:0 30 3 * * *}")`. `RedisJobLock.tryLock("evidence-purge", 1h)` 성공 시 `DELETE FROM DTC_EVENT WHERE OCCURRED_AT < :cutoff AND ROWNUM <= 10000`을 0건이 될 때까지 반복, 삭제 건수 INFO 로그 + `DTC_ADMIN_AUDIT`에 `operator='SYSTEM', action='EVIDENCE_PURGE'` 기록.

- [ ] **Step 1: 실패하는 테스트 작성**

```java
// DetectionMetricsTest (SimpleMeterRegistry)
@Test void countsViolationsByRuleAndMode()
@Test void countsDecisions()
@Test void redisErrorTaggedByNode()

// EvidencePurgeJobIT
@Test void deletesOnlyOlderThanRetention()   // retentionDays 365, 366일 전 2건 + 1일 전 1건 → purge()==2, 남은 1건
@Test void skipsWhenLockHeld()               // 다른 serverId로 lock 선점 → purge()==0
@Test void purgeIsAudited()
```

- [ ] **Step 2: 실패 확인** — `./gradlew :detection-core:test --tests '*DetectionMetricsTest' --tests '*EvidencePurgeJobIT'` → FAIL
- [ ] **Step 3: 구현** + `DualNodeEvaluator`/`DetectionEngine`/`AsyncEvidenceWriter`에 `DetectionMetrics` 주입(`MeterRegistry` 없으면 `new DetectionMetrics(new SimpleMeterRegistry())`)
- [ ] **Step 4: 통과 확인** — `./gradlew :detection-core:test` 전체 → PASS
- [ ] **Step 5: Commit** — `feat(ops): detection metrics and retention-based evidence purge`

---

### Task 13: 데모 앱 + 종단 간 검증 + 사용 안내

**Files:**
- Create: `demo-app/src/main/java/com/example/demo/{DemoApplication,config/RedisNodesConfig,auth/FakeAuthFilter,api/DemoController}.java`
- Create: `demo-app/src/main/resources/application.yml`, `demo-app/scripts/attack.sh`, `README.md`
- Test: `demo-app/src/test/java/com/example/demo/EndToEndDetectionTest.java`

**Interfaces:**
- Consumes: `DetectionRedisNodes`, `NamedNode`, `PreAuthDetectionFilter.ATTR_*`, 자동 구성 전체
- Produces:
  - `RedisNodesConfig` — 각 팩토리에 Lettuce `ClientOptions.disconnectedBehavior(REJECT_COMMANDS)`, 연결 타임아웃 1초(노드가 죽었을 때 명령이 쌓이지 않고 즉시 실패하도록). 기존 공통 모듈을 흉내 낸 연결 3개: `demo.redis.read`(VIP 역할, 데모에선 redis-1과 같은 주소), `demo.redis.write1`, `demo.redis.write2` 각각 `LettuceConnectionFactory` 빈(`@Qualifier("redisRead"|"redisWrite1"|"redisWrite2")`), 그리고 `DetectionRedisNodes` 빈(`writeNodes = [NamedNode("write1",..), NamedNode("write2",..)]`, `readNode = redisRead`). 실서버 이식 시 이 빈만 공통 모듈 빈으로 바꾸면 된다는 주석 1줄.
  - `FakeAuthFilter` — order `Ordered.HIGHEST_PRECEDENCE + 50`(탐지 필터보다 뒤). 헤더 `X-Test-Encrypted-Ci`가 있으면 attribute `detection.encryptedCi`에 설정, `Authorization: Bearer invalid`면 401로 끊는다(인증 실패 경로 재현). 클래스 주석: 실서버에서는 제거.
  - `DemoController` — `GET /api/accounts`(목록), `GET /api/accounts/{id}`(상세), `GET /api/transactions`(목록), `POST /api/transfer`(일반), `GET /web/home`(웹뷰 예외 경로).
  - `application.yml` — `detection.hmac-secret: ${DETECTION_HMAC_SECRET:demo-only-secret}`, R04 `pathPatterns: [/api/accounts, /api/accounts/*, /api/transactions]`, R05 `pathPatterns: [/api/accounts/{id}]`, `idVariable: id`, R07 `headerExemptPaths: [/web/**]`, 데모에서는 **R01·R03·R07을 ENFORCE**로 시드(나머지 MONITOR), admin api-key `demo-admin-key`, datasource는 docker-compose Oracle(`detection/detection@localhost:1521/FREEPDB1`), `spring.sql.init`은 쓰지 않고 README에 스키마 실행 명령을 적는다.
  - `scripts/attack.sh` — `curl`로 (1) 정상 앱 헤더로 1초 15회, (2) 헤더 없이 curl UA, (3) `/api/accounts/1..150` 순차 조회를 실행하고 각 응답 코드 집계 출력.
  - `README.md` — 실행 순서(docker compose up → 스키마 적용 → `./gradlew :demo-app:bootRun` → `scripts/attack.sh` → 운영 API로 이력 조회 curl 예시), 실서버 이식 체크리스트(기존 인증이 `detection.encryptedCi` attribute 설정 / `DetectionRedisNodes` 빈을 공통 모듈 3연결로 구성 / Lettuce `REJECT_COMMANDS`·짧은 연결 타임아웃 권장 / 신뢰 프록시 CIDR / 헤더명 / HMAC 비밀키 보관 / 운영 API 노출 위치 / 룰을 MONITOR로 시작해 튜닝 후 ENFORCE 전환), **Redis 메모리 추정**(활성 고객 1명당 키 종류·대략 바이트 × 예시 동시 활성 10만 명 기준 표, 스펙 5.5 요구).

- [ ] **Step 1: 실패하는 테스트 작성** (`@SpringBootTest(webEnvironment=RANDOM_PORT)` + `@DynamicPropertySource`로 test fixtures의 Redis 2대·Oracle 주소 주입, `TestRestTemplate`)

공통 규칙:
- 모든 요청은 별도 지정이 없으면 정상 앱 헤더(`X-App-Version: 1.0.0`, `X-Device-Os: ANDROID`, `X-Os-Version: 14`, `X-Device-Id: dev-<테스트별 고유값>`)와 `User-Agent: DemoApp/1.0 okhttp/4.12`를 붙인다. (기본 HTTP 클라이언트 UA `Java-http-client`는 R07 차단 패턴에 걸린다.)
- `@BeforeEach`: 두 Redis `FLUSHALL`, `DTC_*` 테이블 TRUNCATE, `JdbcRuleProvider.seedIfMissing()` + `refresh()`.
- 1초 윈도우 버스트는 다음 초 경계 + 50ms까지 기다린 뒤 보낸다(고정 윈도우 경계에 걸려 11회가 둘로 쪼개지는 것 방지).

```java
// EndToEndDetectionTest
@Test void normalUser_underLimit_allOk()                // 1초 내 5회 → 전부 200
@Test void burst_escalatesAcrossWindows() {
  // 같은 사용자, R01 ENFORCE: 윈도우마다 11회씩 4번
  // → 1번째 윈도우 11번째 요청 200(WARN), 2번째 윈도우 11번째 429 RATE_LIMITED,
  //   4번째 윈도우 11번째 429 TEMPORARILY_BLOCKED, 이후 정상 속도 요청도 429 TEMPORARILY_BLOCKED
  // → DTC_EVENT에 DIMENSION=USER·RULE_ID=R01 이벤트 4건(DEVICE 차원 이벤트는 별도로 존재), DTC_BLOCK에 USER TEMP_BLOCK 1건
}
@Test void curlWithoutHeaders_anonymous_rejected403()   // 디바이스·사용자 없음 + UA curl → 403 BLOCKED, DTC_EVENT ACTION=REJECT
@Test void webviewExemptPath_missingHeadersAllowed()    // /web/home, 헤더 없음, UA "Mozilla/5.0 (Linux; Android 14; wv)" → 200
@Test void manualReleaseViaAdminApi_unblocks()          // TEMP 차단 상태 → GET /blocks?activeOnly=true로 id 확인 → release → 다음 요청 200

// FailedAuthDetectionTest  (@TestPropertySource: detection.rules.R03.threshold=20, detection.escalation.throttle-at=1 — 별도 컨텍스트)
@Test void failedAuthRequests_stillCountedByIp()        // Authorization: Bearer invalid로 150ms 간격 25회(R01에 안 걸리게) → 1~20번째 401, 21번째부터 429 RATE_LIMITED, DTC_EVENT에 DIMENSION=IP·RULE_ID=R03 1건

// RedisFailoverE2ETest  (자기 전용 Redis 컨테이너 2개를 직접 띄움 — 공유 컨테이너를 멈추지 않기 위함)
@Test void redisNodeStopped_serviceContinues()          // 노드 B stop → 정상 요청 200, 버스트 시 R01 WARN 이벤트가 DTC_EVENT에 기록됨
```

- [ ] **Step 2: 실패 확인** — `./gradlew :demo-app:test` → FAIL
- [ ] **Step 3: 구현**
- [ ] **Step 4: 통과 확인** — `./gradlew test` (전체) → PASS, 테스트 리포트에 SKIPPED 0건
- [ ] **Step 5: 수동 확인** — `docker compose up -d` → 스키마 적용 → `./gradlew :demo-app:bootRun` → `bash demo-app/scripts/attack.sh` 출력에 429/403이 나타나고, `curl -H 'X-Admin-Api-Key: demo-admin-key' -H 'X-Operator-Id: tester' localhost:8080/internal/detection/events`에 이벤트가 보인다.
- [ ] **Step 6: Commit** — `feat(demo): demo app wiring three Redis connections, end-to-end tests, and README`
