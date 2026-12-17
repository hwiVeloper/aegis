# 알림 대상 원문 표시(SubjectLabeler) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 서비스가 정한 표시 문자열(예: custId 원문)을 USER·DEVICE 탐지·차단 알림에만 실어 보낸다.

**Architecture:** 웹 계층이 요청의 원래 값 공급 함수(`Function<Dimension,String>`)를 엔진에 넘기고, 엔진은 알림을 낼 때만 `SubjectLabeler` 로 표시 문자열을 만들어 새 알림 메서드(라벨 인자 추가)로 전달한다. 합성 알림은 로깅에는 기존 메서드, 서비스 알림에는 새 메서드를 부른다. 증적 레코드는 바꾸지 않는다.

**Tech Stack:** Java 21, Spring Boot 3.5.16, JUnit 5, AssertJ, Mockito, Gradle.

**Spec:** `docs/superpowers/specs/2026-12-17-alert-subject-label-design.md`

## Global Constraints

- 원래 값·표시 문자열은 증적(`DetectionEvent`), Redis, aegis 로그, 예외 메시지에 절대 들어가지 않는다. labeler 예외는 클래스 이름만 로그.
- labeler 오류는 표시 없음(null)으로 처리하고 판정·응답을 바꾸지 않는다.
- 기존 공개 시그니처(엔진 생성자·evaluate 메서드, 알림 메서드, `ClientIdentityResolver`)는 유지하고 오버로드/default 로만 추가한다.
- 표시 문자열은 `SafeText.of(label, 128)` 로 정리(제어·줄바꿈·서식 문자 제거, 128바이트). 빈 결과는 null.
- labeler 는 USER·DEVICE 에서만, 원래 값이 null/blank 이면 부르지 않는다. 한 요청·차원당 최대 한 번.
- 버전 1.2.0 (`gradle.properties`, README 의 1.1.3 표기 전부).
- 테스트: `.\gradlew.bat :aegis:test`

## Review Focus

1. 기기 ID 헤더는 공격자가 정한다: 줄바꿈·제어 문자를 넣어 알림 메시지를 위조하려 해도 표시 문자열에서 제거돼야 한다 (Task 3 테스트).
2. labeler 가 예외를 던지거나 느려도 요청은 정상 판정 — 예외 메시지(원문 포함 가능)가 로그에 남으면 안 된다 (Task 3 테스트).
3. 기존 알림 구현체(`detected(event)` 만 재정의)는 계속 호출돼야 한다 (Task 1 테스트).
4. `aegis.alert` 로깅 알림 출력에 표시 문자열이 나오면 안 된다 (Task 1 테스트).
5. 수동 모드 `check(ci)` 에서 USER 라벨 원래 값은 넘긴 인자여야 한다(요청 attribute 아님) (Task 4 테스트).

---

### Task 1: 알림 API에 라벨 인자 추가, 합성 알림 라우팅

**Files:**
- Modify: `aegis/src/main/java/kr/co/hectofinancial/common/detection/ops/DetectionAlertNotifier.java`
- Modify: `aegis/src/main/java/kr/co/hectofinancial/common/detection/ops/CompositeAlertNotifier.java`
- Test: `aegis/src/test/java/kr/co/hectofinancial/common/detection/ops/AlertWiringTest.java`

**Interfaces:**
- Produces:
  - `default void detected(DetectionEvent event, String subjectLabel)` → 기본 `detected(event)`
  - `default void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause, String subjectLabel)` → 기본 4인자 호출
  - `CompositeAlertNotifier` 가 두 새 메서드를 재정의: 로깅 알림엔 기존 메서드, 서비스 알림엔 새 메서드. 기존 1·4인자 메서드는 라벨 null 로 새 메서드에 위임.

- [ ] Step 1: AlertWiringTest 에 테스트 추가
  - `labelledAlerts_reachHostsThatOverrideTheNewMethods`: 새 메서드만 재정의한 호스트가 `detected(event, "cust-1")`, `blockStarted(USER,"h1",TEMP_BLOCK,R01,"cust-1")` 의 라벨 `"cust-1"` 를 받는다.
  - `labelledAlerts_stillReachLegacyHosts`: 기존 `detected(event)` 만 재정의한 호스트도 `detected(event, "cust-1")` 호출 시 이벤트를 받는다(기존 TwoHosts 재사용).
  - `labelledAlerts_neverReachTheAlertLog`: `aegis.alert` 로거 ListAppender 로 메시지에 `"cust-1"` 이 없음을 확인.
- [ ] Step 2: 실행해 실패 확인 — `.\gradlew.bat :aegis:test --tests "*AlertWiringTest"` (컴파일 실패/FAIL)
- [ ] Step 3: 구현 — `fan(type, Consumer logCall, Consumer hostCall)` 로 나눠 로깅·호스트 호출을 분리.
- [ ] Step 4: 다시 실행해 PASS
- [ ] Step 5: Commit `feat(alert): carry an optional subject label to service notifiers`

### Task 2: SubjectLabeler 와 원래 값 조회

**Files:**
- Create: `aegis/src/main/java/kr/co/hectofinancial/common/detection/identity/SubjectLabeler.java`
- Modify: `.../identity/ClientIdentityResolver.java`, `.../identity/DefaultClientIdentityResolver.java`
- Test: `.../identity/DefaultClientIdentityResolverTest.java`

**Interfaces:**
- Produces:
  - `@FunctionalInterface public interface SubjectLabeler { String label(Dimension dimension, String rawValue); }`
  - `ClientIdentityResolver`: `default String rawSubject(HttpServletRequest req, Dimension d) { return null; }`
  - 기본 구현: DEVICE → `device-id-header` 값, USER → `EncryptedCiResolver.resolve(req)` (예외 시 null), IP → null.

- [ ] Step 1: 테스트 `rawSubject_device_isHeaderValue`, `rawSubject_user_isResolverValue`, `rawSubject_userResolverThrows_isNull`, `rawSubject_ip_isNull`
- [ ] Step 2: FAIL 확인 — `--tests "*DefaultClientIdentityResolverTest"`
- [ ] Step 3: 구현
- [ ] Step 4: PASS
- [ ] Step 5: Commit `feat(identity): add SubjectLabeler and ClientIdentityResolver.rawSubject`

### Task 3: 엔진이 알림에 라벨을 붙임

**Files:**
- Modify: `.../engine/DetectionEngine.java`
- Test: `.../engine/DetectionEngineTest.java` (기존 `verify(alert...).detected(any())`/`blockStarted(4인자)` 를 새 메서드 형태로 갱신)

**Interfaces:**
- Consumes: Task 1 알림 메서드, Task 2 `SubjectLabeler`
- Produces:
  - 생성자 오버로드: 기존 13인자 + `SubjectLabeler labeler` (null 허용)
  - `evaluatePreAuth(RequestInfo, ClientIdentity, Consumer<String> deferR07, Function<Dimension,String> rawSubjects)`
  - `evaluatePostAuth(RequestInfo, ClientIdentity, String deferredR07, Function<Dimension,String> rawSubjects)`
  - 기존 3인자 evaluate 는 `d -> null` 로 위임.

- [ ] Step 1: 테스트
  - `detected_carriesLabelFromRawValue`: labeler `(d, raw) -> d + ":" + raw`, rawSubjects `USER→"cust-1"` → `detected(event, "USER:cust-1")`, 증적 이벤트에 `cust-1` 없음.
  - `blockStarted_carriesLabel`: TEMP 블록 생성 시 `blockStarted(DEVICE,"dev1",TEMP_BLOCK,R01,"DEVICE:raw-dev")`.
  - `ipSubject_neverCallsLabeler`: IP 블록에서 labeler 미호출, 라벨 null.
  - `label_stripsControlCharacters`: raw `"dev\nFAKE: x"` → 라벨에 `\n` 없음.
  - `labelerThrows_alertWithoutLabel_noMessageLogged`: labeler 가 `IllegalStateException("secret-raw")` → `detected(event, null)`, 결정 동일, 로그에 `secret-raw` 없음.
  - `labelComputedOncePerDimension`: 한 요청에 USER 위반 2건 → labeler 1회 호출.
  - `noLabeler_labelIsNull`.
- [ ] Step 2: FAIL 확인 — `--tests "*DetectionEngineTest"`
- [ ] Step 3: 구현 — `run()` 안에서 차원별 lazy memo, `SafeText.of(x,128)`, 예외는 `LogThrottle` 로 클래스 이름만 WARN.
- [ ] Step 4: PASS (기존 테스트 포함)
- [ ] Step 5: Commit `feat(engine): label USER/DEVICE alerts with the host's SubjectLabeler`

### Task 4: 웹 계층·자동 구성 연결

**Files:**
- Modify: `.../web/PreAuthDetectionFilter.java`, `.../web/PostAuthDetectionInterceptor.java`, `.../web/AegisUserCheck.java`, `.../config/DetectionAutoConfiguration.java`
- Test: `.../web/AegisUserCheckTest.java`, `.../config/DetectionAutoConfigurationTest.java`

**Interfaces:**
- Consumes: Task 2 `rawSubject`, Task 3 evaluate 오버로드·생성자
- 필터·인터셉터: `d -> resolver.rawSubject(req, d)`. `AegisUserCheck`: USER → `check()` 인자, 그 외 → `resolver.rawSubject(req, d)`.
- 자동 구성: `ObjectProvider<SubjectLabeler>.getIfAvailable()` 를 엔진 생성자에 전달.

- [ ] Step 1: 테스트
  - AegisUserCheckTest `manualCheck_passesTheGivenValueAsUserRaw`: 엔진 mock 에 넘어간 rawSubjects 함수가 USER 에 `check()` 인자를 돌려줌.
  - DetectionAutoConfigurationTest `subjectLabelerBean_isUsedByTheEngine`: 컨텍스트에 labeler 빈이 있으면 엔진이 그것을 사용(엔진 필드 리플렉션 또는 공개 getter 없이 동작 검증 가능한 방식으로).
- [ ] Step 2: FAIL 확인
- [ ] Step 3: 구현
- [ ] Step 4: `.\gradlew.bat :aegis:test` 전체 PASS
- [ ] Step 5: Commit `feat(web): pass raw subject values to the engine for alert labels`

### Task 5: 문서와 버전

**Files:**
- Modify: `README.md` (6장에 6.3 "대상 원문 표시" 추가, 예시 labeler·알림 구현, 메신저 보관·128바이트·빠른 처리 주의; 1.1.3 → 1.2.0), `gradle.properties`

- [ ] Step 1: README 6.3 작성, 6.1 의 "CI·디바이스는 해시로만" 문구에 예외 명시, 버전 표기 갱신
- [ ] Step 2: `.\gradlew.bat build` 성공
- [ ] Step 3: Commit `docs: document SubjectLabeler; chore: version 1.2.0`
