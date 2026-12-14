# VARCHAR2 시퀀스 ID와 unique index 키 구현 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** aegis 의 NUMBER IDENTITY 키(BLOCK_ID, HIST_ID, AUDIT_ID)를 설정 가능한 형식의 VARCHAR2 시퀀스 ID 로 바꾸고, 다섯 테이블의 PK 제약을 unique index 로 바꾼다.

**Architecture:** `evidence` 패키지에 채번 모델(`IdTable`, `IdFormat`, `DetectionIdGenerator`, `SequenceIdGenerator`)을 두고,
`DetectionDatabase` 가 생성기를 함께 들고 다닌다. 저장소는 INSERT 직전에 생성기에서 ID 를 받아 넣는다. 설정(`aegis.jdbc.id.*`)은
`DetectionJdbcAutoConfiguration` 에서 검증·해석해 생성기를 만든다. 앱이 `DetectionIdGenerator` 빈을 주면 그것을 쓴다.

**Tech Stack:** Java 21, Spring Boot 3.5.16, Spring JDBC, H2(Oracle 모드) 테스트, JUnit 5 + AssertJ.

**Spec:** `docs/superpowers/specs/2026-12-14-varchar-sequence-ids-design.md`

## Global Constraints

- 새 의존성 없음. Java 21, Spring Boot 3.5.16.
- 대상 DB 는 Oracle 12.1: 식별자(테이블·인덱스·시퀀스 이름) 30바이트 이내. 테스트는 H2 `MODE=Oracle` 이 같은 `schema-oracle.sql` 을 쓴다.
- ID 컬럼 `VARCHAR2(40)`, ID 최대 길이 40.
- 기본 시퀀스 이름: `<schema.><테이블접두어>BL_SQ`, `RH_SQ`, `AA_SQ`. unique index 이름: `<테이블접두어>EV_PK`, `BL_PK`, `RU_PK`, `RH_PK`, `AA_PK`.
- 기본 형식(설정 없음): 접두어·날짜 없음, 일련번호 10자리 0 채움(`0000000001`).
- 날짜는 앱 `Clock` 의 `Asia/Seoul` 기준. 일련번호가 자리수를 넘으면 예외(잘라 내지 않는다).
- 설정 오류는 기동 실패, 메시지에 `aegis.jdbc.id` 속성 경로가 들어간다.
- `aegis.*` 속성은 모두 한국어 Javadoc 설명(설정 메타데이터, `ConfigurationMetadataTest`).
- 1.1.0 은 미배포 - 버전 그대로, 마이그레이션 SQL 없음.
- 빌드: `JAVA_HOME=C:/jdk-21 JAVA_TOOL_OPTIONS=-Djdk.net.unixdomain.tmpdir=E:/tmp ./gradlew -Dorg.gradle.jvmargs="-Xmx1g -Dfile.encoding=MS949" <task>`
- 커밋 메시지 끝: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. `git add` 는 경로를 명시.

## Review Focus

1. 시퀀스 값이 자리수를 넘을 때(예: digits 3 에 1000) - 잘린 값으로 키가 겹치지 않고 예외가 나야 한다. → Task 1 `formatRejectsOverflow`.
2. `aegis.jdbc.schema` 를 쓰고 테이블별 `sequence` 를 덮어쓴 경우 - 덮어쓴 시퀀스도 그 스키마로 불려야 한다. → Task 1 `qualifiesSequenceWithSchema`, Task 2 `overrideSequenceGetsSchema`.
3. 테이블마다 형식이 다를 때 차단 목록 순서 - 문자열 ID 순이 아니라 시작 시각 순. → Task 3 `findActiveOrdersByStartedAt`.
4. 운영 API 해제 경로에 이상한 ID(`..`, 41자, 공백, 한글) - 400 `INVALID_REQUEST`, DB 조회 없음. → Task 3 `releaseRejectsMalformedId`.
5. 날짜가 바뀌는 자정 전후 - DB `SYSDATE` 가 아니라 앱 시계 KST 날짜가 들어간다. → Task 1 `formatUsesKstDate`.

---

### Task 1: 채번 모델과 시퀀스 DDL

**Files:**
- Create: `aegis/src/main/java/kr/co/hectofinancial/common/detection/evidence/IdTable.java`
- Create: `.../evidence/IdFormat.java`, `.../evidence/DetectionIdGenerator.java`, `.../evidence/SequenceIdGenerator.java`
- Modify: `.../evidence/DetectionTables.java` (시퀀스 이름 도우미)
- Modify: `aegis/src/main/resources/detection/schema-oracle.sql` (시퀀스 3개 추가만, 테이블은 Task 3 에서)
- Test: `aegis/src/test/java/kr/co/hectofinancial/common/detection/evidence/IdFormatTest.java` (신규), `SequenceIdGeneratorIT.java` (신규), `DetectionTablesTest.java`

**Interfaces:**
- Produces:
  - `public enum IdTable { BLOCK, RULE_HIST, ADMIN_AUDIT; String sequenceSuffix(); String propertyName(); }` - 접미어 `BL_SQ`/`RH_SQ`/`AA_SQ`, 속성 이름 `block`/`rule-hist`/`admin-audit`.
  - `public interface DetectionIdGenerator { String next(IdTable table); }`
  - `public record IdFormat(String prefix, String dateFormat, int digits, String sequence)` - `sequence` 는 스키마까지 붙은 이름.
    - `public static final int MAX_ID_LENGTH = 40;`
    - `public static IdFormat of(String property, String prefix, String dateFormat, int digits, String sequence)` - 검증 실패 시 `IllegalArgumentException`, 메시지는 `property` 로 시작.
    - `public int length()` = 접두어 길이 + 날짜 패턴 길이 + digits.
    - `public String format(long number, Instant now)` - 자리 넘침이면 `IllegalStateException`.
  - `public final class SequenceIdGenerator implements DetectionIdGenerator`
    - `public static final ZoneId ZONE = ZoneId.of("Asia/Seoul");`
    - `public SequenceIdGenerator(DataSource dataSource, Map<IdTable, IdFormat> formats, Clock clock)` - 세 테이블이 모두 있어야 함.
    - `public static SequenceIdGenerator defaults(DataSource dataSource, DetectionTables tables, Clock clock)` - 기본 형식.
  - `DetectionTables`: `public String sequence(IdTable t)` (기본 시퀀스, 스키마 포함), `public String qualify(String name)` (테이블과 같은 스키마를 붙임).

검증 규칙(`IdFormat.of`): 접두어 `[A-Za-z0-9_-]{0,20}`; 날짜 패턴 `(yyyy|yy|MM|dd|HH|mm|ss)*` (고정 폭이라 패턴 길이 = 출력 길이);
digits 1~18(시퀀스 값을 `long` 으로 읽음); `length() <= 40`; 시퀀스 이름 `([A-Za-z][A-Za-z0-9_$#]*\.)?[A-Za-z][A-Za-z0-9_$#]*`, 점 뒤 부분 30자 이내.
설계 문서의 digits 1~30 은 `long` 범위 때문에 1~18 로 좁힌다.

- [ ] **Step 1: 실패하는 테스트 작성**

```java
class IdFormatTest {
    static final Instant T = Instant.parse("2026-12-14T15:30:00Z"); // KST 2026-12-15 00:30

    @Test void formatsPrefixDateAndPaddedNumber() {
        assertThat(IdFormat.of("p", "ABC", "yyyyMMdd", 10, "DTC_BL_SQ").format(123, T)).isEqualTo("ABC202612150000000123");
    }
    @Test void formatsNumberOnlyByDefault() {
        assertThat(IdFormat.of("p", "", "", 10, "DTC_BL_SQ").format(1, T)).isEqualTo("0000000001");
    }
    @Test void formatUsesKstDate() {
        assertThat(IdFormat.of("p", "", "yyyyMMdd", 3, "S").format(7, T)).startsWith("20261215");
    }
    @Test void formatRejectsOverflow() {
        assertThatThrownBy(() -> IdFormat.of("p", "", "", 3, "S").format(1000, T))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("S").hasMessageContaining("3");
    }
    @Test void rejectsBadValues() {
        assertThatThrownBy(() -> IdFormat.of("aegis.jdbc.id.prefix", "A B", "", 10, "S")).hasMessageStartingWith("aegis.jdbc.id.prefix");
        assertThatThrownBy(() -> IdFormat.of("x", "", "yyyy-MM", 10, "S")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 0, "S")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 19, "S")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "A".repeat(20), "yyyyMMddHHmmss", 10, "S")).hasMessageContaining("40");
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 10, "BAD-SEQ")).isInstanceOf(IllegalArgumentException.class);
    }
}
```

`DetectionTablesTest` 에 추가:

```java
@Test void defaultSequencesFollowPrefix() {
    DetectionTables t = DetectionTables.of("", "TB_DTC_");
    assertThat(t.sequence(IdTable.BLOCK)).isEqualTo("TB_DTC_BL_SQ");
    assertThat(t.sequence(IdTable.ADMIN_AUDIT)).isEqualTo("TB_DTC_AA_SQ");
}
@Test void qualifiesSequenceWithSchema() {
    DetectionTables t = DetectionTables.of("OWNER", "DTC_");
    assertThat(t.sequence(IdTable.RULE_HIST)).isEqualTo("OWNER.DTC_RH_SQ");
    assertThat(t.qualify("SQ_BLOCK")).isEqualTo("OWNER.SQ_BLOCK");
    assertThat(DetectionTables.of("", "DTC_").qualify("SQ_BLOCK")).isEqualTo("SQ_BLOCK");
}
@Test void longestPrefixKeepsSequenceWithin30Bytes() {
    String p = "P".repeat(DetectionTables.MAX_PREFIX_LENGTH);
    for (IdTable id : IdTable.values()) {
        assertThat(DetectionTables.of("", p).sequence(id).length()).isLessThanOrEqualTo(30);
    }
}
@Test void ddlCreatesThreeSequences() {
    String ddl = DbTestSupport.renderedDdl("", "DTC_");
    assertThat(ddl).contains("CREATE SEQUENCE DTC_BL_SQ", "CREATE SEQUENCE DTC_RH_SQ", "CREATE SEQUENCE DTC_AA_SQ");
}
```

`SequenceIdGeneratorIT` (H2, `DbTestSupport.dataSource("", "SQ_")` 로 따로 둔 테이블):

```java
@Test void numbersIncreasePerTableIndependently() {
    var gen = SequenceIdGenerator.defaults(ds, DetectionTables.of("", "SQ_"), Clock.systemUTC());
    String b1 = gen.next(IdTable.BLOCK);
    gen.next(IdTable.ADMIN_AUDIT); // 다른 시퀀스는 BLOCK 번호를 건드리지 않음
    String b2 = gen.next(IdTable.BLOCK);
    assertThat(b1).matches("\\d{10}");
    assertThat(Long.parseLong(b2)).isEqualTo(Long.parseLong(b1) + 1);
}
@Test void usesConfiguredFormat() {
    Clock fixed = Clock.fixed(Instant.parse("2026-12-14T01:00:00Z"), ZoneOffset.UTC);
    var t = DetectionTables.of("", "SQ_");
    Map<IdTable, IdFormat> f = Map.of(
            IdTable.BLOCK, IdFormat.of("b", "BLK", "yyyyMMdd", 6, t.sequence(IdTable.BLOCK)),
            IdTable.RULE_HIST, IdFormat.of("r", "", "", 10, t.sequence(IdTable.RULE_HIST)),
            IdTable.ADMIN_AUDIT, IdFormat.of("a", "", "", 10, t.sequence(IdTable.ADMIN_AUDIT)));
    assertThat(new SequenceIdGenerator(ds, f, fixed).next(IdTable.BLOCK)).matches("BLK20261214\\d{6}");
}
@Test void missingSequenceNamesIt() {
    var t = DetectionTables.of("", "SQ_");
    Map<IdTable, IdFormat> f = new EnumMap<>(IdTable.class);
    for (IdTable id : IdTable.values()) f.put(id, IdFormat.of("x", "", "", 10, "NO_SUCH_SQ"));
    assertThatThrownBy(() -> new SequenceIdGenerator(ds, f, Clock.systemUTC()).next(IdTable.BLOCK))
            .hasMessageContaining("NO_SUCH_SQ");
}
```

- [ ] **Step 2: 테스트 실행 - 컴파일 실패 확인**

Run: `<빌드> :aegis:test --tests '*IdFormatTest' --tests '*SequenceIdGeneratorIT' --tests '*DetectionTablesTest'`
Expected: FAIL (IdTable 등 없음)

- [ ] **Step 3: 구현**

- `schema-oracle.sql` 끝(GRANT 주석 앞)에 `CREATE SEQUENCE ${SCHEMA}${PREFIX}BL_SQ START WITH 1 INCREMENT BY 1 NOCACHE;` (RH_SQ, AA_SQ 같음)와
  "캐시·CYCLE 은 기관 표준대로 바꿔도 됨" 주석, GRANT 주석에 `GRANT SELECT ON ${SCHEMA}${PREFIX}BL_SQ TO <APP_ACCOUNT>;` 3줄.
- `SequenceIdGenerator.next`: `SELECT <sequence>.NEXTVAL FROM DUAL` 을 `JdbcTemplate.queryForObject(..., Long.class)` 로(진행 중 트랜잭션이 있으면 같은 연결을 씀), `format(n, clock.instant())`.
  DB 오류는 시퀀스 이름을 담은 `IllegalStateException` 으로 감싼다. 시퀀스 이름은 `IdFormat` 이 검증했으므로 SQL 에 이어 붙여도 안전.
- `DetectionTables.qualify`: `block()` 이름에 점이 있으면 점까지의 앞부분을 붙인다. `sequence(t)` = `block()` 에서 끝의 `BLOCK` 을 뗀 것 + `t.sequenceSuffix()`.

- [ ] **Step 4: 테스트 통과 확인**

Run: Step 2 와 같음. Expected: PASS. 이어서 `<빌드> :aegis:test` 전체도 PASS(시퀀스만 추가했으므로 기존 테스트 영향 없음).

- [ ] **Step 5: 커밋** - `feat(jdbc): sequence-based id formats for aegis tables`

---

### Task 2: 설정 `aegis.jdbc.id` 와 생성기 빈

**Files:**
- Modify: `.../config/DetectionProperties.java` (`Jdbc` 안에 `Id`, `IdTables`, `IdOverride`)
- Modify: `.../evidence/DetectionDatabase.java` (생성기 구성 요소 추가)
- Modify: `.../config/DetectionJdbcAutoConfiguration.java`
- Test: `.../config/DetectionJdbcAutoConfigurationTest.java`, `.../config/ConfigurationMetadataTest.java`

**Interfaces:**
- Consumes: Task 1 의 `IdFormat.of`, `SequenceIdGenerator`, `DetectionTables.sequence/qualify`, `IdTable.propertyName`.
- Produces:
  - `DetectionProperties.Jdbc.getId()` → `Id { String prefix = ""; String dateFormat = ""; int digits = 10; IdTables tables; }`,
    `IdTables { IdOverride block, ruleHist, adminAudit; }`, `IdOverride { String prefix; String dateFormat; Integer digits; String sequence; }` (null = 공통값 사용). 모든 필드 한국어 Javadoc.
  - `public record DetectionDatabase(DataSource dataSource, DetectionTables tables, DetectionIdGenerator ids)` +
    `public DetectionDatabase(DataSource dataSource, DetectionTables tables)` (= `SequenceIdGenerator.defaults(dataSource, tables, Clock.systemUTC())`).
  - `static Map<IdTable, IdFormat> DetectionJdbcAutoConfiguration.idFormats(DetectionTables tables, DetectionProperties.Jdbc.Id id)` - 속성 경로는
    덮어쓴 값이면 `aegis.jdbc.id.tables.<propertyName>.<항목>`, 공통값이면 `aegis.jdbc.id.<항목>`. 덮어쓴 `sequence` 는 `tables.qualify` 로 스키마를 붙인다.
  - `detectionDatabase` 빈: `ObjectProvider<DetectionIdGenerator>` 가 있으면 그것, 없으면 `new SequenceIdGenerator(ds, idFormats(...), clock)`
    (`ObjectProvider<Clock>`, 없으면 `Clock.systemUTC()`). 앱 생성기가 있어도 `idFormats` 검증은 하지 않는다(쓰지 않는 설정).

- [ ] **Step 1: 실패하는 테스트 작성** (`DetectionJdbcAutoConfigurationTest` 의 기존 `ApplicationContextRunner` 방식으로)

```java
@Test void overridesApplyPerTable() {
    runner.withPropertyValues("aegis.jdbc.id.prefix=ABC", "aegis.jdbc.id.tables.block.prefix=BLK",
            "aegis.jdbc.id.tables.admin-audit.date-format=yyyyMMdd").run(ctx -> {
        var f = DetectionJdbcAutoConfiguration.idFormats(DetectionTables.of("", "DTC_"),
                ctx.getBean(DetectionProperties.class).getJdbc().getId());
        assertThat(f.get(IdTable.BLOCK).prefix()).isEqualTo("BLK");
        assertThat(f.get(IdTable.RULE_HIST).prefix()).isEqualTo("ABC");
        assertThat(f.get(IdTable.ADMIN_AUDIT).dateFormat()).isEqualTo("yyyyMMdd");
        assertThat(ctx.getBean(DetectionDatabase.class).ids().next(IdTable.BLOCK)).startsWith("BLK");
    });
}
@Test void overrideSequenceGetsSchema() {
    var id = new DetectionProperties.Jdbc.Id();
    id.getTables().getBlock().setSequence("SQ_BLOCK");
    assertThat(DetectionJdbcAutoConfiguration.idFormats(DetectionTables.of("OWNER", "DTC_"), id).get(IdTable.BLOCK).sequence())
            .isEqualTo("OWNER.SQ_BLOCK");
}
@Test void invalidSettingFailsStartupNamingProperty() {
    runner.withPropertyValues("aegis.jdbc.id.tables.rule-hist.prefix=A B").run(ctx ->
            assertThat(ctx).getFailure().rootCause().hasMessageContaining("aegis.jdbc.id.tables.rule-hist.prefix"));
}
@Test void appGeneratorWins() {
    runner.withBean(DetectionIdGenerator.class, () -> t -> "X1").run(ctx ->
            assertThat(ctx.getBean(DetectionDatabase.class).ids().next(IdTable.BLOCK)).isEqualTo("X1"));
}
```

`ConfigurationMetadataTest.keyPropertiesAreDocumented` 목록에 `aegis.jdbc.id.prefix`, `aegis.jdbc.id.date-format`, `aegis.jdbc.id.digits`,
`aegis.jdbc.id.tables.block.sequence` 추가.

- [ ] **Step 2: 실패 확인** - `<빌드> :aegis:test --tests '*DetectionJdbcAutoConfigurationTest' --tests '*ConfigurationMetadataTest'` → FAIL
- [ ] **Step 3: 구현** (위 Interfaces 대로)
- [ ] **Step 4: 통과 확인** - Step 2 명령 PASS, 이어서 `<빌드> :aegis:test` 전체 PASS
- [ ] **Step 5: 커밋** - `feat(jdbc): aegis.jdbc.id settings and the id generator bean`

---

### Task 3: 테이블 전환 - VARCHAR2 키, unique index, 문자열 blockId

이 작업은 한 번에 컴파일·통과해야 하는 묶음이다(DDL 에서 IDENTITY 를 빼는 순간 ID 를 넣지 않는 INSERT 가 모두 깨진다).

**Files:**
- Modify: `schema-oracle.sql` - 세 ID 컬럼 `VARCHAR2(40) NOT NULL`, IDENTITY 와 `CONSTRAINT ... PRIMARY KEY` 제거,
  다섯 테이블에 `CREATE UNIQUE INDEX ${SCHEMA}${PREFIX}XX_PK ON ${SCHEMA}${PREFIX}<테이블> (<키>);`, 머리 주석 갱신.
- Modify: `block/BlockRecord.java` (`String blockId`), `block/BlockRepository.java`, `block/BlockService.java`, `block/BlockSyncJob.java`,
  `ops/LoggingAlertNotifier.java`, `evidence/EvidenceJdbcRepository.java`, `rule/RuleAdminService.java`, `admin/AdminAuditRepository.java`,
  `admin/DetectionAdminController.java`, 저장소를 만드는 자동 구성 5곳(`DetectionAdmin/Block/Evidence/Purge/RuleAutoConfiguration`).
- Test: `BlockServiceIT`, `SystemBlockRecordingIT`, `EvidenceReimporterIT`, `RuleAdminServiceIT`, `AdminAuditRepositoryTest`,
  `DetectionAdminControllerIT`, `PrefixedTablesIT`, `DetectionTablesTest`, `BlockTestSupport` 및 컴파일이 깨지는 테스트, `demo-app` 의 `EndToEndDetectionTest`.

**Interfaces:**
- Consumes: `DetectionDatabase.ids()`, `DetectionIdGenerator.next(IdTable)`.
- Produces:
  - `BlockRecord(String blockId, ...)` - 아직 저장 전이면 `null`.
  - `BlockRepository(DataSource, DetectionTables, Clock, DetectionIdGenerator)`; 기존 짧은 생성자는 `SequenceIdGenerator.defaults(...)` 로 위임.
    `String insert(BlockRecord)`, `Optional<BlockRecord> findById(String)`, `boolean markReleased(String, Instant, String, String)`, `void updateHitCount(String, long)`.
  - `BlockService.release(String blockId, String reason, String operatorId)`.
  - `EvidenceJdbcRepository`, `RuleAdminService`, `AdminAuditRepository`: 가장 긴 생성자 끝에 `DetectionIdGenerator ids` 추가, 짧은 생성자는 기본 생성기로 위임.
    자동 구성은 모두 `db.ids()` 를 넘긴다.
  - `RuleAdminService.HIST_COLUMNS` 맨 앞에 `HIST_ID`, `AdminAuditRepository.COLUMNS` 맨 앞에 `AUDIT_ID`(기동 테이블 확인이 이 목록을 SELECT 하므로 키 컬럼도 확인됨; 바인드 순서도 맞춘다).
  - 운영 API `POST /blocks/{id}/release`: `@PathVariable("id") String id`, `[A-Za-z0-9_-]{1,40}` 아니면 `IllegalArgumentException`(→ 400 `INVALID_REQUEST`), 조회 전에 검사.
  - `findActive(...)`, `findReleasedSince` 정렬: `ORDER BY STARTED_AT, BLOCK_ID`. `search` 는 그대로.

- [ ] **Step 1: 실패하는 테스트 작성**

`DetectionTablesTest`:
```java
@Test void ddlUsesUniqueIndexesAndNoIdentity() {
    String ddl = DbTestSupport.renderedDdl("", "DTC_");
    assertThat(ddl).doesNotContain("PRIMARY KEY", "IDENTITY", "NUMBER GENERATED");
    assertThat(ddl).contains("CREATE UNIQUE INDEX DTC_EV_PK ON DTC_EVENT (EVENT_ID)", "CREATE UNIQUE INDEX DTC_BL_PK ON DTC_BLOCK (BLOCK_ID)",
            "CREATE UNIQUE INDEX DTC_RU_PK ON DTC_RULE (RULE_ID)", "CREATE UNIQUE INDEX DTC_RH_PK ON DTC_RULE_HIST (HIST_ID)",
            "CREATE UNIQUE INDEX DTC_AA_PK ON DTC_ADMIN_AUDIT (AUDIT_ID)", "BLOCK_ID VARCHAR2(40) NOT NULL");
}
```
`BlockServiceIT` (기존 수동 차단 테스트 옆):
```java
@Test void manualBlockGetsSequenceIdAndReleasesByIt() {
    BlockRecord r = service.manualBlock(Dimension.USER, "h1", Duration.ofMinutes(5), "test", "op");
    assertThat(r.blockId()).matches("\\d{10}");
    assertThat(service.release(r.blockId(), "done", "op").releasedAt()).isNotNull();
}
@Test void findActiveOrdersByStartedAt() {
    Iterator<String> ids = List.of("Z1", "A2").iterator();
    var repo = new BlockRepository(DbTestSupport.dataSource(), DbTestSupport.tables(), Clock.systemUTC(), t -> ids.next());
    Instant t0 = Instant.now();
    repo.insert(new BlockRecord(null, Dimension.USER, "o1", Stage.MANUAL_BLOCK, null, t0, null, null, null, null, "op", "r", 0));
    repo.insert(new BlockRecord(null, Dimension.USER, "o2", Stage.MANUAL_BLOCK, null, t0.plusSeconds(1), null, null, null, null, "op", "r", 0));
    assertThat(repo.findActive(t0.plusSeconds(2))).extracting(BlockRecord::blockId).containsSubsequence("Z1", "A2");
}
```
`RuleAdminServiceIT`: 룰 수정 뒤 `SELECT HIST_ID FROM DTC_RULE_HIST` 가 `\d{10}`.
`AdminAuditRepositoryTest`: `record(...)` 뒤 `AUDIT_ID` 가 `\d{10}`.
`SystemBlockRecordingIT` / `EvidenceReimporterIT`: 넣은 SYSTEM 행의 `BLOCK_ID` 가 null 이 아니고 `\d{10}`.
`DetectionAdminControllerIT`:
```java
@Test void releaseRejectsMalformedId() {
    for (String bad : List.of("a.b", "a".repeat(41), "a b", "가")) { // ".." 는 서버가 경로를 정규화하므로 쓰지 않음
        // 기존 IT 의 요청 도우미로 POST /internal/detection/blocks/{bad}/release (URL 인코딩)
        // 기대: 400, body code INVALID_REQUEST
    }
}
```
기존 `blockId` 숫자 비교(`isEqualTo(1L)`, JSON `"blockId":1`)는 문자열로 바꾼다.

- [ ] **Step 2: 실패 확인** - `<빌드> :aegis:test` → 컴파일/테스트 FAIL
- [ ] **Step 3: 구현** (위 Files·Interfaces 대로. INSERT 는 트랜잭션 안에서 `ids.next(...)` 로 ID 를 먼저 받고 컬럼 목록에 키를 넣는다. `GeneratedKeyHolder` 제거.)
- [ ] **Step 4: 통과 확인** - `<빌드> build` (aegis + demo-app 전체, `verifyPublication` 포함) PASS
- [ ] **Step 5: 커밋** - `feat(jdbc): VARCHAR2 sequence keys and unique indexes instead of identity primary keys`

---

### Task 4: 문서와 데모

**Files:**
- Modify: `README.md` - 3.2 DDL 안내(시퀀스·unique index, GRANT 에 시퀀스 `SELECT`), 4.3 설정 표에 `aegis.jdbc.id.*` 행, 9.1 기동 실패 메시지 표에 ID 설정 오류,
  운영 API 응답 예의 `blockId` 문자열, "시퀀스가 없으면 차단·이력·감사 INSERT 가 시퀀스 이름을 담은 오류로 실패" 운영 메모.
- Modify: `demo-app/src/main/resources/application.yml` - `aegis.jdbc.id` 예(`tables.block.prefix: BLK`) 한 줄과 주석.
- Modify: `docs/architecture/ARCHITECTURE.md`, `CLASS-DIAGRAM.md`, `class-relationships.html` 중 `BlockRecord`·`blockId`·DDL 을 다루는 부분이 있으면 맞춘다.
- Check: `rroundpay/scripts/release-blocks.{sh,ps1}` 가 blockId 를 문자열로 다루는지(변경 없을 것으로 예상 - 확인만).

- [ ] **Step 1:** 위 문서 수정
- [ ] **Step 2:** `grep -rn "IDENTITY\|PRIMARY KEY\|long blockId" README.md docs/architecture aegis/src/main` → 남은 것 없음 확인
- [ ] **Step 3:** `<빌드> build` PASS(데모 E2E 포함)
- [ ] **Step 4: 커밋** - `docs: sequence ids, unique indexes and aegis.jdbc.id settings`
