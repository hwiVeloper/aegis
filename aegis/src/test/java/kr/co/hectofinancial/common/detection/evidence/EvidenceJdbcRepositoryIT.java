package kr.co.hectofinancial.common.detection.evidence;

import static kr.co.hectofinancial.common.detection.evidence.EvidenceTestData.event;
import static kr.co.hectofinancial.common.detection.evidence.EvidenceTestData.withLong;
import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class EvidenceJdbcRepositoryIT {

    private final JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource());
    private final EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables());

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    @Test
    void insertBatch_persistsAllColumns() {
        DetectionEvent e = event("e-1");
        repo.insertBatch(List.of(e));

        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM DTC_EVENT WHERE EVENT_ID='e-1'");
        assertThat(row.get("RULE_ID")).isEqualTo("R02");
        assertThat(row.get("ACTION")).isEqualTo("WARN");
        assertThat(row.get("SUBJECT_HASH")).isEqualTo("hash-u1");
        assertThat(row.get("WOULD_BE_ACTION")).isEqualTo("THROTTLE");
        assertThat(row.get("DIMENSION")).isEqualTo("USER");
        assertThat(row.get("PREV_STAGE")).isEqualTo("NORMAL");
        assertThat(row.get("NEW_STAGE")).isEqualTo("WARN");
        assertThat(row.get("RULE_MODE")).isEqualTo("ENFORCE");
        assertThat(row.get("HTTP_METHOD")).isEqualTo("GET");
        assertThat(((Number) row.get("OBSERVED")).doubleValue()).isEqualTo(301.0);
        assertThat(((Number) row.get("THRESHOLD")).doubleValue()).isEqualTo(300.0);
        assertThat(repo.countAll()).isEqualTo(1);
    }

    @Test
    void clientHeaders_storedAsOneJsonColumn_roundTripKeepingOrder() {
        java.util.Map<String, String> h = new java.util.LinkedHashMap<>();
        h.put("X-Os-Version", "14");
        h.put("X-App-Version", "5.2.1");
        h.put("A-Last", "한글");
        repo.insertBatch(List.of(EvidenceTestData.withHeaders("e-h", h), EvidenceTestData.withHeaders("e-none", Map.of())));
        assertThat(jdbc.queryForObject("SELECT CLIENT_HEADERS FROM DTC_EVENT WHERE EVENT_ID='e-h'", String.class))
                .isEqualTo("{\"X-Os-Version\":\"14\",\"X-App-Version\":\"5.2.1\",\"A-Last\":\"한글\"}");
        assertThat(jdbc.queryForObject("SELECT CLIENT_HEADERS FROM DTC_EVENT WHERE EVENT_ID='e-none'", String.class))
                .isNull();
        var items = repo.search(new EvidenceJdbcRepository.EventSearch(java.time.Instant.parse("2026-12-10T00:00:00Z"),
                java.time.Instant.parse("2026-12-11T00:00:00Z"), null, null, null, null, 0, 10)).items();
        DetectionEvent back = items.stream().filter(x -> x.eventId().equals("e-h")).findFirst().orElseThrow();
        assertThat(back.clientHeaders()).isEqualTo(h);
        assertThat(List.copyOf(back.clientHeaders().keySet())).containsExactly("X-Os-Version", "X-App-Version", "A-Last");
        assertThat(items.stream().filter(x -> x.eventId().equals("e-none")).findFirst().orElseThrow().clientHeaders())
                .isNull();
    }

    @Test
    void occurredAt_roundTripsAsUtcRegardlessOfJvmZone() {
        java.util.TimeZone old = java.util.TimeZone.getDefault();
        try {
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Asia/Seoul"));
            DetectionEvent e = event("e-utc");
            repo.insertBatch(List.of(e));
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("America/New_York"));
            assertThat(repo.findOccurredAt("e-utc")).isEqualTo(e.occurredAt());
        } finally {
            java.util.TimeZone.setDefault(old);
        }
    }

    @Test
    void nullableFields_storedAsNull() {
        DetectionEvent e = event("e-null");
        DetectionEvent n = new DetectionEvent("e-null", e.occurredAt(), null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);
        repo.insertBatch(List.of(n));
        assertThat(repo.countAll()).isEqualTo(1);
    }

    @Test
    void longValues_truncatedToColumnWidth() {
        String longUa = "u".repeat(2000);
        String longPath = "가".repeat(600);
        String longDetail = "d".repeat(1000);
        repo.insertBatch(List.of(withLong("e-long", longUa, longPath, longDetail), event("e-ok")));

        assertThat(repo.countAll()).isEqualTo(2);
        Map<String, Object> row = jdbc.queryForMap("SELECT USER_AGENT, REQUEST_PATH, DETAIL FROM DTC_EVENT WHERE EVENT_ID='e-long'");
        assertThat(((String) row.get("USER_AGENT"))).hasSize(512);
        assertThat(((String) row.get("REQUEST_PATH")).getBytes(java.nio.charset.StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(512);
        assertThat(((String) row.get("DETAIL"))).hasSize(256);
    }

    @Test
    void duplicates_ignoredOnReimportPath() {
        DetectionEvent e = event("e-dup");
        assertThat(repo.insertIgnoringDuplicates(List.of(e))).isEqualTo(1);
        assertThat(repo.insertIgnoringDuplicates(List.of(e, event("e-new")))).isEqualTo(1);
        assertThat(repo.countAll()).isEqualTo(2);
    }

    @Test
    void autoCommitFalsePool_evidencePersists() {
        EvidenceJdbcRepository strict = new EvidenceJdbcRepository(DbTestSupport.strictPool(DbTestSupport.dataSource()), DbTestSupport.tables());
        strict.insertBatch(List.of(event("s1"), event("s2")));
        assertThat(strict.insertIgnoringDuplicates(List.of(event("s2"), event("s3")))).isEqualTo(1);
        assertThat(repo.countAll()).isEqualTo(3);
    }
}
