package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import kr.co.hectofinancial.common.detection.admin.AdminAuditRepository;
import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.block.BlockRedisWriter;
import kr.co.hectofinancial.common.detection.block.BlockRepository;
import kr.co.hectofinancial.common.detection.block.BlockService;
import kr.co.hectofinancial.common.detection.block.BlockTestSupport;
import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.PageResponse;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.EvidencePurgeJob;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import kr.co.hectofinancial.common.detection.rule.JdbcRuleProvider;
import kr.co.hectofinancial.common.detection.rule.PropertiesRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import kr.co.hectofinancial.common.detection.rule.RuleUpdate;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Every repository writes and reads only the configured tables: with prefix {@code TB_DTC_} the default {@code DTC_}
 * tables (which live in the same database) keep their row counts.
 */
class PrefixedTablesIT {

    private static final String PREFIX = "TB_DTC_";
    private static final List<String> SUFFIXES = List.of("EVENT", "BLOCK", "RULE", "RULE_HIST", "ADMIN_AUDIT");

    private final DataSource ds = DbTestSupport.dataSource("", PREFIX);
    private final DetectionTables tables = DetectionTables.of("", PREFIX);
    private final JdbcTemplate jdbc = new JdbcTemplate(ds);
    private final DetectionAlertNotifier alert = mock(DetectionAlertNotifier.class);

    @BeforeEach
    void clean() {
        DbTestSupport.dataSource(); // default DTC_ tables exist in the same database
        DbTestSupport.truncateAll("", PREFIX);
        RedisTestSupport.flushAll();
    }

    private Map<String, Long> defaultCounts() {
        Map<String, Long> m = new LinkedHashMap<>();
        for (String s : SUFFIXES) {
            m.put("DTC_" + s, jdbc.queryForObject("SELECT COUNT(*) FROM DTC_" + s, Long.class));
        }
        return m;
    }

    private long count(String table) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + table, Long.class);
    }

    @Test
    void evidence_batchInsertAndSearch_usePrefixedTable() {
        Map<String, Long> before = defaultCounts();
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(ds, tables);
        DetectionEvent e = EvidenceTestData.event("p-1");
        repo.insertBatch(List.of(e, EvidenceTestData.event("p-2")));

        assertThat(count("TB_DTC_EVENT")).isEqualTo(2);
        assertThat(repo.countAll()).isEqualTo(2);
        assertThat(repo.findOccurredAt("p-1")).isEqualTo(e.occurredAt());
        PageResponse<DetectionEvent> page = repo.search(new EvidenceJdbcRepository.EventSearch(
                e.occurredAt().minusSeconds(1), e.occurredAt().plusSeconds(1), RuleId.R02, null, null, null, 0, 10));
        assertThat(page.items()).extracting(DetectionEvent::eventId).containsExactlyInAnyOrder("p-1", "p-2");
        assertThat(repo.insertIgnoringDuplicates(List.of(e, EvidenceTestData.event("p-3")))).isEqualTo(1);
        assertThat(repo.insertSystemBlockIfAbsent(FallbackBlock.of(Dimension.USER, hex(9),
                kr.co.hectofinancial.common.detection.core.Stage.TEMP_BLOCK, RuleId.R01, Instant.now(),
                Instant.now().plusSeconds(600)))).isTrue();
        assertThat(count("TB_DTC_BLOCK")).isEqualTo(1);
        assertThat(defaultCounts()).isEqualTo(before);
    }

    @Test
    void blocks_manualBlockReleaseAndSyncQueries_usePrefixedTable() {
        Map<String, Long> before = defaultCounts();
        BlockRepository repo = new BlockRepository(ds, tables, Clock.systemUTC());
        BlockService service = new BlockService(repo, new BlockRedisWriter(BlockTestSupport.bothNodes(), "aegis:"),
                alert, Clock.systemUTC(), 86400);

        BlockRecord b = service.manualBlock(Dimension.USER, hex(1), Duration.ofMinutes(10), "fraud", "op-kim");
        assertThat(count("TB_DTC_BLOCK")).isEqualTo(1);
        assertThat(repo.findActive(Instant.now())).extracting(BlockRecord::blockId).containsExactly(b.blockId());
        assertThat(repo.findById(b.blockId())).isPresent();

        service.release(b.blockId(), "checked", "op-kim");
        assertThat(repo.findActive(Instant.now())).isEmpty();
        assertThat(repo.findReleasedSince(Instant.now().minusSeconds(60))).hasSize(1);
        repo.updateHitCount(b.blockId(), 7);
        assertThat(repo.findById(b.blockId()).orElseThrow().hitCount()).isEqualTo(7);
        assertThat(defaultCounts()).isEqualTo(before);
    }

    @Test
    void rules_seedChangeAndHistory_usePrefixedTables() {
        Map<String, Long> before = defaultCounts();
        DetectionProperties props = new DetectionProperties();
        props.afterPropertiesSet();
        JdbcRuleProvider provider = new JdbcRuleProvider(ds, tables, new PropertiesRuleProvider(props), null, 1000,
                new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        provider.afterPropertiesSet();
        assertThat(count("TB_DTC_RULE")).isEqualTo(RuleId.values().length);

        RuleAdminService admin = new RuleAdminService(ds, tables, provider, alert);
        admin.update(RuleId.R01, new RuleUpdate(null, null, 42L, null, null), "op-kim", "tuning");
        assertThat(jdbc.queryForObject("SELECT THRESHOLD FROM TB_DTC_RULE WHERE RULE_ID='R01'", Long.class))
                .isEqualTo(42L);
        assertThat(count("TB_DTC_RULE_HIST")).isEqualTo(1);
        assertThat(provider.get(RuleId.R01).threshold()).isEqualTo(42L);
        assertThat(defaultCounts()).isEqualTo(before);
    }

    @Test
    void auditAndPurge_usePrefixedTables() {
        Map<String, Long> before = defaultCounts();
        AdminAuditRepository audit = new AdminAuditRepository(ds, tables, alert, Clock.systemUTC());
        audit.record("op-kim", "MANUAL_BLOCK", "U:x", "p", "OK", "127.0.0.1");
        assertThat(count("TB_DTC_ADMIN_AUDIT")).isEqualTo(1);

        Instant now = Instant.now();
        insertEvent("TB_DTC_EVENT", now.minus(400, ChronoUnit.DAYS));
        insertEvent("TB_DTC_EVENT", now.minus(400, ChronoUnit.DAYS));
        insertEvent("TB_DTC_EVENT", now.minus(1, ChronoUnit.DAYS));
        EvidencePurgeJob purge = new EvidencePurgeJob(ds, tables,
                new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "srv-p"), audit, Clock.systemUTC(), 365,
                "0 30 3 * * *", null);
        assertThat(purge.purge()).isEqualTo(2);
        assertThat(count("TB_DTC_EVENT")).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT TARGET FROM TB_DTC_ADMIN_AUDIT WHERE ACTION_TYPE='EVIDENCE_PURGE'",
                String.class)).isEqualTo("TB_DTC_EVENT");
        assertThat(defaultCounts()).isEqualTo(before);
    }

    @Test
    void schemaQualifiedTables_evidenceRoundTrip() {
        DataSource owned = DbTestSupport.dataSource("AEGIS_OWN", "TB_");
        DbTestSupport.truncateAll("AEGIS_OWN", "TB_");
        Map<String, Long> before = defaultCounts();
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(owned, DetectionTables.of("AEGIS_OWN", "TB_"));
        DetectionEvent e = EvidenceTestData.event("s-1");
        repo.insertBatch(List.of(e));

        assertThat(count("AEGIS_OWN.TB_EVENT")).isEqualTo(1);
        assertThat(repo.findOccurredAt("s-1")).isEqualTo(e.occurredAt());
        assertThat(repo.search(new EvidenceJdbcRepository.EventSearch(e.occurredAt().minusSeconds(1), null, null,
                null, null, null, 0, 10)).items()).extracting(DetectionEvent::eventId).containsExactly("s-1");
        assertThat(defaultCounts()).isEqualTo(before);
    }

    private void insertEvent(String table, Instant at) {
        jdbc.update("INSERT INTO " + table + " (EVENT_ID, OCCURRED_AT, RULE_ID) VALUES (?,?,?)",
                ps -> {
                    ps.setString(1, UUID.randomUUID().toString());
                    ps.setTimestamp(2, Timestamp.from(at),
                            java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC")));
                    ps.setString(3, "R01");
                });
    }

    private static String hex(long n) {
        return String.format("%064x", n);
    }
}
