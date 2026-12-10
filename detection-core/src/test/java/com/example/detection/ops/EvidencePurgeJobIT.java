package com.example.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.admin.AdminAuditRepository;
import com.example.detection.block.BlockTestSupport;
import com.example.detection.support.DbTestSupport;
import com.example.detection.support.RedisTestSupport;
import com.example.detection.support.TestClock;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;

class EvidencePurgeJobIT {

    private static final Instant NOW = Instant.parse("2026-12-10T03:30:00Z");

    private final TestClock clock = new TestClock(NOW);
    private final DataSource ds = DbTestSupport.dataSource();
    private final JdbcTemplate jdbc = new JdbcTemplate(ds);
    private final AdminAuditRepository audit =
            new AdminAuditRepository(ds, Mockito.mock(DetectionAlertNotifier.class), clock);

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
        RedisTestSupport.flushAll();
    }

    private EvidencePurgeJob job(String serverId) {
        return new EvidencePurgeJob(ds, new RedisJobLock(BlockTestSupport.bothNodes(), "det:", serverId), audit,
                clock, 365, "0 30 3 * * *", null);
    }

    private void insertEvents(int count, Instant at) {
        Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        List<String> ids = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            ids.add(UUID.randomUUID().toString());
        }
        jdbc.batchUpdate("INSERT INTO DTC_EVENT (EVENT_ID, OCCURRED_AT, RULE_ID) VALUES (?,?,?)", ids, 1000,
                (ps, id) -> {
                    ps.setString(1, id);
                    ps.setTimestamp(2, Timestamp.from(at), utc);
                    ps.setString(3, "R01");
                });
    }

    private long events() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM DTC_EVENT", Long.class);
    }

    private List<Map<String, Object>> auditRows() {
        return jdbc.queryForList("SELECT * FROM DTC_ADMIN_AUDIT WHERE ACTION_TYPE = 'EVIDENCE_PURGE'");
    }

    @Test
    void deletesOnlyOlderThanRetention() {
        insertEvents(2, NOW.minus(366, ChronoUnit.DAYS));
        insertEvents(1, NOW.minus(1, ChronoUnit.DAYS));
        insertEvents(1, NOW.minus(364, ChronoUnit.DAYS));

        assertThat(job("srv1").purge()).isEqualTo(2);
        assertThat(events()).isEqualTo(2);
    }

    @Test
    void deletesMoreThanOneBatch() {
        insertEvents(10_500, NOW.minus(400, ChronoUnit.DAYS));
        insertEvents(5, NOW.minus(10, ChronoUnit.DAYS));

        assertThat(job("srv1").purge()).isEqualTo(10_500);
        assertThat(events()).isEqualTo(5);
        assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).endsWith("deleted=10500");
    }

    @Test
    void neverTouchesOtherTables() {
        Timestamp old = Timestamp.from(NOW.minus(1000, ChronoUnit.DAYS));
        jdbc.update("INSERT INTO DTC_BLOCK (DIMENSION, SUBJECT_HASH, BLOCK_TYPE, STARTED_AT) VALUES ('IP','h','TEMP_BLOCK',?)",
                old);
        jdbc.update("INSERT INTO DTC_RULE_HIST (RULE_ID, CHANGED_AT) VALUES ('R01', ?)", old);
        jdbc.update("INSERT INTO DTC_ADMIN_AUDIT (ACTION_TYPE, CREATED_AT) VALUES ('RULE_UPDATE', ?)", old);
        insertEvents(3, NOW.minus(400, ChronoUnit.DAYS));

        assertThat(job("srv1").purge()).isEqualTo(3);

        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Long.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE_HIST", Long.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_ADMIN_AUDIT WHERE ACTION_TYPE = 'RULE_UPDATE'",
                Long.class)).isEqualTo(1);
    }

    @Test
    void skipsWhenLockHeld() {
        insertEvents(3, NOW.minus(400, ChronoUnit.DAYS));
        RedisJobLock other = new RedisJobLock(BlockTestSupport.bothNodes(), "det:", "otherServer");
        assertThat(other.tryLock("evidence-purge", Duration.ofHours(1))).isTrue();

        assertThat(job("srv1").purge()).isZero();
        assertThat(events()).isEqualTo(3);
        assertThat(auditRows()).isEmpty();
    }

    @Test
    void purgeIsAudited() {
        insertEvents(2, NOW.minus(366, ChronoUnit.DAYS));

        job("srv1").purge();

        List<Map<String, Object>> rows = auditRows();
        assertThat(rows).hasSize(1);
        Map<String, Object> row = rows.get(0);
        assertThat(row.get("OPERATOR_ID")).isEqualTo("SYSTEM");
        assertThat(row.get("TARGET")).isEqualTo("DTC_EVENT");
        assertThat(row.get("RESULT")).isEqualTo("OK");
        assertThat(row.get("PARAMS_SUMMARY")).isEqualTo("cutoff=" + NOW.minus(365, ChronoUnit.DAYS) + ",deleted=2");
    }

    @Test
    void zeroRowsStillAudited() {
        job("srv1").purge();
        assertThat(auditRows()).hasSize(1);
        assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).endsWith("deleted=0");
    }

    @Test
    void databaseFailure_auditedAsFailed_andNothingThrown() {
        DataSource broken = new org.springframework.jdbc.datasource.DelegatingDataSource(ds) {
            @Override
            public java.sql.Connection getConnection() throws SQLException {
                throw new SQLException("db down");
            }
        };
        EvidencePurgeJob job = new EvidencePurgeJob(broken, new RedisJobLock(BlockTestSupport.bothNodes(), "det:",
                "srv1"), audit, clock, 365, "0 30 3 * * *", null);

        assertThat(job.purge()).isZero();

        List<Map<String, Object>> rows = auditRows();
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0).get("RESULT")).isEqualTo("FAILED");
        assertThat(rows.get(0).get("OPERATOR_ID")).isEqualTo("SYSTEM");
    }

    @Test
    void stopsEarlyWhenTimeBudgetExceeded_andRemainsResumable() {
        insertEvents(3_500, NOW.minus(400, ChronoUnit.DAYS));
        EvidencePurgeJob limited = new EvidencePurgeJob(ds, new RedisJobLock(BlockTestSupport.bothNodes(), "det:",
                "srv1"), audit, clock, 365, "0 30 3 * * *", null, 1_000, Duration.ofNanos(1));

        assertThat(limited.purge()).isEqualTo(1_000);
        assertThat(events()).isEqualTo(2_500);
        assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).contains("timeLimit=true");

        // next run (lock still held by this server's TTL -> use a fresh flush as the next day would)
        RedisTestSupport.flushAll();
        assertThat(job("srv1").purge()).isEqualTo(2_500);
        assertThat(events()).isZero();
    }

    @Test
    void retentionBelowOneDay_isRejected() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new EvidencePurgeJob(ds, new RedisJobLock(BlockTestSupport.bothNodes(), "det:", "s"), audit,
                        clock, 0, "0 30 3 * * *", null));
    }
}
