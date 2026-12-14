package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.admin.AdminAuditRepository;
import kr.co.hectofinancial.common.detection.block.BlockTestSupport;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import kr.co.hectofinancial.common.detection.support.TestClock;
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
            new AdminAuditRepository(ds, DbTestSupport.tables(), Mockito.mock(DetectionAlertNotifier.class), clock);

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
        RedisTestSupport.flushAll();
    }

    private EvidencePurgeJob job(String serverId) {
        return new EvidencePurgeJob(ds, DbTestSupport.tables(), new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", serverId), audit,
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
        jdbc.update("INSERT INTO DTC_BLOCK (BLOCK_ID, DIMENSION, SUBJECT_HASH, BLOCK_TYPE, STARTED_AT) VALUES ('b1','IP','h','TEMP_BLOCK',?)",
                old);
        jdbc.update("INSERT INTO DTC_RULE_HIST (HIST_ID, RULE_ID, CHANGED_AT) VALUES ('h1', 'R01', ?)", old);
        jdbc.update("INSERT INTO DTC_ADMIN_AUDIT (AUDIT_ID, ACTION_TYPE, CREATED_AT) VALUES ('a1', 'RULE_UPDATE', ?)", old);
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
        RedisJobLock other = new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "otherServer");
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
        EvidencePurgeJob job = new EvidencePurgeJob(broken, DbTestSupport.tables(), new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:",
                "srv1"), audit, clock, 365, "0 30 3 * * *", null);

        assertThat(job.purge()).isZero();

        List<Map<String, Object>> rows = auditRows();
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0).get("RESULT")).isEqualTo("FAILED");
        assertThat(rows.get(0).get("OPERATOR_ID")).isEqualTo("SYSTEM");
    }

    /** Nano clock that advances 30 minutes per reading: start=0, before batch 1 = 30 min, before batch 2 = 60 min. */
    private static java.util.function.LongSupplier thirtyMinutesPerReading() {
        long[] t = {-Duration.ofMinutes(30).toNanos()};
        return () -> t[0] += Duration.ofMinutes(30).toNanos();
    }

    private EvidencePurgeJob job(DataSource purgeDs, int batch, java.util.function.LongSupplier nano,
            DetectionScheduler scheduler, String cron) {
        return new EvidencePurgeJob(purgeDs, DbTestSupport.tables(), new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "srv1"), audit,
                clock, 365, cron, scheduler, batch, Duration.ofMinutes(50), nano);
    }

    private boolean lockPresent() {
        return BlockTestSupport.exists(RedisTestSupport.nodeA(), "aegis:lock:evidence-purge")
                || BlockTestSupport.exists(RedisTestSupport.nodeB(), "aegis:lock:evidence-purge");
    }

    @Test
    void stopsWhenTimeBudgetExceededBeforeABatch_andResumesNextRun() {
        insertEvents(3_500, NOW.minus(400, ChronoUnit.DAYS));

        assertThat(job(ds, 1_000, thirtyMinutesPerReading(), null, "0 30 3 * * *").purge()).isEqualTo(1_000);
        assertThat(events()).isEqualTo(2_500);
        assertThat(auditRows()).hasSize(1);
        assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).contains("deleted=1000")
                .contains("timeLimit=true");
        assertThat(lockPresent()).isFalse();

        assertThat(job("srv1").purge()).isEqualTo(2_500);
        assertThat(events()).isZero();
    }

    @Test
    void lockIsReleasedAfterACompletedRun_andAfterAFailedOne() {
        insertEvents(2, NOW.minus(400, ChronoUnit.DAYS));
        job("srv1").purge();
        assertThat(lockPresent()).isFalse();
        // so another server (or the next run) can take it immediately
        assertThat(new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "other")
                .tryLock("evidence-purge", Duration.ofHours(1))).isTrue();
        RedisTestSupport.flushAll();

        DataSource broken = new org.springframework.jdbc.datasource.DelegatingDataSource(ds) {
            @Override
            public java.sql.Connection getConnection() throws SQLException {
                throw new SQLException("db down");
            }
        };
        job(broken, 1_000, System::nanoTime, null, "0 30 3 * * *").purge();
        assertThat(lockPresent()).isFalse();
    }

    @Test
    void interruptStopsBetweenBatches_auditsOnce_andReleasesLock() throws Exception {
        insertEvents(3_500, NOW.minus(400, ChronoUnit.DAYS));
        long[] t = {0};
        int[] reads = {0};
        // the 3rd reading (before batch 2) interrupts the purge thread
        java.util.function.LongSupplier nano = () -> {
            if (++reads[0] == 3) {
                Thread.currentThread().interrupt();
            }
            return t[0];
        };
        int[] result = {-1};
        Thread th = new Thread(() -> result[0] = job(ds, 1_000, nano, null, "0 30 3 * * *").purge());
        th.start();
        th.join(10_000);

        assertThat(result[0]).isEqualTo(1_000);
        assertThat(events()).isEqualTo(2_500);
        assertThat(auditRows()).hasSize(1);
        assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).contains("interrupted=true");
        assertThat(lockPresent()).isFalse();
    }

    /** Slow connections so a multi-batch purge spans many scheduler time slices; records each purge connection. */
    private DataSource slowDs(List<String> trace) {
        return new org.springframework.jdbc.datasource.DelegatingDataSource(ds) {
            @Override
            public java.sql.Connection getConnection() throws SQLException {
                trace.add("batch");
                try {
                    Thread.sleep(40);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return super.getConnection();
            }
        };
    }

    private static void await(java.util.function.BooleanSupplier c) throws InterruptedException {
        long end = System.currentTimeMillis() + 15_000;
        while (!c.getAsBoolean() && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
    }

    @Test
    void multiBatchPurgeLetsOtherScheduledTasksRunBetweenBatches() throws Exception {
        insertEvents(3_500, NOW.minus(400, ChronoUnit.DAYS));
        List<String> trace = new java.util.concurrent.CopyOnWriteArrayList<>();
        DetectionScheduler scheduler = new DetectionScheduler();
        scheduler.scheduleWithFixedDelay("other", () -> trace.add("other"), 5);
        job(slowDs(trace), 500, System::nanoTime, scheduler, "* * * * * *");
        scheduler.start();
        try {
            await(() -> !auditRows().isEmpty());
            assertThat(auditRows()).hasSize(1);
            assertThat(events()).isZero();
            int firstBatch = trace.indexOf("batch");
            int lastBatch = trace.lastIndexOf("batch");
            assertThat(lastBatch).isGreaterThan(firstBatch);
            // every gap between consecutive batches contained an execution of the other task
            int others = 0;
            for (int i = firstBatch; i <= lastBatch; i++) {
                if (trace.get(i).equals("other")) {
                    others++;
                }
            }
            assertThat(others).isGreaterThanOrEqualTo(6);
            assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).endsWith("deleted=3500");
            assertThat(lockPresent()).isFalse();
        } finally {
            scheduler.stop();
        }
    }

    @Test
    void schedulerStoppedBetweenBatches_droppedOneShotIsFinishedOnDestroy() throws Exception {
        insertEvents(5_000, NOW.minus(400, ChronoUnit.DAYS));
        DetectionScheduler scheduler = new DetectionScheduler();
        EvidencePurgeJob job = job(ds, 500, System::nanoTime, scheduler, "* * * * * *");
        java.util.concurrent.CountDownLatch stopped = new java.util.concurrent.CountDownLatch(1);
        // runs on the scheduler thread right after batch 1 queued its follow-up: stop => the one-shot is dropped
        job.afterBatchScheduled = () -> {
            scheduler.stop();
            stopped.countDown();
        };
        scheduler.start();
        assertThat(stopped.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
        Thread.sleep(300);
        assertThat(events()).isEqualTo(4_500); // exactly one batch, nothing more runs
        assertThat(auditRows()).isEmpty();
        assertThat(lockPresent()).isTrue();

        job.destroy(); // context shutdown: finish the run

        assertThat(auditRows()).hasSize(1);
        assertThat(auditRows().get(0).get("PARAMS_SUMMARY").toString()).contains("deleted=500")
                .contains("interrupted=true");
        assertThat(lockPresent()).isFalse();
        job.destroy(); // idempotent
        assertThat(auditRows()).hasSize(1);
    }

    @Test
    void auditFailureStillReleasesTheLock() {
        insertEvents(2, NOW.minus(400, ChronoUnit.DAYS));
        AdminAuditRepository throwing = new AdminAuditRepository(ds, DbTestSupport.tables(), Mockito.mock(DetectionAlertNotifier.class), clock) {
            @Override
            public void record(String o, String a, String t, String p, String r, String ip) {
                throw new IllegalStateException("audit down");
            }
        };
        EvidencePurgeJob job = new EvidencePurgeJob(ds, DbTestSupport.tables(), new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:",
                "srv1"), throwing, clock, 365, "0 30 3 * * *", null);
        try {
            job.purge();
        } catch (RuntimeException expected) {
            // the audit failure may surface, but must not keep the lock
        }
        assertThat(lockPresent()).isFalse();
    }

    @Test
    void retentionBelowOneDay_isRejected() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new EvidencePurgeJob(ds, DbTestSupport.tables(), new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "s"), audit,
                        clock, 0, "0 30 3 * * *", null));
    }
}
