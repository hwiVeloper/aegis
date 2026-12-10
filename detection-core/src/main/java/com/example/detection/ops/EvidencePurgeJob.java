package com.example.detection.ops;

import com.example.detection.admin.AdminAuditRepository;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Calendar;
import java.util.TimeZone;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Deletes {@code DTC_EVENT} rows older than the retention period (365 days by default, financial audit), in batches
 * of 10,000 rows, each in its own short transaction on a private transaction manager so Oracle undo stays small and a
 * pool with auto-commit=false still commits. Only {@code DTC_EVENT} is touched: block history, rule history and the
 * admin audit trail are never purged.
 *
 * <p>Runs on {@link DetectionScheduler} (cron, R19) under the cross-server {@link RedisJobLock} "evidence-purge"
 * (1 hour TTL); the loop stops after 55 minutes so the lock cannot expire mid-purge - the rest is deleted by the next
 * run. Every run that got the lock is audited in {@code DTC_ADMIN_AUDIT} (operator SYSTEM, action EVIDENCE_PURGE).
 */
public class EvidencePurgeJob {

    private static final Logger LOG = LoggerFactory.getLogger(EvidencePurgeJob.class);

    static final String LOCK_NAME = "evidence-purge";
    static final Duration LOCK_TTL = Duration.ofHours(1);
    static final Duration MAX_RUN = Duration.ofMinutes(55);
    static final int BATCH_SIZE = 10_000;
    /** One batch of 10,000 rows can take a while on a busy Oracle; the generic 10 s evidence timeout is too short. */
    static final int QUERY_TIMEOUT_SECONDS = 300;

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final RedisJobLock lock;
    private final AdminAuditRepository audit;
    private final Clock clock;
    private final int retentionDays;
    private final int batchSize;
    private final Duration maxRun;
    private final String deleteSql;

    /** @param scheduler may be null (tests call {@link #purge()} directly) */
    public EvidencePurgeJob(DataSource dataSource, RedisJobLock lock, AdminAuditRepository audit, Clock clock,
            int retentionDays, String cron, DetectionScheduler scheduler) {
        this(dataSource, lock, audit, clock, retentionDays, cron, scheduler, BATCH_SIZE, MAX_RUN);
    }

    EvidencePurgeJob(DataSource dataSource, RedisJobLock lock, AdminAuditRepository audit, Clock clock,
            int retentionDays, String cron, DetectionScheduler scheduler, int batchSize, Duration maxRun) {
        if (retentionDays < 1) {
            throw new IllegalArgumentException("evidence retention must be >= 1 day but was " + retentionDays);
        }
        CronExpression.parse(cron); // fail fast on a bad expression even without a scheduler
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.lock = lock;
        this.audit = audit;
        this.clock = clock;
        this.retentionDays = retentionDays;
        this.batchSize = batchSize;
        this.maxRun = maxRun;
        this.deleteSql = "DELETE FROM DTC_EVENT WHERE OCCURRED_AT < ? AND ROWNUM <= " + batchSize;
        if (scheduler != null) {
            scheduler.scheduleCron("evidence-purge", this::purge, cron);
        }
    }

    /** @return the number of rows deleted by this run (0 when another server holds the lock) */
    public int purge() {
        if (!lock.tryLock(LOCK_NAME, LOCK_TTL)) {
            LOG.debug("evidence purge skipped: lock not acquired");
            return 0;
        }
        Instant cutoff = clock.instant().minus(retentionDays, ChronoUnit.DAYS);
        Timestamp cutoffTs = Timestamp.from(cutoff);
        Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        long start = System.nanoTime();
        int total = 0;
        boolean timeLimit = false;
        String result = "OK";
        try {
            while (true) {
                int n = deleteBatch(cutoffTs, utc);
                total += n;
                if (n < batchSize) {
                    break;
                }
                if (System.nanoTime() - start > maxRun.toNanos()) {
                    timeLimit = true;
                    LOG.warn("evidence purge stopped after {} (time budget); {} rows deleted so far, the rest is "
                            + "left for the next run", maxRun, total);
                    break;
                }
            }
        } catch (RuntimeException e) {
            result = "FAILED";
            LOG.error("evidence purge failed after deleting {} rows (cutoff {}): {}", total, cutoff, e.toString());
        }
        LOG.info("evidence purge {}: deleted {} DTC_EVENT rows older than {}", result, total, cutoff);
        audit.record("SYSTEM", "EVIDENCE_PURGE", "DTC_EVENT",
                "cutoff=" + cutoff + ",deleted=" + total + (timeLimit ? ",timeLimit=true" : ""), result, null);
        return total;
    }

    private int deleteBatch(Timestamp cutoff, Calendar utc) {
        Integer n = tx.execute(s -> jdbc.update(deleteSql, ps -> ps.setTimestamp(1, cutoff, utc)));
        return n == null ? 0 : n;
    }
}
