package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.admin.AdminAuditRepository;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Calendar;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Deletes EVENT-table rows ({@link DetectionTables#event()}) older than the retention period (365 days by default,
 * financial audit), in batches of 10,000 rows, each in its own short transaction on a private transaction manager so
 * Oracle undo stays small and a pool with auto-commit=false still commits. Only the EVENT table is touched: block
 * history, rule history and the admin audit trail are never purged.
 *
 * <p>Scheduling (R19/R33): the cron tick takes the cross-server {@link RedisJobLock} "evidence-purge" and deletes
 * <em>one batch</em>; while rows remain the job re-arms itself as a one-shot task on the same scheduler, so rule
 * refresh and block sync interleave instead of waiting for a long purge. The run ends when a batch comes back short,
 * the 50 minute budget (checked before each batch) is used up, the thread is interrupted or the scheduler stops; the
 * lock is then released (compare-and-delete) and one audit row with the run total is written
 * (ADMIN_AUDIT table: operator SYSTEM, action EVIDENCE_PURGE, target = the EVENT table name).
 */
public class EvidencePurgeJob implements DisposableBean {

    private static final Logger LOG = LoggerFactory.getLogger(EvidencePurgeJob.class);

    static final String LOCK_NAME = "evidence-purge";
    static final Duration LOCK_TTL = Duration.ofHours(1);
    static final Duration MAX_RUN = Duration.ofMinutes(50);
    static final int BATCH_SIZE = 10_000;
    /** One batch of 10,000 rows can take a while on a busy Oracle; the generic 10 s evidence timeout is too short. */
    static final int QUERY_TIMEOUT_SECONDS = 300;
    /** A scheduled run that has not progressed for this long was abandoned (scheduler stopped mid-run). */
    private static final long STALE_NANOS = Duration.ofMinutes(10).toNanos();

    /** State of one purge run (cutoff is fixed for the whole run). */
    private static final class Run {
        Instant cutoff;
        Timestamp cutoffTs;
        long startNanos;
        volatile long lastStepNanos;
        int total;
        boolean timeLimit;
        boolean interrupted;
        String result = "OK";
        final AtomicBoolean finished = new AtomicBoolean();
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final RedisJobLock lock;
    private final AdminAuditRepository audit;
    private final Clock clock;
    private final int retentionDays;
    private final int batchSize;
    private final Duration maxRun;
    private final LongSupplier nanoTime;
    private final String deleteSql;
    private final DetectionScheduler scheduler;
    private final String eventTable;
    private Run active; // the run driven by the scheduler; guarded by this
    /** Test seam: runs on the scheduler thread right after a follow-up batch was queued. */
    volatile Runnable afterBatchScheduled;

    /** @param scheduler may be null (tests call {@link #purge()} directly) */
    public EvidencePurgeJob(DataSource dataSource, DetectionTables tables, RedisJobLock lock,
            AdminAuditRepository audit, Clock clock, int retentionDays, String cron, DetectionScheduler scheduler) {
        this(dataSource, tables, lock, audit, clock, retentionDays, cron, scheduler, BATCH_SIZE, MAX_RUN,
                System::nanoTime);
    }

    EvidencePurgeJob(DataSource dataSource, DetectionTables tables, RedisJobLock lock, AdminAuditRepository audit,
            Clock clock, int retentionDays, String cron, DetectionScheduler scheduler, int batchSize, Duration maxRun,
            LongSupplier nanoTime) {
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
        this.nanoTime = nanoTime;
        this.eventTable = tables.event();
        this.deleteSql = "DELETE FROM " + eventTable + " WHERE OCCURRED_AT < ? AND ROWNUM <= " + batchSize;
        this.scheduler = scheduler;
        if (scheduler != null) {
            scheduler.scheduleCron("evidence-purge", this::cronTick, cron);
        }
    }

    /**
     * Runs a complete purge on the calling thread (all batches).
     *
     * @return the number of rows deleted by this run (0 when another server holds the lock)
     */
    public int purge() {
        Run run = begin();
        if (run == null) {
            return 0;
        }
        while (step(run)) {
            // next batch
        }
        finish(run);
        return run.total;
    }

    // ------------------------------------------------------------------------ scheduler-driven run

    private void cronTick() {
        synchronized (this) {
            if (active != null) {
                if (nanoTime.getAsLong() - active.lastStepNanos < STALE_NANOS) {
                    return; // previous run still in progress
                }
                LOG.warn("evidence purge: previous run made no progress for 10 minutes, abandoning it");
                Run stale = active;
                active = null;
                stale.interrupted = true;
                finish(stale);
            }
            active = begin();
            if (active == null) {
                return;
            }
        }
        continueRun();
    }

    private void continueRun() {
        Run run;
        synchronized (this) {
            run = active;
        }
        if (run == null) {
            return;
        }
        boolean more = step(run);
        if (more && scheduler != null && scheduler.scheduleOnce("evidence-purge", this::continueRun, 0)) {
            Runnable hook = afterBatchScheduled;
            if (hook != null) {
                hook.run();
            }
            return;
        }
        if (more) {
            run.interrupted = true; // scheduler stopped between batches
        }
        synchronized (this) {
            active = null;
        }
        finish(run);
    }

    /**
     * Context shutdown: the scheduler (stopped first) may have dropped the queued follow-up batch of an active run;
     * finish that run here so it is audited with its partial total and the lock is released.
     */
    @Override
    public void destroy() {
        Run r;
        synchronized (this) {
            r = active;
            active = null;
        }
        if (r != null) {
            r.interrupted = true;
            finish(r);
        }
    }

    // ------------------------------------------------------------------------ run mechanics

    /** @return a new run holding the lock, or null when another server has it */
    private Run begin() {
        if (!lock.tryLock(LOCK_NAME, LOCK_TTL)) {
            LOG.debug("evidence purge skipped: lock not acquired");
            return null;
        }
        Run r = new Run();
        r.cutoff = clock.instant().minus(retentionDays, ChronoUnit.DAYS);
        r.cutoffTs = Timestamp.from(r.cutoff);
        r.startNanos = nanoTime.getAsLong();
        r.lastStepNanos = r.startNanos;
        return r;
    }

    /** Deletes at most one batch. @return true when more rows probably remain and the run should continue */
    private boolean step(Run r) {
        if (Thread.currentThread().isInterrupted()) {
            r.interrupted = true;
            return false;
        }
        if (nanoTime.getAsLong() - r.startNanos > maxRun.toNanos()) {
            r.timeLimit = true;
            LOG.warn("evidence purge stopped after {} (time budget); {} rows deleted so far, the rest is left for "
                    + "the next run", maxRun, r.total);
            return false;
        }
        try {
            Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
            Integer n = tx.execute(s -> jdbc.update(deleteSql, ps -> ps.setTimestamp(1, r.cutoffTs, utc)));
            int deleted = n == null ? 0 : n;
            r.total += deleted;
            r.lastStepNanos = nanoTime.getAsLong();
            return deleted >= batchSize;
        } catch (RuntimeException e) {
            r.result = "FAILED";
            LOG.error("evidence purge failed after deleting {} rows (cutoff {}): {}", r.total, r.cutoff,
                    e.toString());
            return false;
        }
    }

    /** One audit row with the run total, then the lock is released. Runs even on an interrupted thread. */
    private void finish(Run r) {
        if (!r.finished.compareAndSet(false, true)) {
            return;
        }
        boolean wasInterrupted = Thread.interrupted(); // JDBC / Redis calls below must not see the flag
        try {
            LOG.info("evidence purge {}: deleted {} {} rows older than {}{}", r.result, r.total, eventTable, r.cutoff,
                    r.interrupted ? " (interrupted)" : "");
            audit.record("SYSTEM", "EVIDENCE_PURGE", eventTable,
                    "cutoff=" + r.cutoff + ",deleted=" + r.total + (r.timeLimit ? ",timeLimit=true" : "")
                            + (r.interrupted ? ",interrupted=true" : ""), r.result, null);
        } finally {
            try {
                lock.release(LOCK_NAME);
            } catch (RuntimeException e) {
                LOG.warn("evidence purge: lock release failed (expires by TTL): {}", e.toString());
            }
            if (wasInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
