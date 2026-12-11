package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.ops.LogThrottle;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;

/**
 * Persists SYSTEM block rows off the request thread (R37): one named daemon thread with a bounded queue. A full queue,
 * a database failure and blocks still queued at shutdown all go to the {@link Fallback} (the evidence fallback file,
 * {@code "type":"BLOCK"}), which the reimport job turns into BLOCK-table rows later. The caller never waits for Oracle.
 */
public class SystemBlockWriter implements DisposableBean {

    public static final int DEFAULT_QUEUE_CAPACITY = 1000;
    public static final long DEFAULT_SHUTDOWN_WAIT_MS = 5_000;

    private static final Logger LOG = LoggerFactory.getLogger(SystemBlockWriter.class);

    /** Where a block goes when its row cannot be written now. */
    @FunctionalInterface
    public interface Fallback {
        void write(BlockRecord block) throws Exception;
    }

    private final ThreadPoolExecutor executor;
    private final Fallback fallback;
    private final long shutdownWaitMs;
    private final LogThrottle warnThrottle = new LogThrottle(Clock.systemUTC());

    private SystemBlockWriter() {
        this.executor = null;
        this.fallback = null;
        this.shutdownWaitMs = 0;
    }

    public SystemBlockWriter(int queueCapacity, long shutdownWaitMs, Fallback fallback) {
        this.fallback = fallback;
        this.shutdownWaitMs = shutdownWaitMs;
        this.executor = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(Math.max(1, queueCapacity)), r -> {
                    Thread t = new Thread(r, "detection-block-recorder");
                    t.setDaemon(true);
                    return t;
                }, new ThreadPoolExecutor.AbortPolicy());
    }

    /**
     * Runs the write on the calling thread and lets failures propagate. Only for tests and callers that already run
     * off the request thread; the auto-configuration always uses the asynchronous writer.
     */
    public static SystemBlockWriter synchronous() {
        return new SystemBlockWriter();
    }

    public boolean isAsync() {
        return executor != null;
    }

    void submit(BlockRecord block, Consumer<BlockRecord> persist) {
        if (executor == null) {
            persist.accept(block);
            return;
        }
        try {
            executor.execute(new Task(block, persist));
        } catch (RejectedExecutionException e) {
            toFallback(block, executor.isShutdown() ? "WRITER_STOPPED" : "QUEUE_FULL", null);
        }
    }

    private final class Task implements Runnable {
        private final BlockRecord block;
        private final Consumer<BlockRecord> persist;

        Task(BlockRecord block, Consumer<BlockRecord> persist) {
            this.block = block;
            this.persist = persist;
        }

        @Override
        public void run() {
            try {
                persist.accept(block);
            } catch (Throwable t) {
                toFallback(block, "DB_ERROR", t);
            }
        }
    }

    private void toFallback(BlockRecord b, String reason, Throwable cause) {
        // file I/O fails on an interrupted thread (shutdownNow interrupts the worker): park the flag
        boolean interrupted = Thread.interrupted();
        try {
            fallback.write(b);
            long suppressed = warnThrottle.tryAcquire(reason);
            if (suppressed >= 0) {
                LOG.warn("System block row not written to Oracle ({}): kept in the evidence fallback file for "
                        + "reimport ({} similar suppressed){}", reason, suppressed,
                        cause == null ? "" : ": " + cause);
            }
        } catch (Throwable ex) {
            // last resort: the block is already enforced in Redis; keep the history recoverable from the log
            LOG.error("SYSTEM_BLOCK_ROW_LOST reason={} dimension={} subject={} type={} cause={} startedAt={} "
                    + "expiresAt={}", reason, b.dimension(), b.subjectHash(), b.blockType(), b.causeRule(),
                    b.startedAt(), b.expiresAt(), ex);
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** Lets queued blocks finish for a short while, then sends whatever is left to the fallback file. */
    @Override
    public void destroy() {
        if (executor == null) {
            return;
        }
        executor.shutdown();
        try {
            if (executor.awaitTermination(shutdownWaitMs, TimeUnit.MILLISECONDS)) {
                return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        List<Runnable> pending = executor.shutdownNow();
        for (Runnable r : pending) {
            if (r instanceof Task t) {
                toFallback(t.block, "WRITER_STOPPED", null);
            }
        }
    }
}
