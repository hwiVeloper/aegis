package kr.co.hectofinancial.common.detection.evidence;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

/**
 * Bounded queue + single daemon worker doing JDBC batch inserts. No event is dropped silently: queue overflow, a
 * stopped writer and database failures all divert to the fallback file; only if that also fails is the event content
 * written to the application log at ERROR (last resort) and an alert raised. While aegis is inactive (tables missing,
 * {@link DetectionActivation}) nothing is written anywhere and no worker thread is started.
 */
public class AsyncEvidenceWriter implements DetectionEventSink, SmartLifecycle {

    private static final Logger LOG = LoggerFactory.getLogger(AsyncEvidenceWriter.class);
    private static final long POLL_SLICE_MS = 100;

    private final EvidenceJdbcRepository repo;
    private final EvidenceFallbackLog fallback;
    private final DetectionAlertNotifier alert;
    private final DetectionMetrics metrics;
    private final BlockingQueue<DetectionEvent> queue;
    private final int batchSize;
    private final long flushIntervalMs;
    private final DetectionActivation activation;

    private volatile boolean running;
    private volatile boolean stopped;
    private volatile Runnable publishHook;
    private volatile long joinTimeoutMs = 30_000;
    private Thread worker;

    public AsyncEvidenceWriter(EvidenceJdbcRepository repo, EvidenceFallbackLog fallback,
            DetectionAlertNotifier alert, DetectionProperties.Evidence cfg) {
        this(repo, fallback, alert, cfg, new DetectionMetrics(new SimpleMeterRegistry()));
    }

    public AsyncEvidenceWriter(EvidenceJdbcRepository repo, EvidenceFallbackLog fallback,
            DetectionAlertNotifier alert, DetectionProperties.Evidence cfg, DetectionMetrics metrics) {
        this(repo, fallback, alert, cfg, metrics, new DetectionActivation());
    }

    public AsyncEvidenceWriter(EvidenceJdbcRepository repo, EvidenceFallbackLog fallback,
            DetectionAlertNotifier alert, DetectionProperties.Evidence cfg, DetectionMetrics metrics,
            DetectionActivation activation) {
        this.activation = activation;
        this.repo = repo;
        this.fallback = fallback;
        this.alert = alert;
        this.metrics = metrics;
        this.queue = new ArrayBlockingQueue<>(Math.max(1, cfg.getQueueCapacity()));
        this.metrics.bindQueueSize(queue::size);
        this.batchSize = Math.max(1, cfg.getBatchSize());
        this.flushIntervalMs = Math.max(1, cfg.getFlushIntervalMs());
    }

    @Override
    public void publish(DetectionEvent e) {
        if (e == null || !activation.isActive()) {
            return;
        }
        try {
            if (stopped) {
                toFallback(List.of(e), "WRITER_STOPPED");
                return;
            }
            Runnable hook = publishHook;
            if (hook != null) {
                hook.run();
            }
            if (!queue.offer(e)) {
                toFallback(List.of(e), "QUEUE_FULL");
            } else if (stopped) {
                // stop() may have finished draining before our offer landed: nobody will read the queue again
                drainToFallback("WRITER_STOPPED");
            }
        } catch (Throwable ex) {
            LOG.error("Evidence publish failed unexpectedly, event {}", e, ex);
        }
    }

    /** Test hook: runs between the stopped-check and the offer in publish(). */
    void setPublishHook(Runnable hook) {
        this.publishHook = hook;
    }

    void setJoinTimeoutMs(long ms) {
        this.joinTimeoutMs = ms;
    }

    @Override
    public synchronized void start() {
        if (running) {
            return;
        }
        stopped = false;
        running = true;
        if (!activation.isActive()) {
            return; // nothing will ever be published: no thread
        }
        worker = new Thread(this::runLoop, "detection-evidence-writer");
        worker.setDaemon(true);
        worker.start();
    }

    @Override
    public void stop() {
        Thread w;
        synchronized (this) {
            running = false;
            stopped = true;
            w = worker;
            worker = null;
        }
        boolean workerStuck = false;
        if (w != null) {
            try {
                w.join(joinTimeoutMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            workerStuck = w.isAlive();
        }
        if (workerStuck) {
            // the worker is blocked (e.g. hung DB): do not block shutdown on the same DB, keep the evidence on disk
            LOG.error("Evidence writer did not stop within {} ms, sending queued events to fallback file",
                    joinTimeoutMs);
            drainToFallback("DB_ERROR");
        } else {
            drainRemaining();
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public int getPhase() {
        // stops after the web server (which stops at a very high phase), so in-flight requests can still publish
        return Integer.MIN_VALUE + 1000;
    }

    private void runLoop() {
        while (running) {
            List<DetectionEvent> batch = new ArrayList<>();
            try {
                collectBatch(batch);
            } catch (InterruptedException ie) {
                // interrupt flag is cleared here; file I/O would fail on an interrupted thread, so restore it last
                running = false;
                stopped = true;
                if (!batch.isEmpty()) {
                    toFallback(batch, "WORKER_INTERRUPTED");
                }
                drainToFallback("WORKER_INTERRUPTED");
                Thread.currentThread().interrupt();
                return;
            } catch (Throwable t) {
                LOG.error("Evidence writer loop error", t);
            }
            if (!batch.isEmpty()) {
                flush(batch);
            }
        }
    }

    private void collectBatch(List<DetectionEvent> batch) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(flushIntervalMs);
        while (running && batch.size() < batchSize) {
            long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remainingMs <= 0) {
                break;
            }
            DetectionEvent e = queue.poll(Math.min(remainingMs, POLL_SLICE_MS), TimeUnit.MILLISECONDS);
            if (e != null) {
                batch.add(e);
                queue.drainTo(batch, batchSize - batch.size());
            }
        }
    }

    private void drainRemaining() {
        List<DetectionEvent> batch = new ArrayList<>();
        while (queue.drainTo(batch, batchSize) > 0) {
            flush(batch);
            batch = new ArrayList<>();
        }
    }

    private void drainToFallback(String reason) {
        List<DetectionEvent> batch = new ArrayList<>();
        while (queue.drainTo(batch, batchSize) > 0) {
            toFallback(batch, reason);
            batch = new ArrayList<>();
        }
    }

    private void flush(List<DetectionEvent> batch) {
        try {
            repo.insertBatch(batch);
        } catch (Throwable ex) {
            LOG.error("Evidence batch insert failed ({} events), writing to fallback file", batch.size(), ex);
            toFallback(batch, "DB_ERROR");
        }
    }

    private void toFallback(List<DetectionEvent> events, String reason) {
        try {
            metrics.evidenceFallback(events.size());
        } catch (RuntimeException ex) {
            LOG.warn("evidence fallback metric failed", ex);
        }
        try {
            fallback.write(events);
        } catch (Throwable ex) {
            // last resort: nothing else can hold the data, so make it recoverable from the log
            for (DetectionEvent e : events) {
                LOG.error("EVIDENCE_LOST_FALLBACK_FAILED reason={} event={}", reason, e, ex);
            }
        }
        try {
            alert.evidenceFallback(events.size(), reason);
        } catch (Throwable ex) {
            LOG.warn("evidenceFallback alert failed", ex);
        }
    }
}
