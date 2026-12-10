package com.example.detection.evidence;

import com.example.detection.config.DetectionProperties;
import com.example.detection.engine.DetectionEventSink;
import com.example.detection.ops.DetectionAlertNotifier;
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
 * written to the application log at ERROR (last resort) and an alert raised.
 */
public class AsyncEvidenceWriter implements DetectionEventSink, SmartLifecycle {

    private static final Logger LOG = LoggerFactory.getLogger(AsyncEvidenceWriter.class);
    private static final long POLL_SLICE_MS = 100;

    private final EvidenceJdbcRepository repo;
    private final EvidenceFallbackLog fallback;
    private final DetectionAlertNotifier alert;
    private final BlockingQueue<DetectionEvent> queue;
    private final int batchSize;
    private final long flushIntervalMs;

    private volatile boolean running;
    private volatile boolean stopped;
    private Thread worker;

    public AsyncEvidenceWriter(EvidenceJdbcRepository repo, EvidenceFallbackLog fallback,
            DetectionAlertNotifier alert, DetectionProperties.Evidence cfg) {
        this.repo = repo;
        this.fallback = fallback;
        this.alert = alert;
        this.queue = new ArrayBlockingQueue<>(Math.max(1, cfg.getQueueCapacity()));
        this.batchSize = Math.max(1, cfg.getBatchSize());
        this.flushIntervalMs = Math.max(1, cfg.getFlushIntervalMs());
    }

    @Override
    public void publish(DetectionEvent e) {
        if (e == null) {
            return;
        }
        try {
            if (stopped) {
                toFallback(List.of(e), "WRITER_STOPPED");
            } else if (!queue.offer(e)) {
                toFallback(List.of(e), "QUEUE_FULL");
            }
        } catch (RuntimeException ex) {
            LOG.error("Evidence publish failed unexpectedly, event {}", e, ex);
        }
    }

    @Override
    public synchronized void start() {
        if (running) {
            return;
        }
        stopped = false;
        running = true;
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
        if (w != null) {
            try {
                w.join(30_000);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
        drainRemaining();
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
            try {
                List<DetectionEvent> batch = collectBatch();
                if (!batch.isEmpty()) {
                    flush(batch);
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException ex) {
                LOG.error("Evidence writer loop error", ex);
            }
        }
    }

    private List<DetectionEvent> collectBatch() throws InterruptedException {
        List<DetectionEvent> batch = new ArrayList<>();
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
        return batch;
    }

    private void drainRemaining() {
        List<DetectionEvent> batch = new ArrayList<>();
        while (queue.drainTo(batch, batchSize) > 0) {
            flush(batch);
            batch = new ArrayList<>();
        }
    }

    private void flush(List<DetectionEvent> batch) {
        try {
            repo.insertBatch(batch);
        } catch (RuntimeException ex) {
            LOG.error("Evidence batch insert failed ({} events), writing to fallback file", batch.size(), ex);
            toFallback(batch, "DB_ERROR");
        }
    }

    private void toFallback(List<DetectionEvent> events, String reason) {
        try {
            fallback.write(events);
        } catch (RuntimeException ex) {
            // last resort: nothing else can hold the data, so make it recoverable from the log
            for (DetectionEvent e : events) {
                LOG.error("EVIDENCE_LOST_FALLBACK_FAILED reason={} event={}", reason, e, ex);
            }
        }
        try {
            alert.evidenceFallback(events.size(), reason);
        } catch (RuntimeException ex) {
            LOG.warn("evidenceFallback alert failed", ex);
        }
    }
}
