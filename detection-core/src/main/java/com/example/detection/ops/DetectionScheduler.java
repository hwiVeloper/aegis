package com.example.detection.ops;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;
import org.springframework.scheduling.support.CronExpression;

/**
 * Private single-thread scheduler for the library's periodic jobs (R19). Deliberately not Spring's task scheduling,
 * so the host application's own {@code @Scheduled} jobs are never switched on. A task failure never cancels its
 * schedule; failures are logged at most once per minute per task name.
 */
public class DetectionScheduler implements SmartLifecycle {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionScheduler.class);
    private static final long LOG_INTERVAL_MS = 60_000;

    private final ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "detection-scheduler");
        t.setDaemon(true);
        return t;
    });
    private final ConcurrentHashMap<String, long[]> lastLog = new ConcurrentHashMap<>();
    private volatile boolean running = true;

    public void scheduleWithFixedDelay(String name, Runnable task, long delayMs) {
        if (delayMs < 1) {
            throw new IllegalArgumentException("delayMs must be >= 1");
        }
        if (executor.isShutdown()) {
            return;
        }
        executor.scheduleWithFixedDelay(guarded(name, task), delayMs, delayMs, TimeUnit.MILLISECONDS);
    }

    public void scheduleCron(String name, Runnable task, String cron) {
        CronExpression expr = CronExpression.parse(cron);
        scheduleNext(name, task, expr);
    }

    private void scheduleNext(String name, Runnable task, CronExpression expr) {
        if (executor.isShutdown()) {
            return;
        }
        ZonedDateTime now = ZonedDateTime.now(ZoneId.systemDefault());
        ZonedDateTime next = expr.next(now);
        if (next == null) {
            return;
        }
        long delay = Math.max(1, java.time.Duration.between(now, next).toMillis());
        try {
            executor.schedule(() -> {
                try {
                    guarded(name, task).run();
                } finally {
                    scheduleNext(name, task, expr);
                }
            }, delay, TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.RejectedExecutionException e) {
            // shut down meanwhile
        }
    }

    private Runnable guarded(String name, Runnable task) {
        return () -> {
            try {
                task.run();
            } catch (Throwable t) {
                logRateLimited(name, t);
            }
        };
    }

    private void logRateLimited(String name, Throwable t) {
        long now = System.currentTimeMillis();
        long[] state = lastLog.computeIfAbsent(name, k -> new long[] {0, 0});
        synchronized (state) {
            if (state[0] != 0 && now - state[0] < LOG_INTERVAL_MS) {
                state[1]++;
                return;
            }
            long suppressed = state[1];
            state[0] = now;
            state[1] = 0;
            LOG.warn("scheduled task '{}' failed ({} similar failures suppressed): {}", name, suppressed, t.toString());
        }
    }

    @Override
    public void start() {
        // the executor is usable from construction; tasks registered by beans start counting immediately
    }

    @Override
    public void stop() {
        running = false;
        executor.shutdownNow();
    }

    @Override
    public boolean isRunning() {
        return running && !executor.isShutdown();
    }
}
