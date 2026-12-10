package com.example.detection.ops;

import java.time.Duration;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.context.SmartLifecycle;
import org.springframework.scheduling.support.CronExpression;

/**
 * Private single-thread scheduler for the library's periodic jobs (R19). Deliberately not Spring's task scheduling,
 * so the host application's own {@code @Scheduled} jobs are never switched on. Tasks may be registered at any time;
 * they begin running when the scheduler is started (the executor is created in {@link #start()}, so the scheduler
 * can be stopped and started again). A task failure never cancels its schedule; failures are logged at most once
 * per minute per task name. Cron expressions are evaluated in the JVM's default time zone.
 */
public class DetectionScheduler implements SmartLifecycle, DisposableBean {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionScheduler.class);
    private static final long LOG_INTERVAL_MS = 60_000;

    private record Registration(String name, Runnable task, long delayMs, CronExpression cron) {
    }

    private final Object lock = new Object();
    private final List<Registration> registrations = new ArrayList<>();
    private final ConcurrentHashMap<String, long[]> lastLog = new ConcurrentHashMap<>();
    private ScheduledExecutorService executor;

    public void scheduleWithFixedDelay(String name, Runnable task, long delayMs) {
        if (delayMs < 1) {
            throw new IllegalArgumentException("scheduled task '" + name + "': delay must be >= 1 ms but was "
                    + delayMs);
        }
        register(new Registration(name, task, delayMs, null));
    }

    public void scheduleCron(String name, Runnable task, String cron) {
        register(new Registration(name, task, 0, CronExpression.parse(cron)));
    }

    private void register(Registration r) {
        synchronized (lock) {
            registrations.add(r);
            if (executor != null) {
                activate(executor, r);
            }
        }
    }

    private void activate(ScheduledExecutorService exec, Registration r) {
        if (r.cron() == null) {
            exec.scheduleWithFixedDelay(guarded(r), r.delayMs(), r.delayMs(), TimeUnit.MILLISECONDS);
        } else {
            scheduleNext(exec, r, ZonedDateTime.now(ZoneId.systemDefault()));
        }
    }

    /** Next fire time is computed from the later of "now" and the previous scheduled time (no double fire). */
    private void scheduleNext(ScheduledExecutorService exec, Registration r, ZonedDateTime from) {
        ZonedDateTime next = r.cron().next(from);
        if (next == null) {
            return;
        }
        long delay = Math.max(1, Duration.between(ZonedDateTime.now(next.getZone()), next).toMillis());
        try {
            exec.schedule(() -> {
                try {
                    guarded(r).run();
                } finally {
                    ZonedDateTime now = ZonedDateTime.now(next.getZone());
                    scheduleNext(exec, r, now.isAfter(next) ? now : next);
                }
            }, delay, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            // stopped meanwhile
        }
    }

    private Runnable guarded(Registration r) {
        return () -> {
            try {
                r.task().run();
            } catch (Throwable t) {
                logRateLimited(r.name(), t);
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
        synchronized (lock) {
            if (executor != null) {
                return;
            }
            executor = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "detection-scheduler");
                t.setDaemon(true);
                return t;
            });
            for (Registration r : registrations) {
                activate(executor, r);
            }
        }
    }

    @Override
    public void stop() {
        synchronized (lock) {
            if (executor != null) {
                executor.shutdownNow();
                executor = null;
            }
        }
    }

    @Override
    public void destroy() {
        stop();
    }

    @Override
    public boolean isRunning() {
        synchronized (lock) {
            return executor != null;
        }
    }
}
