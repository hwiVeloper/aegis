package kr.co.hectofinancial.common.detection.ops;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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
    private final Clock clock;
    private ScheduledExecutorService executor;

    public DetectionScheduler() {
        this(Clock.systemDefaultZone());
    }

    /** @param clock source of "now" and of the cron time zone (default: system clock, system zone) */
    public DetectionScheduler(Clock clock) {
        this.clock = clock;
    }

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

    /**
     * Runs {@code task} once after {@code delayMs} on the scheduler thread (queued behind tasks that are already
     * due, so a job that re-arms itself this way interleaves with the others). Not remembered across stop/start.
     *
     * @return false when the scheduler is not running (the task will not run)
     */
    public boolean scheduleOnce(String name, Runnable task, long delayMs) {
        synchronized (lock) {
            if (executor == null) {
                return false;
            }
            try {
                executor.schedule(guarded(new Registration(name, task, 0, null)), Math.max(0, delayMs),
                        TimeUnit.MILLISECONDS);
                return true;
            } catch (RejectedExecutionException e) {
                return false;
            }
        }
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
            ZonedDateTime next = r.cron().next(ZonedDateTime.now(clock));
            if (next != null) {
                scheduleFire(exec, r, next);
            }
        }
    }

    /**
     * Runs the task at {@code fire}. The executor measures delays on the monotonic clock while cron times are wall
     * clock, and the delay is a whole number of milliseconds, so the executor can wake slightly before the fire time.
     * Running then would put this fire and the previous one into the same wall-clock second (and the next fire
     * computation would still be right, but observers see a double fire). So an early wake-up only re-arms the same
     * fire for the remaining time.
     */
    private void scheduleFire(ScheduledExecutorService exec, Registration r, ZonedDateTime fire) {
        long delay = delayMillis(clock.instant(), fire.toInstant());
        try {
            exec.schedule(() -> {
                if (clock.instant().isBefore(fire.toInstant())) {
                    scheduleFire(exec, r, fire);
                    return;
                }
                try {
                    guarded(r).run();
                } finally {
                    ZonedDateTime next = nextFire(r.cron(), fire, ZonedDateTime.now(clock));
                    if (next != null) {
                        scheduleFire(exec, r, next);
                    }
                }
            }, delay, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            // stopped meanwhile
        }
    }

    /** Milliseconds from {@code now} until {@code fire}, rounded up (never wake early), at least 1. */
    static long delayMillis(Instant now, Instant fire) {
        long nanos = Duration.between(now, fire).toNanos();
        return Math.max(1, Math.floorDiv(nanos + 999_999, 1_000_000));
    }

    /** Next fire time: strictly after both {@code now} and the previous scheduled fire time (R23). */
    static ZonedDateTime nextFire(CronExpression cron, ZonedDateTime previousFire, ZonedDateTime now) {
        return cron.next(now.isAfter(previousFire) ? now : previousFire);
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
