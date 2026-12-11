package kr.co.hectofinancial.common.detection.ops;

import java.time.Clock;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;

/**
 * Runs service alert code off the request path on one daemon thread named {@code aegis-alert}. At most
 * {@code capacity} alerts are pending (running plus queued); further ones are dropped and counted, never blocked on.
 * The count is reported ("버린 알림 N건") in the next WARN that gets through the 60 s throttle, which is attempted after
 * each finished alert. A task's exception is caught and logged once per 60 s per alert type (the exception class
 * only: messages could carry data). On shutdown the queue is drained for at most {@code shutdownWaitMs}, then the
 * rest is dropped.
 */
public class AsyncAlertDispatcher implements DisposableBean {

    static final String THREAD_NAME = "aegis-alert";
    private static final Logger LOG = LoggerFactory.getLogger("detection.alert.dispatcher");

    private final int capacity;
    private final long shutdownWaitMs;
    private final LogThrottle throttle;
    private final AtomicInteger pending = new AtomicInteger();
    private final AtomicLong dropped = new AtomicLong();
    private final ThreadPoolExecutor executor;
    private volatile boolean closed;

    public AsyncAlertDispatcher(int capacity, long shutdownWaitMs) {
        this(capacity, shutdownWaitMs, Clock.systemUTC());
    }

    public AsyncAlertDispatcher(int capacity, long shutdownWaitMs, Clock clock) {
        this.capacity = Math.max(1, capacity);
        this.shutdownWaitMs = Math.max(0, shutdownWaitMs);
        this.throttle = new LogThrottle(clock);
        // the thread is created on the first alert, so an application without a service implementation never has one
        this.executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(), r -> {
            Thread t = new Thread(r, THREAD_NAME);
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Queues {@code task}; returns at once. {@code type} names the alert kind (a bounded set) for throttled failure
     * logging.
     *
     * @return false when the alert was dropped (queue full or shut down)
     */
    public boolean submit(String type, Runnable task) {
        if (closed) {
            return false;
        }
        if (pending.incrementAndGet() > capacity) {
            pending.decrementAndGet();
            dropped.incrementAndGet();
            return false;
        }
        try {
            executor.execute(() -> run(type, task));
            return true;
        } catch (RejectedExecutionException e) {
            pending.decrementAndGet();
            dropped.incrementAndGet();
            return false;
        }
    }

    /** Alerts ever handed to the executor (for tests: none means no {@code aegis-alert} thread was started). */
    long taskCount() {
        return executor.getTaskCount();
    }

    private void run(String type, Runnable task) {
        try {
            task.run();
        } catch (Throwable t) {
            failed(type, null, t);
        } finally {
            pending.decrementAndGet();
        }
        reportDropped();
    }

    /** Logs a failure of a service implementation, at most once per 60 s per alert type. */
    public void failed(String type, Object notifier, Throwable t) {
        long s = throttle.tryAcquire("fail:" + type);
        if (s >= 0) {
            LOG.warn("alert {} failed in {}: {}{}", type, notifier == null ? "alert task" : notifier.getClass().getName(),
                    t.getClass().getName(), LogThrottle.suffix(s));
        }
    }

    private void reportDropped() {
        if (dropped.get() > 0 && throttle.tryAcquire("dropped") >= 0) {
            long n = dropped.getAndSet(0);
            if (n > 0) {
                LOG.warn("알림 대기열이 가득 차 버린 알림 {}건 (detection.alert.queue-capacity={})", n, capacity);
            }
        }
    }

    @Override
    public void destroy() {
        closed = true;
        executor.shutdown();
        try {
            if (!executor.awaitTermination(shutdownWaitMs, TimeUnit.MILLISECONDS)) {
                List<Runnable> rest = executor.shutdownNow();
                dropped.addAndGet(rest.size());
            }
        } catch (InterruptedException e) {
            List<Runnable> rest = executor.shutdownNow();
            dropped.addAndGet(rest.size());
            Thread.currentThread().interrupt();
        }
        long n = dropped.getAndSet(0);
        if (n > 0) {
            LOG.warn("알림 대기열이 가득 차거나 종료되어 버린 알림 {}건", n);
        }
    }
}
