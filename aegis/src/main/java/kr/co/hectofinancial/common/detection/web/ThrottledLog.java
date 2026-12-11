package kr.co.hectofinancial.common.detection.web;

import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;

/** Logs fail-open errors at most once per interval, counting what was suppressed. */
final class ThrottledLog {

    private static final long INTERVAL_MS = 60_000;

    private final Logger log;
    private final AtomicLong last = new AtomicLong(Long.MIN_VALUE);
    private final AtomicLong suppressed = new AtomicLong();

    ThrottledLog(Logger log) {
        this.log = log;
    }

    void error(String what, Throwable t) {
        long now = System.currentTimeMillis();
        long prev = last.get();
        if ((prev == Long.MIN_VALUE || now - prev >= INTERVAL_MS) && last.compareAndSet(prev, now)) {
            log.error("{} failed, allowing request (suppressed {} similar since last log)", what,
                    suppressed.getAndSet(0), t);
        } else {
            suppressed.incrementAndGet();
        }
    }
}
