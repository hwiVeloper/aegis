package kr.co.hectofinancial.common.detection.ops;

import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Lets a log line / alert through at most once per interval per key and counts what was held back (R12). Callers
 * must use a bounded key space (alert types, configured node names); as a safety net the map is capped and further
 * unknown keys share one slot. Thread-safe.
 */
public final class LogThrottle {

    public static final long DEFAULT_INTERVAL_MS = 60_000;
    static final int MAX_KEYS = 256;
    private static final String OVERFLOW = "*overflow*";

    private static final class State {
        long lastEmit;
        boolean emitted;
        long suppressed;
    }

    private final Clock clock;
    private final long intervalMs;
    private final ConcurrentHashMap<String, State> states = new ConcurrentHashMap<>();

    public LogThrottle(Clock clock) {
        this(clock, DEFAULT_INTERVAL_MS);
    }

    public LogThrottle(Clock clock, long intervalMs) {
        this.clock = clock;
        this.intervalMs = intervalMs;
    }

    /**
     * @return the number of occurrences suppressed since the last emitted one (0 or more) when the caller should emit
     *         now, or -1 when this occurrence must be suppressed
     */
    public long tryAcquire(String key) {
        State st = state(key);
        long now = clock.millis();
        synchronized (st) {
            if (st.emitted && now - st.lastEmit < intervalMs) {
                st.suppressed++;
                return -1;
            }
            long suppressed = st.suppressed;
            st.suppressed = 0;
            st.emitted = true;
            st.lastEmit = now;
            return suppressed;
        }
    }

    private State state(String key) {
        State st = states.get(key);
        if (st != null) {
            return st;
        }
        if (states.size() >= MAX_KEYS) {
            key = OVERFLOW;
        }
        return states.computeIfAbsent(key, k -> new State());
    }

    /** Suffix to append to an emitted message, empty when nothing was suppressed. */
    public static String suffix(long suppressed) {
        return suppressed > 0 ? " (" + suppressed + " similar suppressed in the last interval)" : "";
    }
}
