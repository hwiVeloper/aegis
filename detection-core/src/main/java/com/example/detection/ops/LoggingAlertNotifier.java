package com.example.detection.ops;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;
import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default notifier: WARN lines on the {@code detection.alert} logger. Each alert type logs at most once per 60 s (R12);
 * the next line that gets through reports how many were suppressed, so an outage cannot flood the log.
 */
public class LoggingAlertNotifier implements DetectionAlertNotifier {

    private static final Logger LOG = LoggerFactory.getLogger("detection.alert");

    private final LogThrottle throttle;

    public LoggingAlertNotifier() {
        this(Clock.systemUTC());
    }

    public LoggingAlertNotifier(Clock clock) {
        this.throttle = new LogThrottle(clock);
    }

    @Override
    public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
        long s = throttle.tryAcquire("blockStarted");
        if (s >= 0) {
            LOG.warn("block started dimension={} subject={} stage={} cause={}{}", d, subjectHash, stage, cause,
                    LogThrottle.suffix(s));
        }
    }

    @Override
    public void redisUnavailable(String detail) {
        long s = throttle.tryAcquire("redisUnavailable");
        if (s >= 0) {
            LOG.warn("detection redis unavailable: {}{}", detail, LogThrottle.suffix(s));
        }
    }

    @Override
    public void evidenceFallback(int count, String reason) {
        long s = throttle.tryAcquire("evidenceFallback");
        if (s >= 0) {
            LOG.warn("evidence fallback count={} reason={}{}", count, reason, LogThrottle.suffix(s));
        }
    }

    @Override
    public void ruleChanged(RuleId id, String operator) {
        long s = throttle.tryAcquire("ruleChanged");
        if (s >= 0) {
            LOG.warn("rule changed rule={} operator={}{}", id, operator, LogThrottle.suffix(s));
        }
    }

    @Override
    public void adminAuditFailed(String detail) {
        long s = throttle.tryAcquire("adminAuditFailed");
        if (s >= 0) {
            LOG.warn("admin audit write failed: {}{}", detail, LogThrottle.suffix(s));
        }
    }
}
