package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default notifier: WARN lines on the {@code detection.alert} logger ({@link #detected} only at DEBUG). Outage-type alerts (redis unavailable, evidence
 * fallback, audit failure) log at most once per 60 s (R12); the next line that gets through reports how many were
 * suppressed. Block and rule-change alerts are security/audit events and are never throttled.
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
        LOG.warn("block started dimension={} subject={} stage={} cause={}", d, subjectHash, stage, cause);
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
        LOG.warn("rule changed rule={} operator={}", id, operator);
    }

    @Override
    public void adminAuditFailed(String detail) {
        long s = throttle.tryAcquire("adminAuditFailed");
        if (s >= 0) {
            LOG.warn("admin audit write failed: {}{}", detail, LogThrottle.suffix(s));
        }
    }

    /**
     * Once per recorded evidence event, on the request thread: DEBUG only, since the event itself is already the
     * evidence (database, fallback file, or the INFO line of the log-only sink when there is no database). Hashes only.
     */
    @Override
    public void detected(DetectionEvent e) {
        LOG.debug("detected rule={} mode={} dimension={} subject={} observed={} threshold={}", e.ruleId(),
                e.ruleMode(), e.dimension(), e.subjectHash(), e.observed(), e.threshold());
    }

    /** Manual blocks and releases are operator actions: both are always logged (never throttled). */
    @Override
    public void manualBlockChanged(BlockRecord record, boolean released, String operator) {
        LOG.warn("manual block {} block={} dimension={} subject={} operator={}", released ? "released" : "started",
                record.blockId(), record.dimension(), record.subjectHash(), operator);
    }
}
