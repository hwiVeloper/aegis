package com.example.detection.ops;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Default notifier: WARN lines on the {@code detection.alert} logger. */
public class LoggingAlertNotifier implements DetectionAlertNotifier {

    private static final Logger LOG = LoggerFactory.getLogger("detection.alert");

    @Override
    public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
        LOG.warn("block started dimension={} subject={} stage={} cause={}", d, subjectHash, stage, cause);
    }

    @Override
    public void redisUnavailable(String detail) {
        LOG.warn("detection redis unavailable: {}", detail);
    }

    @Override
    public void evidenceFallback(int count, String reason) {
        LOG.warn("evidence fallback count={} reason={}", count, reason);
    }

    @Override
    public void ruleChanged(RuleId id, String operator) {
        LOG.warn("rule changed rule={} operator={}", id, operator);
    }

    @Override
    public void adminAuditFailed(String detail) {
        LOG.warn("admin audit write failed: {}", detail);
    }
}
