package com.example.detection.ops;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;

/** Operator alerts raised by detection. Implementations must never throw into the request path. */
public interface DetectionAlertNotifier {

    void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause);

    void redisUnavailable(String detail);

    void evidenceFallback(int count, String reason);

    void ruleChanged(RuleId id, String operator);

    /** An admin audit row could not be written; the admin action itself is not rolled back. */
    default void adminAuditFailed(String detail) {
    }
}
