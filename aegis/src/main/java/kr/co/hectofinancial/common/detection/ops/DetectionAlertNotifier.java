package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;

/** Operator alerts raised by detection. Implementations must never throw into the request path. */
public interface DetectionAlertNotifier {

    void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause);

    void redisUnavailable(String detail);

    void evidenceFallback(int count, String reason);

    void ruleChanged(RuleId id, String operator);

    /** An admin audit row could not be written; the admin action itself is not rolled back. */
    default void adminAuditFailed(String detail) {
    }

    /**
     * The startup table check found tables or columns of the library missing: detection is switched off (nothing is
     * evaluated, written or scheduled) until the application is restarted with the tables in place.
     */
    default void detectionInactive(String reason) {
    }
}
