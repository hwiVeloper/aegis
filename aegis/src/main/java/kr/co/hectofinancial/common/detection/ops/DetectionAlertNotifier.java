package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;

/**
 * Operator alerts raised by detection. A service implements this interface as a Spring bean (for example to call an
 * internal alert API) and overrides only the methods it cares about; every method is an empty default.
 *
 * <p>The library always logs on the {@code aegis.alert} logger itself. Service implementations are called
 * asynchronously on the single {@code aegis-alert} thread, never on a request thread, so they may block briefly; an
 * exception is caught and logged (throttled) and never reaches the request path. CI and device appear in payloads only
 * as hashes, never as a raw CI or device id.
 */
public interface DetectionAlertNotifier {

    /** A subject was blocked by detection (or manually; see {@link #manualBlockChanged}). */
    default void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
    }

    default void redisUnavailable(String detail) {
    }

    default void evidenceFallback(int count, String reason) {
    }

    default void ruleChanged(RuleId id, String operator) {
    }

    /** An admin audit row could not be written; the admin action itself is not rolled back. */
    default void adminAuditFailed(String detail) {
    }

    /**
     * The startup table check found tables or columns of the library missing: detection is switched off (nothing is
     * evaluated, written or scheduled) until the application is restarted with the tables in place.
     */
    default void detectionInactive(String reason) {
    }

    /**
     * A detection evidence event was recorded (first threshold crossing of a rule in a window, MONITOR mode
     * included). Called once per recorded event; CI and device appear in the event only as hashes (client IP, user
     * agent, path and the configured evidence headers are included as captured).
     */
    default void detected(DetectionEvent event) {
    }

    /** An operator blocked ({@code released == false}) or released ({@code released == true}) a subject by hand. */
    default void manualBlockChanged(BlockRecord record, boolean released, String operator) {
    }
}
