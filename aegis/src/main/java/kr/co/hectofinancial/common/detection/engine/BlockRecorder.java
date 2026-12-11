package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;

/** Persists a block that the detection engine itself started. */
public interface BlockRecorder {
    void recordSystemBlock(Dimension d, String subjectHash, Stage stage, RuleId cause, long ttlMs);
}
