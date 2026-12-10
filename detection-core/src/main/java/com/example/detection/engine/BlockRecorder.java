package com.example.detection.engine;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;

/** Persists a block that the detection engine itself started. */
public interface BlockRecorder {
    void recordSystemBlock(Dimension d, String subjectHash, Stage stage, RuleId cause, long ttlMs);
}
