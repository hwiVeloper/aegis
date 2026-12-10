package com.example.detection.engine;

import com.example.detection.core.Stage;
import java.util.List;

/**
 * Evaluation outcome for one subject on one node. {@code blockedStage} is the block already in force when the
 * request arrived (counting was skipped), otherwise {@link Stage#NORMAL}.
 */
public record SubjectResult(
        String subjectKey,
        Stage blockedStage,
        long blockTtlMs,
        Stage prevStage,
        Stage stage,
        Stage shadowStage,
        List<Violation> violations) {

    public SubjectResult {
        violations = List.copyOf(violations);
    }
}
