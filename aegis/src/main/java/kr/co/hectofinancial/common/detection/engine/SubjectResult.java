package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Stage;
import java.util.List;

/**
 * Evaluation outcome for one subject on one node. {@code blockedStage} is the block already in force when the
 * request arrived (counting was skipped), otherwise {@link Stage#NORMAL}. {@code createdStage} is the block level the
 * script itself set on this node during this call (TEMP_BLOCK or LONG_BLOCK), otherwise {@link Stage#NORMAL} (R36):
 * only a created block is recorded as a new SYSTEM block, never one that was merely found on a node.
 */
public record SubjectResult(
        String subjectKey,
        Stage blockedStage,
        long blockTtlMs,
        Stage prevStage,
        Stage stage,
        Stage shadowStage,
        List<Violation> violations,
        Stage createdStage) {

    public SubjectResult {
        violations = List.copyOf(violations);
        createdStage = createdStage == null ? Stage.NORMAL : createdStage;
    }

    /** A result in which this call created no block. */
    public SubjectResult(String subjectKey, Stage blockedStage, long blockTtlMs, Stage prevStage, Stage stage,
            Stage shadowStage, List<Violation> violations) {
        this(subjectKey, blockedStage, blockTtlMs, prevStage, stage, shadowStage, violations, Stage.NORMAL);
    }
}
