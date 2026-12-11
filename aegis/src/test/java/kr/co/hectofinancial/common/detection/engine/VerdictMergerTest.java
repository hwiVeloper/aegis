package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.util.List;
import org.junit.jupiter.api.Test;

class VerdictMergerTest {

    private static SubjectResult subject(Stage blocked, long ttl, Stage prev, Stage stage, Stage shadow,
            Violation... violations) {
        return new SubjectResult("U:x", blocked, ttl, prev, stage, shadow, List.of(violations));
    }

    private static NodeResult node(String name, SubjectResult... subjects) {
        return new NodeResult(name, List.of(subjects));
    }

    @Test
    void restartedNodeWithZeroCounts_mergeKeepsStricter() {
        NodeResult a = node("A", subject(Stage.NORMAL, 0, Stage.WARN, Stage.THROTTLE, Stage.TEMP_BLOCK));
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL));

        SubjectResult m = VerdictMerger.merge(List.of(a, b)).get(0);
        assertThat(m.stage()).isEqualTo(Stage.THROTTLE);
        assertThat(m.prevStage()).isEqualTo(Stage.WARN);
        assertThat(m.shadowStage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(VerdictMerger.merge(List.of(b, a)).get(0).stage()).isEqualTo(Stage.THROTTLE);
    }

    @Test
    void blockOnOneNode_blocks() {
        NodeResult a = node("A", subject(Stage.TEMP_BLOCK, 5000, Stage.TEMP_BLOCK, Stage.TEMP_BLOCK, Stage.NORMAL));
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL));

        SubjectResult m = VerdictMerger.merge(List.of(a, b)).get(0);
        assertThat(m.blockedStage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(m.blockTtlMs()).isEqualTo(5000);
    }

    @Test
    void violationsUnionedByRule() {
        NodeResult a = node("A", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, false, false, 12, 10)));
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, true, 11, 10),
                new Violation(RuleId.R02, true, true, 301, 300)));

        List<Violation> v = VerdictMerger.merge(List.of(a, b)).get(0).violations();
        assertThat(v).containsExactlyInAnyOrder(
                new Violation(RuleId.R01, true, true, 12, 10, false),
                new Violation(RuleId.R02, true, true, 301, 300, false));
    }

    @Test
    void sameRuleDifferentThreshold_bothSurvive() {
        Violation distinct = new Violation(RuleId.R05, true, true, 101, 100);
        Violation streak = new Violation(RuleId.R05, true, true, 20, 20);
        NodeResult a = node("A", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL, distinct, streak));
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R05, true, false, 102, 100)));

        List<Violation> v = VerdictMerger.merge(List.of(a, b)).get(0).violations();
        assertThat(v).hasSize(2);
        assertThat(v).contains(streak, new Violation(RuleId.R05, true, true, 102, 100));
    }

    /*
     * Concurrent requests X and Y reach the two unsynchronised nodes in a different order, so A counts X as its
     * 11th request and B counts Y. The decision still treats either as a first excess, but the evidence comes only
     * from the first node that answered: one event per window instead of two.
     */
    @Test
    void firstExcessOnDifferentRequests_onlyTheFirstNodeRecordsEvidence() {
        NodeResult xOnA = node("A", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, true, 11, 10)));
        NodeResult xOnB = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, false, 12, 10)));
        NodeResult yOnA = node("A", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, false, 12, 10)));
        NodeResult yOnB = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, true, 11, 10)));

        Violation x = VerdictMerger.merge(List.of(xOnA, xOnB)).get(0).violations().get(0);
        Violation y = VerdictMerger.merge(List.of(yOnA, yOnB)).get(0).violations().get(0);
        assertThat(x.first()).isTrue();
        assertThat(x.recorded()).isTrue();
        assertThat(y.first()).as("still a first excess for the decision").isTrue();
        assertThat(y.recorded()).as("B's first excess is not evidence while A answers").isFalse();
    }

    @Test
    void firstNodeBelowThreshold_secondNodeExcessIsNotRecorded() {
        NodeResult a = node("A", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL));
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, true, 11, 10)));
        Violation v = VerdictMerger.merge(List.of(a, b)).get(0).violations().get(0);
        assertThat(v.first()).isTrue();
        assertThat(v.recorded()).isFalse();
    }

    @Test
    void firstNodeFailed_secondNodeRecordsEvidence() {
        // a failed node is absent from the results, so B is the first node that answered
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, true, 11, 10)));
        assertThat(VerdictMerger.merge(List.of(b)).get(0).violations().get(0).recorded()).isTrue();
    }

    @Test
    void firstNodeSkippedCountingBecauseBlocked_secondNodeRecordsEvidence() {
        NodeResult a = node("A", subject(Stage.TEMP_BLOCK, 5000, Stage.TEMP_BLOCK, Stage.TEMP_BLOCK, Stage.NORMAL));
        NodeResult b = node("B", subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                new Violation(RuleId.R01, true, true, 11, 10)));
        assertThat(VerdictMerger.merge(List.of(a, b)).get(0).violations().get(0).recorded()).isTrue();
    }

    @Test
    void singleNode_passthrough() {
        SubjectResult s = subject(Stage.LONG_BLOCK, 99, Stage.WARN, Stage.LONG_BLOCK, Stage.TEMP_BLOCK,
                new Violation(RuleId.R03, true, true, 601, 600));
        assertThat(VerdictMerger.merge(List.of(node("A", s)))).containsExactly(s);
    }

    @Test
    void subjectsMergedPerKey() {
        SubjectResult u = subject(Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL);
        SubjectResult ip = new SubjectResult("I:1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL, List.of());
        List<SubjectResult> m = VerdictMerger.merge(List.of(node("A", u, ip), node("B", ip)));
        assertThat(m).extracting(SubjectResult::subjectKey).containsExactly("U:x", "I:1");
    }

    // R36: the created level is merged with max, independently of blocked/stage
    @Test
    void createdLevel_mergedWithMax() {
        SubjectResult blockedOnA = new SubjectResult("U:x", Stage.MANUAL_BLOCK, 5000, Stage.MANUAL_BLOCK,
                Stage.MANUAL_BLOCK, Stage.NORMAL, List.of(), Stage.NORMAL);
        SubjectResult freshOnB = new SubjectResult("U:x", Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.NORMAL);
        SubjectResult m = VerdictMerger.merge(List.of(node("A", blockedOnA), node("B", freshOnB))).get(0);
        assertThat(m.stage()).isEqualTo(Stage.MANUAL_BLOCK);
        assertThat(m.createdStage()).isEqualTo(Stage.NORMAL);

        SubjectResult tempOnA = new SubjectResult("U:x", Stage.NORMAL, 0, Stage.THROTTLE, Stage.TEMP_BLOCK,
                Stage.NORMAL, List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.TEMP_BLOCK);
        SubjectResult longOnB = new SubjectResult("U:x", Stage.NORMAL, 0, Stage.THROTTLE, Stage.LONG_BLOCK,
                Stage.NORMAL, List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.LONG_BLOCK);
        assertThat(VerdictMerger.merge(List.of(node("A", tempOnA), node("B", longOnB))).get(0).createdStage())
                .isEqualTo(Stage.LONG_BLOCK);
        assertThat(VerdictMerger.merge(List.of(node("A", tempOnA), node("B", freshOnB))).get(0).createdStage())
                .isEqualTo(Stage.TEMP_BLOCK);
    }
}
