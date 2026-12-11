package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Merges per-node results into the stricter outcome: max of every stage (the created level included, R36) and block
 * TTL per subject, and violations unioned by (rule, threshold) so that one rule emitting two distinct violations (R05)
 * keeps both.
 */
public final class VerdictMerger {

    private VerdictMerger() {
    }

    public static List<SubjectResult> merge(List<NodeResult> results) {
        Map<String, SubjectResult> bySubject = new LinkedHashMap<>();
        for (NodeResult node : results) {
            for (SubjectResult s : node.subjects()) {
                bySubject.merge(s.subjectKey(), s, VerdictMerger::mergeSubject);
            }
        }
        return new ArrayList<>(bySubject.values());
    }

    private static SubjectResult mergeSubject(SubjectResult a, SubjectResult b) {
        return new SubjectResult(
                a.subjectKey(),
                max(a.blockedStage(), b.blockedStage()),
                Math.max(a.blockTtlMs(), b.blockTtlMs()),
                max(a.prevStage(), b.prevStage()),
                max(a.stage(), b.stage()),
                max(a.shadowStage(), b.shadowStage()),
                mergeViolations(a.violations(), b.violations()),
                max(a.createdStage(), b.createdStage()));
    }

    private static Stage max(Stage a, Stage b) {
        return a.level() >= b.level() ? a : b;
    }

    private record Key(RuleId rule, double threshold) {
    }

    private static List<Violation> mergeViolations(List<Violation> a, List<Violation> b) {
        Map<Key, Violation> merged = new LinkedHashMap<>();
        for (List<Violation> list : List.of(a, b)) {
            for (Violation v : list) {
                merged.merge(new Key(v.rule(), v.threshold()), v, (x, y) -> new Violation(
                        x.rule(),
                        x.enforce() || y.enforce(),
                        x.first() || y.first(),
                        Math.max(x.observed(), y.observed()),
                        x.threshold()));
            }
        }
        return new ArrayList<>(merged.values());
    }
}
