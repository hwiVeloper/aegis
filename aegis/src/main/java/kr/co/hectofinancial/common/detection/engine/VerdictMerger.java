package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Merges per-node results into the stricter outcome: max of every stage (the created level included, R36) and block
 * TTL per subject, and violations unioned by (rule, threshold) so that one rule emitting two distinct violations (R05)
 * keeps both. A merged violation is {@code first} when any node saw its first excess (the decision stays strict),
 * but {@link Violation#recorded()} follows one node only: the first node in the results (write-node order,
 * failed nodes absent) that counted the subject, i.e. was not already blocking it. Concurrent requests can reach
 * the two unsynchronised nodes in a different order, so each node may call a different request its first excess;
 * taking one node's view keeps the evidence at one event per window. When that node misses part of a window the
 * other node's excess in that window is not recorded; the decision is unaffected.
 */
public final class VerdictMerger {

    private VerdictMerger() {
    }

    public static List<SubjectResult> merge(List<NodeResult> results) {
        Map<String, List<SubjectResult>> bySubject = new LinkedHashMap<>();
        for (NodeResult node : results) {
            for (SubjectResult s : node.subjects()) {
                bySubject.computeIfAbsent(s.subjectKey(), k -> new ArrayList<>()).add(s);
            }
        }
        List<SubjectResult> out = new ArrayList<>(bySubject.size());
        for (List<SubjectResult> perNode : bySubject.values()) {
            SubjectResult merged = perNode.get(0);
            for (int i = 1; i < perNode.size(); i++) {
                merged = mergeSubject(merged, perNode.get(i));
            }
            out.add(withEvidenceFrom(merged, evidenceSource(perNode)));
        }
        return out;
    }

    /** The first node (in result order) that counted this subject; the first node when every node was blocking it. */
    private static SubjectResult evidenceSource(List<SubjectResult> perNode) {
        for (SubjectResult s : perNode) {
            if (s.blockedStage() == null || !s.blockedStage().isBlock()) {
                return s;
            }
        }
        return perNode.get(0);
    }

    private static SubjectResult withEvidenceFrom(SubjectResult merged, SubjectResult source) {
        Map<Key, Boolean> sourceFirst = new HashMap<>();
        for (Violation v : source.violations()) {
            sourceFirst.merge(new Key(v.rule(), v.threshold()), v.first(), Boolean::logicalOr);
        }
        List<Violation> violations = new ArrayList<>(merged.violations().size());
        for (Violation v : merged.violations()) {
            violations.add(new Violation(v.rule(), v.enforce(), v.first(), v.observed(), v.threshold(),
                    sourceFirst.getOrDefault(new Key(v.rule(), v.threshold()), false)));
        }
        return new SubjectResult(merged.subjectKey(), merged.blockedStage(), merged.blockTtlMs(), merged.prevStage(),
                merged.stage(), merged.shadowStage(), violations, merged.createdStage());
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
                        x.threshold(),
                        x.recorded() || y.recorded())); // replaced by withEvidenceFrom
            }
        }
        return new ArrayList<>(merged.values());
    }
}
