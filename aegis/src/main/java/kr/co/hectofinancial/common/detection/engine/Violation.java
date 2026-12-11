package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.RuleId;

/**
 * A rule exceeded on one node. {@code first} is true only for the first excess of the rule in its window; it drives
 * the decision (a fresh block) and the block's cause. {@code recorded} says whether this request carries the
 * window's evidence event: on a single node it equals {@code first}; after merging it is the {@code first} of the
 * first write node that answered and counted, so two unsynchronised nodes that see concurrent requests in a
 * different order still leave one event per window, not two.
 */
public record Violation(RuleId rule, boolean enforce, boolean first, double observed, double threshold,
        boolean recorded) {

    /** A single node's view: its first excess is its evidence. */
    public Violation(RuleId rule, boolean enforce, boolean first, double observed, double threshold) {
        this(rule, enforce, first, observed, threshold, first);
    }
}
