package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.RuleId;

/** A rule exceeded on one node. {@code first} is true only for the first excess of the rule in its window. */
public record Violation(RuleId rule, boolean enforce, boolean first, double observed, double threshold) {
}
