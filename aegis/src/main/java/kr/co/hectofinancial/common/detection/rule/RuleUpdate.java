package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleMode;

/** Partial rule change: null fields (and null fields inside {@code params}) mean "unchanged". */
public record RuleUpdate(Boolean enabled, RuleMode mode, Long threshold, Long windowSeconds, RuleParams params) {
}
