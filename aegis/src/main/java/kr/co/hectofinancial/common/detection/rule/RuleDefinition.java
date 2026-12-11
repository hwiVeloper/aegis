package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;

public record RuleDefinition(RuleId id, boolean enabled, RuleMode mode, long threshold, long windowSeconds,
                             RuleParams params) {

    public boolean enforce(boolean forceMonitor) {
        return enabled && mode == RuleMode.ENFORCE && !forceMonitor;
    }
}
