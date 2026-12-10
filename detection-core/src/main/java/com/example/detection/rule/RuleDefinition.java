package com.example.detection.rule;

import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;

public record RuleDefinition(RuleId id, boolean enabled, RuleMode mode, long threshold, long windowSeconds,
                             RuleParams params) {

    public boolean enforce(boolean forceMonitor) {
        return enabled && mode == RuleMode.ENFORCE && !forceMonitor;
    }
}
