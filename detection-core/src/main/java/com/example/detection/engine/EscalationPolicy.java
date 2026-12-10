package com.example.detection.engine;

import com.example.detection.config.DetectionProperties;

/** Stage thresholds and block durations passed to the evaluation script. */
public record EscalationPolicy(
        int throttleAt,
        int tempBlockAt,
        long violationWindowSeconds,
        long tempBlockSeconds,
        int longBlockAfterTemps,
        long tempCountWindowSeconds,
        long longBlockSeconds) {

    public static EscalationPolicy from(DetectionProperties.Escalation e) {
        return new EscalationPolicy(
                e.getThrottleAt(),
                e.getTempBlockAt(),
                e.getViolationWindowSeconds(),
                e.getTempBlockSeconds(),
                e.getLongBlockAfterTemps(),
                e.getTempCountWindowSeconds(),
                e.getLongBlockSeconds());
    }
}
