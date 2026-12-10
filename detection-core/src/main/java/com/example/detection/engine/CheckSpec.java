package com.example.detection.engine;

import com.example.detection.core.RuleId;

/**
 * One rule check for a subject. {@code value} is the enumerated ID for {@link CheckType#ENUM} and null otherwise;
 * {@code seqThreshold} applies to ENUM, {@code samples}/{@code cvThreshold}/{@code maxMeanMs} to INTERVAL.
 */
public record CheckSpec(
        RuleId rule,
        CheckType type,
        boolean enforce,
        long threshold,
        long windowSeconds,
        String value,
        Integer seqThreshold,
        Integer samples,
        Double cvThreshold,
        Long maxMeanMs) {
}
