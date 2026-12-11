package kr.co.hectofinancial.common.detection.rule;

import java.util.List;

public record RuleParams(
        List<String> pathPatterns,
        String idVariable,
        Integer seqThreshold,
        Integer samples,
        Double cvThreshold,
        Long maxMeanMs,
        List<String> userAgentPatterns,
        List<String> headerExemptPaths) {
}
