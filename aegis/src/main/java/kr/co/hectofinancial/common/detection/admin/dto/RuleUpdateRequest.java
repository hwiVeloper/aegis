package kr.co.hectofinancial.common.detection.admin.dto;

import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.rule.RuleParams;

/** Partial rule change; null fields are left as they are. {@code reason} is mandatory. */
public record RuleUpdateRequest(Boolean enabled, RuleMode mode, Long threshold, Long windowSeconds, RuleParams params,
        String reason) {
}
