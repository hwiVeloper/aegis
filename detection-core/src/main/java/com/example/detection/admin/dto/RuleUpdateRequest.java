package com.example.detection.admin.dto;

import com.example.detection.core.RuleMode;
import com.example.detection.rule.RuleParams;

/** Partial rule change; null fields are left as they are. {@code reason} is mandatory. */
public record RuleUpdateRequest(Boolean enabled, RuleMode mode, Long threshold, Long windowSeconds, RuleParams params,
        String reason) {
}
