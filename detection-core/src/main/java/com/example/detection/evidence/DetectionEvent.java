package com.example.detection.evidence;

import com.example.detection.core.Action;
import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.core.Stage;
import java.time.Instant;

/** One piece of detection evidence. {@code subjectHash} carries no dimension prefix (the IP string for IP). */
public record DetectionEvent(
        String eventId,
        Instant occurredAt,
        String serverId,
        Dimension dimension,
        String subjectHash,
        String clientIp,
        String deviceHash,
        String appVersion,
        String os,
        String osVersion,
        String userAgent,
        String method,
        String path,
        RuleId ruleId,
        RuleMode ruleMode,
        Double observed,
        Double threshold,
        Stage prevStage,
        Stage newStage,
        Action action,
        Action wouldBeAction,
        String traceId,
        String detail) {
}
