package kr.co.hectofinancial.common.detection.evidence;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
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
