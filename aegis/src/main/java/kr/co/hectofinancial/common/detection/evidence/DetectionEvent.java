package kr.co.hectofinancial.common.detection.evidence;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.SafeText;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.identity.ClientHeaders;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** One piece of detection evidence. {@code subjectHash} carries no dimension prefix (the IP string for IP). */
public record DetectionEvent(
        String eventId,
        Instant occurredAt,
        String serverId,
        Dimension dimension,
        String subjectHash,
        String clientIp,
        String deviceHash,
        Map<String, String> clientHeaders,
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

    /** Header values captured per {@code aegis.identity.evidence-headers}, in that order; null when none. */
    public DetectionEvent {
        clientHeaders = clientHeaders == null || clientHeaders.isEmpty() ? null
                : Collections.unmodifiableMap(new LinkedHashMap<>(clientHeaders));
    }

    /**
     * One log line safe against forging: every text field goes through {@link SafeText#of} (control, line-separator
     * and format characters removed) and is capped at its evidence-column width in UTF-8 bytes, the same widths
     * {@link EvidenceJdbcRepository} stores; {@code clientHeaders} is the sanitised JSON stored in CLIENT_HEADERS. The
     * user agent and path are client-controlled and are therefore never logged raw. CI and device appear only as
     * hashes ({@code subjectHash}, {@code deviceHash}).
     */
    @Override
    public String toString() {
        return "DetectionEvent[eventId=" + SafeText.of(eventId, 36)
                + ", occurredAt=" + occurredAt
                + ", serverId=" + SafeText.of(serverId, 64)
                + ", dimension=" + dimension
                + ", subjectHash=" + SafeText.of(subjectHash, 64)
                + ", clientIp=" + SafeText.of(clientIp, 45)
                + ", deviceHash=" + SafeText.of(deviceHash, 64)
                + ", clientHeaders=" + ClientHeaders.toJson(clientHeaders)
                + ", userAgent=" + SafeText.of(userAgent, 512)
                + ", method=" + SafeText.of(method, 10)
                + ", path=" + SafeText.of(path, 512)
                + ", ruleId=" + ruleId
                + ", ruleMode=" + ruleMode
                + ", observed=" + observed
                + ", threshold=" + threshold
                + ", prevStage=" + prevStage
                + ", newStage=" + newStage
                + ", action=" + action
                + ", wouldBeAction=" + wouldBeAction
                + ", traceId=" + SafeText.of(traceId, 64)
                + ", detail=" + SafeText.of(detail, 256)
                + "]";
    }
}
