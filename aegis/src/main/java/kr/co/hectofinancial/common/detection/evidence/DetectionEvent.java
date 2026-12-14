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

    /**
     * Every text field is cleaned here, once, with {@link SafeText#of} (control, line-separator and format characters
     * removed) and capped at its evidence-column width in UTF-8 bytes, so the stored row (DB, fallback file, admin
     * API, any {@link kr.co.hectofinancial.common.detection.engine.DetectionEventSink}) is as safe as the log line. Header names and values are cleaned the same way
     * ({@link ClientHeaders#sanitize}); {@code clientHeaders} is null when none.
     */
    public DetectionEvent {
        eventId = SafeText.of(eventId, 36);
        serverId = SafeText.of(serverId, 64);
        subjectHash = SafeText.of(subjectHash, 64);
        clientIp = SafeText.of(clientIp, 45);
        deviceHash = SafeText.of(deviceHash, 64);
        clientHeaders = cleanHeaders(clientHeaders);
        userAgent = SafeText.of(userAgent, 512);
        method = SafeText.of(method, 10);
        path = SafeText.of(path, 512);
        traceId = SafeText.of(traceId, 64);
        detail = SafeText.of(detail, 256);
    }

    private static Map<String, String> cleanHeaders(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        Map<String, String> out = new LinkedHashMap<>();
        headers.forEach((k, v) -> {
            if (k != null && v != null) {
                out.put(SafeText.of(k, Integer.MAX_VALUE), ClientHeaders.sanitize(v));
            }
        });
        return out.isEmpty() ? null : Collections.unmodifiableMap(out);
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
