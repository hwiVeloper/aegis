package com.example.detection.evidence;

import com.example.detection.core.Action;
import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.core.Stage;
import java.time.Instant;
import java.util.UUID;

final class EvidenceTestData {
    private EvidenceTestData() {
    }

    static DetectionEvent event(String id) {
        return new DetectionEvent(id, Instant.parse("2026-12-10T01:02:03.456Z"), "srv1", Dimension.USER, "hash-u1",
                "10.0.0.1", "dev-hash", "1.2.3", "ANDROID", "14", "UA/1.0", "GET", "/api/x", RuleId.R02,
                RuleMode.ENFORCE, 301.0, 300.0, Stage.NORMAL, Stage.WARN, Action.WARN, Action.THROTTLE, "trace-1",
                "detail");
    }

    static DetectionEvent event() {
        return event(UUID.randomUUID().toString());
    }

    static DetectionEvent withLong(String id, String ua, String path, String detail) {
        DetectionEvent e = event(id);
        return new DetectionEvent(e.eventId(), e.occurredAt(), e.serverId(), e.dimension(), e.subjectHash(),
                e.clientIp(), e.deviceHash(), e.appVersion(), e.os(), e.osVersion(), ua, e.method(), path,
                e.ruleId(), e.ruleMode(), e.observed(), e.threshold(), e.prevStage(), e.newStage(), e.action(),
                e.wouldBeAction(), e.traceId(), detail);
    }
}
