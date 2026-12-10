package com.example.detection.evidence;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;
import java.time.Instant;

/**
 * A SYSTEM block whose DTC_BLOCK row could not be written (R37): one JSON line with {@code "type":"BLOCK"} in the
 * evidence fallback file. The subject is the HMAC hash (or canonical IP), never a raw identifier. Reimport inserts the
 * row unless an equal SYSTEM row (same subject and type, start within a few seconds) already exists.
 */
public record FallbackBlock(String type, Dimension dimension, String subjectHash, Stage blockType, RuleId causeRule,
        Instant startedAt, Instant expiresAt) {

    public static final String TYPE = "BLOCK";

    public static FallbackBlock of(Dimension dimension, String subjectHash, Stage blockType, RuleId causeRule,
            Instant startedAt, Instant expiresAt) {
        return new FallbackBlock(TYPE, dimension, subjectHash, blockType, causeRule, startedAt, expiresAt);
    }
}
