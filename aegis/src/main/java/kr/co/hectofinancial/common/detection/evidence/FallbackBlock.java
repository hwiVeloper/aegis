package kr.co.hectofinancial.common.detection.evidence;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.time.Instant;

/**
 * A SYSTEM block whose BLOCK-table row could not be written (R37): one JSON line with {@code "type":"BLOCK"} in the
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
