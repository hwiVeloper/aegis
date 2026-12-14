package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.time.Instant;

/**
 * One row of the BLOCK table. Null {@code expiresAt} means the block has no end; null {@code causeRule} = manual; null
 * {@code blockId} = not stored yet (the key comes from {@code aegis.jdbc.id} on insert).
 */
public record BlockRecord(
        String blockId,
        Dimension dimension,
        String subjectHash,
        Stage blockType,
        RuleId causeRule,
        Instant startedAt,
        Instant expiresAt,
        Instant releasedAt,
        String releasedBy,
        String releaseReason,
        String createdBy,
        String createReason,
        long hitCount) {

    /** The Redis subject key the engine and Lua script use, e.g. {@code U:<hash>}. */
    public String subjectKey() {
        return dimension.prefix() + subjectHash;
    }

    public boolean isActive(Instant now) {
        return releasedAt == null && (expiresAt == null || expiresAt.isAfter(now));
    }
}
