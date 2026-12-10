package com.example.detection.block;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;
import java.time.Instant;

/** One row of {@code DTC_BLOCK}. Null {@code expiresAt} means the block has no end; null {@code causeRule} = manual. */
public record BlockRecord(
        long blockId,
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
