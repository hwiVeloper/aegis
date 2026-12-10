package com.example.detection.block;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.Stage;
import com.example.detection.engine.BlockRecorder;
import com.example.detection.ops.DetectionAlertNotifier;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Block history in Oracle plus operator block/release. Oracle is written first; Redis is then best-effort and
 * {@link BlockSyncJob} converges it (MANUAL blocks are synced, releases are re-applied).
 */
public class BlockService implements BlockRecorder {

    private static final Logger LOG = LoggerFactory.getLogger(BlockService.class);
    static final int MAX_SUBJECT_BYTES = 64;
    static final int MAX_OPERATOR_BYTES = 64;
    static final int MAX_REASON_BYTES = 512;
    static final String SYSTEM = "SYSTEM";

    private final BlockRepository repository;
    private final BlockRedisWriter redis;
    private final DetectionAlertNotifier alert;
    private final Clock clock;
    private final long longBlockSeconds;

    public BlockService(BlockRepository repository, BlockRedisWriter redis, DetectionAlertNotifier alert, Clock clock,
            long longBlockSeconds) {
        this.repository = repository;
        this.redis = redis;
        this.alert = alert;
        this.clock = clock;
        this.longBlockSeconds = longBlockSeconds;
    }

    /** Records a block the Lua script already applied to Redis; nothing is written to Redis here. */
    @Override
    public void recordSystemBlock(Dimension d, String subjectHash, Stage stage, RuleId cause, long ttlMs) {
        Instant now = now();
        // two servers (or two Redis nodes) can report the same new block; keep one history row
        boolean duplicate = repository.findActive(d, subjectHash, now).stream()
                .anyMatch(b -> b.blockType() == stage && SYSTEM.equals(b.createdBy()));
        if (duplicate) {
            return;
        }
        repository.insert(new BlockRecord(0, d, subjectHash, stage, cause, now, now.plusMillis(ttlMs), null, null,
                null, SYSTEM, null, 0));
    }

    /**
     * @param duration null = no end (Redis TTL is {@code longBlockSeconds} and refreshed by the sync job)
     * @throws IllegalArgumentException for blank/oversized text or a non-positive duration
     */
    public BlockRecord manualBlock(Dimension d, String subjectHash, Duration duration, String reason,
            String operatorId) {
        if (d == null) {
            throw new IllegalArgumentException("dimension is required");
        }
        requireText("subjectHash", subjectHash, MAX_SUBJECT_BYTES);
        requireText("reason", reason, MAX_REASON_BYTES);
        requireText("operatorId", operatorId, MAX_OPERATOR_BYTES);
        if (duration != null && (duration.isNegative() || duration.toMillis() < 1)) {
            throw new IllegalArgumentException("duration must be positive");
        }
        Instant now = now();
        Instant expires;
        long ttlMs;
        if (duration == null) {
            expires = null;
            ttlMs = longBlockSeconds * 1000L;
        } else {
            try {
                ttlMs = duration.toMillis();
                expires = now.plusMillis(ttlMs);
            } catch (ArithmeticException | java.time.DateTimeException e) {
                throw new IllegalArgumentException("duration is too long");
            }
        }
        BlockRecord record = new BlockRecord(0, d, subjectHash, Stage.MANUAL_BLOCK, null, now, expires, null, null,
                null, operatorId, reason, 0);
        long id = repository.insert(record);
        record = new BlockRecord(id, d, subjectHash, Stage.MANUAL_BLOCK, null, now, expires, null, null, null,
                operatorId, reason, 0);
        try {
            if (redis.writeBlock(record.subjectKey(), Stage.MANUAL_BLOCK, ttlMs) == 0) {
                LOG.warn("manual block {} saved but no Redis node accepted it; block sync will apply it", id);
            }
        } catch (RuntimeException e) {
            LOG.warn("manual block {} saved but Redis write failed; block sync will apply it: {}", id, e.toString());
        }
        try {
            alert.blockStarted(d, subjectHash, Stage.MANUAL_BLOCK, null);
        } catch (RuntimeException e) {
            LOG.warn("Failed to raise manual block alert: {}", e.toString());
        }
        return record;
    }

    /**
     * @throws IllegalArgumentException blank/oversized reason or operator, or unknown block id
     * @throws IllegalStateException the block was already released
     */
    public BlockRecord release(long blockId, String reason, String operatorId) {
        requireText("reason", reason, MAX_REASON_BYTES);
        requireText("operatorId", operatorId, MAX_OPERATOR_BYTES);
        BlockRecord before = repository.findById(blockId)
                .orElseThrow(() -> new IllegalArgumentException("unknown block " + blockId));
        if (before.releasedAt() != null) {
            throw new IllegalStateException("block " + blockId + " is already released");
        }
        Instant now = now();
        if (!repository.markReleased(blockId, now, operatorId, reason)) {
            throw new IllegalStateException("block " + blockId + " is already released");
        }
        // Oracle is committed; Redis is best-effort from here (BlockSyncJob re-applies the release)
        if (before.isActive(now)) {
            try {
                if (redis.clearSubject(before.subjectKey()) == 0) {
                    LOG.warn("block {} released but no Redis node was cleared; block sync will re-apply", blockId);
                }
            } catch (RuntimeException e) {
                LOG.warn("block {} released but Redis clear failed; block sync will re-apply: {}", blockId,
                        e.toString());
            }
        }
        return new BlockRecord(before.blockId(), before.dimension(), before.subjectHash(), before.blockType(),
                before.causeRule(), before.startedAt(), before.expiresAt(), now, operatorId, reason,
                before.createdBy(), before.createReason(), before.hitCount());
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }

    static void requireText(String field, String value, int maxBytes) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " is required");
        }
        int bytes = value.getBytes(StandardCharsets.UTF_8).length;
        if (bytes > maxBytes) {
            throw new IllegalArgumentException(field + " is too long: " + bytes + " bytes (max " + maxBytes
                    + " bytes in UTF-8)");
        }
    }
}
