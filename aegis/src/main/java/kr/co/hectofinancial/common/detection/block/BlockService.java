package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.identity.IpCanonicalizer;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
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
    static final Duration DUPLICATE_WINDOW = Duration.ofSeconds(5);
    public static final Duration MAX_MANUAL_DURATION = Duration.ofDays(3650);
    private static final java.util.regex.Pattern HEX64 = java.util.regex.Pattern.compile("[0-9a-f]{64}");

    private final BlockRepository repository;
    private final BlockRedisWriter redis;
    private final DetectionAlertNotifier alert;
    private final Clock clock;
    private final long longBlockSeconds;
    private final SystemBlockWriter systemBlocks;

    /** Records system blocks synchronously on the calling thread (tests, tools); see {@link SystemBlockWriter}. */
    public BlockService(BlockRepository repository, BlockRedisWriter redis, DetectionAlertNotifier alert, Clock clock,
            long longBlockSeconds) {
        this(repository, redis, alert, clock, longBlockSeconds, SystemBlockWriter.synchronous());
    }

    /** @param systemBlocks writes SYSTEM block rows; the auto-configuration passes the asynchronous one (R37) */
    public BlockService(BlockRepository repository, BlockRedisWriter redis, DetectionAlertNotifier alert, Clock clock,
            long longBlockSeconds, SystemBlockWriter systemBlocks) {
        this.repository = repository;
        this.redis = redis;
        this.alert = alert;
        this.clock = clock;
        this.longBlockSeconds = longBlockSeconds;
        this.systemBlocks = systemBlocks;
    }

    /**
     * Records a block the Lua script already applied to Redis; nothing is written to Redis here. The start time is
     * taken now (on the request thread); the Oracle work runs on the {@link SystemBlockWriter} (R37).
     */
    @Override
    public void recordSystemBlock(Dimension d, String subjectHash, Stage stage, RuleId cause, long ttlMs) {
        Instant now = now();
        systemBlocks.submit(new BlockRecord(0, d, subjectHash, stage, cause, now, now.plusMillis(ttlMs), null, null,
                null, SYSTEM, null, 0), this::persistSystemBlock);
    }

    private void persistSystemBlock(BlockRecord r) {
        Instant started = r.startedAt();
        // two servers (or two Redis nodes) can report the same new block within moments; keep one history row. A
        // later block of the same type (e.g. TEMP again after the earlier one lapsed or was released) is a new row.
        boolean duplicate = repository.findActive(r.dimension(), r.subjectHash(), started).stream()
                .anyMatch(b -> b.blockType() == r.blockType() && SYSTEM.equals(b.createdBy())
                        && Duration.between(b.startedAt(), started).abs().compareTo(DUPLICATE_WINDOW) <= 0);
        if (duplicate) {
            return;
        }
        repository.insert(r);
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
        requireSubject(d, subjectHash);
        if (d == Dimension.IP) {
            subjectHash = IpCanonicalizer.canonicalize(subjectHash);
        }
        requireText("reason", reason, MAX_REASON_BYTES);
        requireText("operatorId", operatorId, MAX_OPERATOR_BYTES);
        if (duration != null && (duration.isNegative() || duration.isZero()
                || duration.compareTo(MAX_MANUAL_DURATION) > 0)) {
            throw new IllegalArgumentException("duration must be positive and at most " + MAX_MANUAL_DURATION.toDays()
                    + " days");
        }
        if (duration != null && duration.toMillis() < 1) {
            throw new IllegalArgumentException("duration must be at least 1 ms");
        }
        Instant now = now();
        Instant expires;
        long ttlMs;
        if (duration == null) {
            expires = null;
            ttlMs = longBlockSeconds * 1000L;
        } else {
            ttlMs = duration.toMillis();
            expires = now.plusMillis(ttlMs);
        }
        BlockRecord record = new BlockRecord(0, d, subjectHash, Stage.MANUAL_BLOCK, null, now, expires, null, null,
                null, operatorId, reason, 0);
        long id = repository.insert(record);
        record = new BlockRecord(id, d, subjectHash, Stage.MANUAL_BLOCK, null, now, expires, null, null, null,
                operatorId, reason, 0);
        try {
            // write the strongest active block of the subject, not blindly this one, so a longer or equal block
            // already in force keeps its TTL
            applyStrongestActive(d, subjectHash, now, "manual block " + id);
        } catch (RuntimeException e) {
            LOG.warn("manual block {} saved but Redis write failed; block sync will apply it: {}", id, e.toString());
        }
        try {
            alert.blockStarted(d, subjectHash, Stage.MANUAL_BLOCK, null);
        } catch (RuntimeException e) {
            LOG.warn("Failed to raise manual block alert: {}", e.toString());
        }
        try {
            alert.manualBlockChanged(record, false, operatorId);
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
        // An already-expired row has nothing of its own in Redis: touching the subject there would wipe the
        // escalation counters and any block Lua set whose row is not recorded yet.
        if (before.isActive(now)) {
            try {
                if (redis.clearSubject(before.subjectKey()) == 0) {
                    LOG.warn("block {} released but no Redis node was cleared; block sync will re-apply", blockId);
                }
                // the subject may still have other active blocks (e.g. a MANUAL next to a released LONG): put the
                // strongest one back so releasing one row never un-blocks the others
                applyStrongestActive(before.dimension(), before.subjectHash(), now, "release of block " + blockId);
            } catch (RuntimeException e) {
                LOG.warn("block {} released but Redis update failed; block sync will re-apply: {}", blockId,
                        e.toString());
            }
        }
        BlockRecord released = new BlockRecord(before.blockId(), before.dimension(), before.subjectHash(),
                before.blockType(), before.causeRule(), before.startedAt(), before.expiresAt(), now, operatorId,
                reason, before.createdBy(), before.createReason(), before.hitCount());
        try {
            alert.manualBlockChanged(released, true, operatorId);
        } catch (RuntimeException e) {
            LOG.warn("Failed to raise block release alert: {}", e.toString());
        }
        return released;
    }

    private void applyStrongestActive(Dimension d, String subjectHash, Instant now, String why) {
        Blocks.strongest(repository.findActive(d, subjectHash, now)).ifPresent(b -> {
            if (Blocks.remainingMs(b, now, longBlockSeconds) > 0
                    && redis.writeBlock(b.subjectKey(), b.blockType(),
                            Blocks.remainingMs(b, clock.instant(), longBlockSeconds)) == 0) {
                LOG.warn("{}: no Redis node accepted the block; block sync will apply it", why);
            }
        });
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }

    static void requireSubject(Dimension d, String subjectHash) {
        requireText("subjectHash", subjectHash, MAX_SUBJECT_BYTES);
        boolean ok = d == Dimension.IP ? ClientIpResolver.isIpLiteral(subjectHash)
                : HEX64.matcher(subjectHash).matches();
        if (!ok) {
            throw new IllegalArgumentException(d == Dimension.IP
                    ? "subjectHash must be an IPv4/IPv6 literal"
                    : "subjectHash must be 64 lowercase hex characters (HMAC-SHA256), never a raw identifier");
        }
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
