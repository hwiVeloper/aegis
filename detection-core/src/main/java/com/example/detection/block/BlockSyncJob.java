package com.example.detection.block;

import com.example.detection.core.Stage;
import com.example.detection.ops.DetectionScheduler;
import com.example.detection.ops.RedisJobLock;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Converges Redis to Oracle: re-applies LONG/MANUAL blocks (e.g. after a node restart), re-applies recent releases
 * (a node that was down at release time), and copies hit counters into Oracle. Idempotent, so two servers running it
 * at once is harmless; the {@link RedisJobLock} only avoids the duplicate work. Runs on {@link DetectionScheduler}.
 */
public class BlockSyncJob {

    private static final Logger LOG = LoggerFactory.getLogger(BlockSyncJob.class);
    static final String LOCK_NAME = "block-sync";

    private final BlockRepository repository;
    private final BlockRedisWriter redis;
    private final RedisJobLock lock;
    private final Clock clock;
    private final long longBlockSeconds;
    private final Duration lockTtl;

    /** @param scheduler may be null (tests call {@link #sync()} directly) */
    public BlockSyncJob(BlockRepository repository, BlockRedisWriter redis, RedisJobLock lock, Clock clock,
            long longBlockSeconds, long syncMs, DetectionScheduler scheduler) {
        this.repository = repository;
        this.redis = redis;
        this.lock = lock;
        this.clock = clock;
        this.longBlockSeconds = longBlockSeconds;
        this.lockTtl = Duration.ofMillis(Math.min(syncMs, 55_000));
        if (scheduler != null) {
            scheduler.scheduleWithFixedDelay("block-sync", this::sync, syncMs);
        }
    }

    /** One cycle, if this server wins the cross-server lock. */
    public void sync() {
        if (!lock.tryLock(LOCK_NAME, lockTtl)) {
            LOG.debug("block sync skipped: lock not acquired");
            return;
        }
        syncUnlocked();
    }

    /** One cycle without the lock. */
    public void syncUnlocked() {
        Instant now = clock.instant();
        List<BlockRecord> active = repository.findActive(now);
        restoreBlocks(active, now);
        reapplyReleases(active, now);
        updateHitCounts(active);
    }

    private void restoreBlocks(List<BlockRecord> active, Instant now) {
        // per subject only the strongest long-lived block; the latest end (or no end) wins ties
        Map<String, BlockRecord> best = new HashMap<>();
        for (BlockRecord b : active) {
            if (b.blockType() != Stage.LONG_BLOCK && b.blockType() != Stage.MANUAL_BLOCK) {
                continue;
            }
            best.merge(b.subjectKey(), b, BlockSyncJob::stronger);
        }
        for (BlockRecord b : best.values()) {
            long ttlMs = b.expiresAt() == null ? longBlockSeconds * 1000L
                    : Duration.between(now, b.expiresAt()).toMillis();
            try {
                redis.writeBlock(b.subjectKey(), b.blockType(), ttlMs);
            } catch (RuntimeException e) {
                LOG.warn("block sync: restore of block {} failed: {}", b.blockId(), e.toString());
            }
        }
    }

    private static BlockRecord stronger(BlockRecord a, BlockRecord b) {
        int byLevel = Integer.compare(a.blockType().level(), b.blockType().level());
        if (byLevel != 0) {
            return byLevel > 0 ? a : b;
        }
        if (a.expiresAt() == null) {
            return a;
        }
        if (b.expiresAt() == null) {
            return b;
        }
        return a.expiresAt().isAfter(b.expiresAt()) ? a : b;
    }

    /** R25: a node that was down during a release still holds the block; delete it where no block is active. */
    private void reapplyReleases(List<BlockRecord> active, Instant now) {
        Set<String> stillBlocked = new HashSet<>();
        active.forEach(b -> stillBlocked.add(b.subjectKey()));
        Set<String> cleared = new HashSet<>();
        for (BlockRecord r : repository.findReleasedSince(now.minusSeconds(longBlockSeconds))) {
            String key = r.subjectKey();
            if (stillBlocked.contains(key) || !cleared.add(key)) {
                continue;
            }
            try {
                redis.clearBlock(key);
            } catch (RuntimeException e) {
                LOG.warn("block sync: re-applying release of block {} failed: {}", r.blockId(), e.toString());
            }
        }
    }

    private void updateHitCounts(List<BlockRecord> active) {
        for (BlockRecord b : active) {
            try {
                long hits = redis.readHitCount(b.subjectKey());
                // the counter only grows while a block lives; a lower value means the node lost it (restart)
                if (hits > b.hitCount()) {
                    repository.updateHitCount(b.blockId(), hits);
                }
            } catch (RuntimeException e) {
                LOG.warn("block sync: hit count of block {} failed: {}", b.blockId(), e.toString());
                return;
            }
        }
    }
}
