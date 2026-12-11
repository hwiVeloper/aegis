package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import java.time.Clock;
import java.time.Duration;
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
        List<BlockRecord> active = repository.findActive(clock.instant());
        restoreBlocks(active);
        // a release can land while this cycle runs (after the snapshot, before/after a restore write): decide on a
        // fresh read taken after the restores, never on the snapshot
        reapplyReleases(repository.findActive(clock.instant()));
        updateHitCounts(active);
    }

    private void restoreBlocks(List<BlockRecord> active) {
        // per subject only the strongest long-lived block
        Map<String, BlockRecord> best = new HashMap<>();
        for (BlockRecord b : active) {
            if (b.blockType() != Stage.LONG_BLOCK && b.blockType() != Stage.MANUAL_BLOCK) {
                continue;
            }
            best.merge(b.subjectKey(), b, Blocks::stronger);
        }
        for (BlockRecord b : best.values()) {
            try {
                Blocks.apply(redis, b, clock, longBlockSeconds);
            } catch (RuntimeException e) {
                LOG.warn("block sync: restore of block {} failed: {}", b.blockId(), e.toString());
            }
        }
    }

    /**
     * R25: a node that was down during a release still holds the block; delete it where no block is active. Where
     * other blocks of the subject are still active, rewrite the strongest of them instead: a restore based on the
     * earlier snapshot may have put the just-released (stronger) block back.
     */
    private void reapplyReleases(List<BlockRecord> activeNow) {
        Map<String, List<BlockRecord>> activeByKey = new HashMap<>();
        activeNow.forEach(b -> activeByKey.computeIfAbsent(b.subjectKey(), k -> new java.util.ArrayList<>()).add(b));
        Set<String> handled = new HashSet<>();
        for (BlockRecord r : repository.findReleasedSince(clock.instant().minusSeconds(longBlockSeconds))) {
            String key = r.subjectKey();
            if (!handled.add(key)) {
                continue;
            }
            try {
                List<BlockRecord> remaining = activeByKey.get(key);
                if (remaining == null) {
                    redis.clearBlock(key);
                } else {
                    Blocks.strongest(remaining).ifPresent(b -> Blocks.apply(redis, b, clock, longBlockSeconds));
                }
            } catch (RuntimeException e) {
                LOG.warn("block sync: re-applying release of block {} failed: {}", r.blockId(), e.toString());
            }
        }
    }

    private void updateHitCounts(List<BlockRecord> active) {
        for (BlockRecord b : active) {
            try {
                long hits = redis.readHitCount(b.subjectKey());
                // monotonic in SQL too: a lost counter (node restarted) never lowers the stored value
                if (hits > b.hitCount()) {
                    repository.updateHitCount(b.blockId(), hits);
                }
            } catch (RuntimeException e) {
                LOG.warn("block sync: hit count of block {} failed: {}", b.blockId(), e.toString());
            }
        }
    }
}
