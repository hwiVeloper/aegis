package kr.co.hectofinancial.common.detection.block;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Optional;

/** Shared rules for choosing and applying the Redis state of a subject's active blocks. */
final class Blocks {

    private Blocks() {
    }

    /** Higher stage wins; on a tie the block that lasts longest (no end = forever). */
    static BlockRecord stronger(BlockRecord a, BlockRecord b) {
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

    static Optional<BlockRecord> strongest(Collection<BlockRecord> blocks) {
        return blocks.stream().reduce(Blocks::stronger);
    }

    static long remainingMs(BlockRecord b, Instant now, long longBlockSeconds) {
        return b.expiresAt() == null ? longBlockSeconds * 1000L : Duration.between(now, b.expiresAt()).toMillis();
    }

    /** Writes the block to Redis with the TTL left at the moment of writing (clock read here, not earlier). */
    static void apply(BlockRedisWriter redis, BlockRecord b, Clock clock, long longBlockSeconds) {
        redis.writeBlock(b.subjectKey(), b.blockType(), remainingMs(b, clock.instant(), longBlockSeconds));
    }
}
