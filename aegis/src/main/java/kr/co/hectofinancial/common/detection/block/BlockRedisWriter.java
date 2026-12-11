package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.ops.BoundedCalls;
import java.util.List;
import java.nio.charset.StandardCharsets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisStringCommands.SetOption;
import org.springframework.data.redis.core.types.Expiration;

/**
 * Writes and clears block state on every write node. A failing node is logged and skipped, never fatal: Oracle is the
 * source of truth and {@link BlockSyncJob} re-applies it. Keys are exactly those the Lua script uses:
 * {@code <prefix>blk|bh|vc|mvc|tc:<subjectKey>} where {@code subjectKey} is e.g. {@code U:<hash>}.
 */
public class BlockRedisWriter {

    private static final Logger LOG = LoggerFactory.getLogger(BlockRedisWriter.class);

    private final DetectionRedisNodes nodes;
    private final String prefix;
    private final long timeoutMs;

    public BlockRedisWriter(DetectionRedisNodes nodes, String keyPrefix) {
        this(nodes, keyPrefix, 500);
    }

    public BlockRedisWriter(DetectionRedisNodes nodes, String keyPrefix, long timeoutMs) {
        this.nodes = nodes;
        this.prefix = keyPrefix;
        this.timeoutMs = timeoutMs;
    }

    /** SET {@code blk:<key>} to the stage level with the given TTL on all write nodes; returns nodes written. */
    public int writeBlock(String subjectKey, Stage stage, long ttlMs) {
        if (ttlMs <= 0) {
            return 0;
        }
        byte[] key = bytes(prefix + "blk:" + subjectKey);
        byte[] value = bytes(Integer.toString(stage.level()));
        return succeeded("block write", BoundedCalls.fanOut(nodes.writeNodes(), timeoutMs, n -> {
            try (RedisConnection c = n.factory().getConnection()) {
                c.stringCommands().set(key, value, Expiration.milliseconds(ttlMs), SetOption.UPSERT);
                return Boolean.TRUE;
            }
        }));
    }

    /** Deletes the block, hit counter, violation counters and temp-block counter; returns nodes cleared. */
    public int clearSubject(String subjectKey) {
        return delete(subjectKey, "blk:", "bh:", "vc:", "mvc:", "tc:");
    }

    /** Deletes only the block key (used when re-applying a release). */
    public int clearBlock(String subjectKey) {
        return delete(subjectKey, "blk:");
    }

    /**
     * Hit counter: the maximum over the write nodes that answered (0 when absent). Both nodes count the same
     * requests, so the values agree when healthy and the maximum covers a node that was down for a while. A node that
     * fails is skipped; when every node fails the call throws so the caller keeps the stored value.
     */
    public long readHitCount(String subjectKey) {
        byte[] key = bytes(prefix + "bh:" + subjectKey);
        List<BoundedCalls.Result<Long>> results = BoundedCalls.fanOut(nodes.writeNodes(), timeoutMs, n -> {
            try (RedisConnection c = n.factory().getConnection()) {
                byte[] v = c.stringCommands().get(key);
                return v == null ? 0L : Long.parseLong(new String(v, StandardCharsets.UTF_8));
            }
        });
        long max = 0;
        int answered = 0;
        Throwable lastError = null;
        for (BoundedCalls.Result<Long> r : results) {
            if (r.ok()) {
                answered++;
                max = Math.max(max, r.value());
            } else {
                lastError = r.error();
            }
        }
        if (answered == 0) {
            throw new IllegalStateException("hit count read failed on every write node: " + lastError, lastError);
        }
        return max;
    }

    private int delete(String subjectKey, String... families) {
        byte[][] keys = new byte[families.length][];
        for (int i = 0; i < families.length; i++) {
            keys[i] = bytes(prefix + families[i] + subjectKey);
        }
        return succeeded("block clear", BoundedCalls.fanOut(nodes.writeNodes(), timeoutMs, n -> {
            try (RedisConnection c = n.factory().getConnection()) {
                c.keyCommands().del(keys);
                return Boolean.TRUE;
            }
        }));
    }

    private static int succeeded(String what, List<BoundedCalls.Result<Boolean>> results) {
        int ok = 0;
        for (BoundedCalls.Result<Boolean> r : results) {
            if (r.ok()) {
                ok++;
            } else {
                LOG.warn("{} failed on node {}: {}", what, r.node().name(), r.error().toString());
            }
        }
        return ok;
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
