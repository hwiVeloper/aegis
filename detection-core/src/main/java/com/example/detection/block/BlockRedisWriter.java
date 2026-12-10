package com.example.detection.block;

import com.example.detection.core.Stage;
import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.engine.NamedNode;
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

    public BlockRedisWriter(DetectionRedisNodes nodes, String keyPrefix) {
        this.nodes = nodes;
        this.prefix = keyPrefix;
    }

    /** SET {@code blk:<key>} to the stage level with the given TTL on all write nodes; returns nodes written. */
    public int writeBlock(String subjectKey, Stage stage, long ttlMs) {
        if (ttlMs <= 0) {
            return 0;
        }
        byte[] key = bytes(prefix + "blk:" + subjectKey);
        byte[] value = bytes(Integer.toString(stage.level()));
        int ok = 0;
        for (NamedNode n : nodes.writeNodes()) {
            try (RedisConnection c = n.factory().getConnection()) {
                c.stringCommands().set(key, value, Expiration.milliseconds(ttlMs), SetOption.UPSERT);
                ok++;
            } catch (RuntimeException e) {
                LOG.warn("block write failed on node {}: {}", n.name(), e.toString());
            }
        }
        return ok;
    }

    /** Deletes the block, hit counter, violation counters and temp-block counter; returns nodes cleared. */
    public int clearSubject(String subjectKey) {
        return delete(subjectKey, "blk:", "bh:", "vc:", "mvc:", "tc:");
    }

    /** Deletes only the block key (used when re-applying a release). */
    public int clearBlock(String subjectKey) {
        return delete(subjectKey, "blk:");
    }

    /** Hit counter on the read node; 0 when absent. */
    public long readHitCount(String subjectKey) {
        try (RedisConnection c = nodes.readNode().getConnection()) {
            byte[] v = c.stringCommands().get(bytes(prefix + "bh:" + subjectKey));
            return v == null ? 0 : Long.parseLong(new String(v, StandardCharsets.UTF_8));
        }
    }

    private int delete(String subjectKey, String... families) {
        byte[][] keys = new byte[families.length][];
        for (int i = 0; i < families.length; i++) {
            keys[i] = bytes(prefix + families[i] + subjectKey);
        }
        int ok = 0;
        for (NamedNode n : nodes.writeNodes()) {
            try (RedisConnection c = n.factory().getConnection()) {
                c.keyCommands().del(keys);
                ok++;
            } catch (RuntimeException e) {
                LOG.warn("block clear failed on node {}: {}", n.name(), e.toString());
            }
        }
        return ok;
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
