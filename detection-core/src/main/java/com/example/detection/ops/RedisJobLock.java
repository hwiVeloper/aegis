package com.example.detection.ops;

import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.engine.NamedNode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisStringCommands.SetOption;
import org.springframework.data.redis.connection.ReturnType;
import org.springframework.data.redis.core.types.Expiration;

/**
 * Best-effort cross-server job lock over all write nodes ({@code SET <prefix>lock:<name> <serverId> NX PX}).
 * Acquired when at least one node answered and every node that answered said OK; a node that cannot be reached
 * counts as "no answer" so a single node outage does not stop jobs. If any answering node was already locked, the
 * keys this call did create are removed again (only where the value is still our server id).
 * Jobs guarded by this lock must be idempotent: the lock only reduces duplicate work.
 */
public class RedisJobLock {

    private static final Logger LOG = LoggerFactory.getLogger(RedisJobLock.class);
    private static final byte[] COMPARE_AND_DELETE = ("if redis.call('GET', KEYS[1]) == ARGV[1] then "
            + "return redis.call('DEL', KEYS[1]) else return 0 end").getBytes(StandardCharsets.UTF_8);

    private final DetectionRedisNodes nodes;
    private final String prefix;
    private final String serverId;

    public RedisJobLock(DetectionRedisNodes nodes, String keyPrefix, String serverId) {
        this.nodes = nodes;
        this.prefix = keyPrefix;
        this.serverId = serverId;
    }

    public boolean tryLock(String name, Duration ttl) {
        long ttlMs = Math.max(1, ttl.toMillis());
        byte[] key = (prefix + "lock:" + name).getBytes(StandardCharsets.UTF_8);
        byte[] value = serverId.getBytes(StandardCharsets.UTF_8);
        List<NamedNode> acquired = new ArrayList<>();
        int answered = 0;
        boolean contended = false;
        for (NamedNode n : nodes.writeNodes()) {
            try (RedisConnection c = n.factory().getConnection()) {
                Boolean ok = c.stringCommands().set(key, value, Expiration.milliseconds(ttlMs),
                        SetOption.SET_IF_ABSENT);
                answered++;
                if (Boolean.TRUE.equals(ok)) {
                    acquired.add(n);
                } else {
                    contended = true;
                }
            } catch (RuntimeException e) {
                LOG.warn("job lock '{}' unavailable on node {}: {}", name, n.name(), e.toString());
            }
        }
        if (answered == 0) {
            return false;
        }
        if (!contended) {
            return true;
        }
        for (NamedNode n : acquired) {
            try (RedisConnection c = n.factory().getConnection()) {
                c.scriptingCommands().eval(COMPARE_AND_DELETE, ReturnType.INTEGER, 1, key, value);
            } catch (RuntimeException e) {
                LOG.warn("job lock '{}' release failed on node {}: {}", name, n.name(), e.toString());
            }
        }
        return false;
    }
}
