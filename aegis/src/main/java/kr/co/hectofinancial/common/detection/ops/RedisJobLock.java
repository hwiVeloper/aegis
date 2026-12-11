package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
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
    private final long timeoutMs;

    public RedisJobLock(DetectionRedisNodes nodes, String keyPrefix, String serverId) {
        this(nodes, keyPrefix, serverId, 500);
    }

    public RedisJobLock(DetectionRedisNodes nodes, String keyPrefix, String serverId, long timeoutMs) {
        this.nodes = nodes;
        this.prefix = keyPrefix;
        this.serverId = serverId;
        this.timeoutMs = timeoutMs;
    }

    public boolean tryLock(String name, Duration ttl) {
        long ttlMs = Math.max(1, ttl.toMillis());
        byte[] key = (prefix + "lock:" + name).getBytes(StandardCharsets.UTF_8);
        byte[] value = serverId.getBytes(StandardCharsets.UTF_8);
        List<NamedNode> acquired = new ArrayList<>();
        int answered = 0;
        boolean contended = false;
        for (BoundedCalls.Result<Boolean> r : BoundedCalls.fanOut(nodes.writeNodes(), timeoutMs, n -> {
            try (RedisConnection c = n.factory().getConnection()) {
                return c.stringCommands().set(key, value, Expiration.milliseconds(ttlMs), SetOption.SET_IF_ABSENT);
            }
        })) {
            if (!r.ok()) {
                LOG.warn("job lock '{}' unavailable on node {}: {}", name, r.node().name(), r.error().toString());
                continue;
            }
            answered++;
            if (Boolean.TRUE.equals(r.value())) {
                acquired.add(r.node());
            } else {
                contended = true;
            }
        }
        if (answered == 0) {
            return false;
        }
        if (!contended) {
            return true;
        }
        for (BoundedCalls.Result<Boolean> r : BoundedCalls.fanOut(acquired, timeoutMs, n -> {
            try (RedisConnection c = n.factory().getConnection()) {
                c.scriptingCommands().eval(COMPARE_AND_DELETE, ReturnType.INTEGER, 1, key, value);
                return Boolean.TRUE;
            }
        })) {
            if (!r.ok()) {
                LOG.warn("job lock '{}' release failed on node {}: {}", name, r.node().name(), r.error().toString());
            }
        }
        return false;
    }

    /**
     * Removes this server's lock on every write node (compare-and-delete: a lock now held by another server, e.g.
     * after our TTL expired, is left alone). Best effort - an unreachable node keeps its key until the TTL.
     */
    public void release(String name) {
        byte[] key = (prefix + "lock:" + name).getBytes(StandardCharsets.UTF_8);
        byte[] value = serverId.getBytes(StandardCharsets.UTF_8);
        for (BoundedCalls.Result<Boolean> r : BoundedCalls.fanOut(nodes.writeNodes(), timeoutMs, n -> {
            try (RedisConnection c = n.factory().getConnection()) {
                c.scriptingCommands().eval(COMPARE_AND_DELETE, ReturnType.INTEGER, 1, key, value);
                return Boolean.TRUE;
            }
        })) {
            if (!r.ok()) {
                LOG.warn("job lock '{}' release failed on node {}: {}", name, r.node().name(), r.error().toString());
            }
        }
    }
}
