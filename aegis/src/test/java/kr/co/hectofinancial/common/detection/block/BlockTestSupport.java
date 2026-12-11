package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisConnectionFactory;

/** Redis helpers shared by block / lock / auto-configuration tests. */
public final class BlockTestSupport {

    private BlockTestSupport() {
    }

    public static DetectionRedisNodes nodes(NamedNode... nodes) {
        List<NamedNode> list = List.of(nodes);
        return new DetectionRedisNodes() {
            @Override
            public List<NamedNode> writeNodes() {
                return list;
            }

            @Override
            public RedisConnectionFactory readNode() {
                return list.get(0).factory();
            }
        };
    }

    public static DetectionRedisNodes bothNodes() {
        return nodes(RedisTestSupport.nodeA(), RedisTestSupport.nodeB());
    }

    /** A node nobody listens on: every call fails with a connection error. */
    public static NamedNode deadNode(String name) {
        try (ServerSocket s = new ServerSocket(0)) {
            return RedisTestSupport.node(name, s.getLocalPort());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String get(NamedNode node, String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            byte[] v = c.stringCommands().get(key.getBytes(StandardCharsets.UTF_8));
            return v == null ? null : new String(v, StandardCharsets.UTF_8);
        }
    }

    public static void set(NamedNode node, String key, String value) {
        try (RedisConnection c = node.factory().getConnection()) {
            c.stringCommands().set(key.getBytes(StandardCharsets.UTF_8), value.getBytes(StandardCharsets.UTF_8));
        }
    }

    public static long pttl(NamedNode node, String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            return c.keyCommands().pTtl(key.getBytes(StandardCharsets.UTF_8));
        }
    }

    public static boolean exists(NamedNode node, String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            return Boolean.TRUE.equals(c.keyCommands().exists(key.getBytes(StandardCharsets.UTF_8)));
        }
    }
}
