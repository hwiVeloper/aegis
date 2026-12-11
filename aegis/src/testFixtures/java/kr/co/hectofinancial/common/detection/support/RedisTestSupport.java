package kr.co.hectofinancial.common.detection.support;

import kr.co.hectofinancial.common.detection.engine.NamedNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import redis.embedded.RedisServer;

/**
 * Two independent embedded Redis servers (bundled Windows binary is Redis 5.0.14.1), started once per JVM
 * on free ports bound to 127.0.0.1 and stopped by a shutdown hook.
 */
public final class RedisTestSupport {

    public static final String HOST = "127.0.0.1";

    private static final int PORT_A;
    private static final int PORT_B;
    private static final RedisServer SERVER_A;
    private static final RedisServer SERVER_B;
    private static final NamedNode NODE_A;
    private static final NamedNode NODE_B;

    static {
        try {
            PORT_A = freePort();
            int b = freePort();
            while (b == PORT_A) {
                b = freePort();
            }
            PORT_B = b;
            SERVER_A = startServer(PORT_A);
            SERVER_B = startServer(PORT_B);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to start embedded Redis", e);
        }
        NODE_A = node("A", PORT_A);
        NODE_B = node("B", PORT_B);
        Runtime.getRuntime().addShutdownHook(new Thread(RedisTestSupport::shutdown, "embedded-redis-shutdown"));
    }

    private RedisTestSupport() {
    }

    public static NamedNode nodeA() {
        return NODE_A;
    }

    public static NamedNode nodeB() {
        return NODE_B;
    }

    public static int portA() {
        return PORT_A;
    }

    public static int portB() {
        return PORT_B;
    }

    public static RedisServer serverA() {
        return SERVER_A;
    }

    public static RedisServer serverB() {
        return SERVER_B;
    }

    /** Creates a new started node for any port (e.g. a closed port to simulate a dead node). */
    public static NamedNode node(String name, int port) {
        return new NamedNode(name, connectionFactory(port));
    }

    public static LettuceConnectionFactory connectionFactory(int port) {
        LettuceConnectionFactory factory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(HOST, port));
        factory.afterPropertiesSet();
        factory.start();
        return factory;
    }

    /** FLUSHALL on every running node. */
    public static void flushAll() {
        flush(NODE_A, SERVER_A);
        flush(NODE_B, SERVER_B);
    }

    private static void flush(NamedNode node, RedisServer server) {
        if (!server.isActive()) {
            return;
        }
        try (RedisConnection c = node.factory().getConnection()) {
            c.serverCommands().flushAll();
        }
    }

    private static RedisServer startServer(int port) throws IOException {
        RedisServer server = RedisServer.newRedisServer()
                .port(port)
                .bind(HOST)
                .build();
        server.start();
        return server;
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            socket.setReuseAddress(true);
            return socket.getLocalPort();
        }
    }

    private static void shutdown() {
        for (NamedNode n : new NamedNode[] {NODE_A, NODE_B}) {
            try {
                ((LettuceConnectionFactory) n.factory()).destroy();
            } catch (RuntimeException ignored) {
                // best effort
            }
        }
        for (RedisServer s : new RedisServer[] {SERVER_A, SERVER_B}) {
            try {
                if (s.isActive()) {
                    s.stop();
                }
            } catch (IOException | RuntimeException ignored) {
                // best effort
            }
        }
    }
}
