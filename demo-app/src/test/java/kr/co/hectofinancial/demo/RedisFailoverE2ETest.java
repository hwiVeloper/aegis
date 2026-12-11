package kr.co.hectofinancial.demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import redis.embedded.RedisServer;

/** Own two Redis servers (the shared JVM-wide ones must keep running for the other tests). */
class RedisFailoverE2ETest extends AbstractE2E {

    private static final int PORT_1;
    private static final int PORT_2;
    private static final RedisServer SERVER_1;
    private static final RedisServer SERVER_2;

    static {
        try {
            PORT_1 = freePort();
            int p2 = freePort();
            while (p2 == PORT_1) {
                p2 = freePort();
            }
            PORT_2 = p2;
            SERVER_1 = start(PORT_1);
            SERVER_2 = start(PORT_2);
        } catch (IOException e) {
            throw new IllegalStateException("cannot start embedded Redis", e);
        }
    }

    private static int freePort() throws IOException {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    private static RedisServer start(int port) throws IOException {
        RedisServer s = RedisServer.newRedisServer().port(port).bind("127.0.0.1").build();
        s.start();
        return s;
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        registerCommon(r);
        registerRedis(r, PORT_1, PORT_1, PORT_2);
    }

    @AfterAll
    static void stopServers() throws IOException {
        for (RedisServer s : new RedisServer[] {SERVER_1, SERVER_2}) {
            if (s.isActive()) {
                s.stop();
            }
        }
    }

    @BeforeEach
    void reset() {
        resetDbAndRules();
    }

    @Test
    void redisNodeStopped_serviceContinues() throws IOException {
        warmUp();
        SERVER_2.stop(); // write2 is gone; read and write1 stay up
        assertThat(SERVER_2.isActive()).isFalse();

        HttpHeaders normal = appHeaders(unique("dev"), unique("ci"));
        for (int i = 0; i < 3; i++) {
            assertThat(get("/api/accounts", normal).getStatusCode().value()).isEqualTo(200);
        }

        List<ResponseEntity<String>> rs = burst(11, appHeaders(unique("dev"), unique("ci")));
        assertThat(rs.get(10).getStatusCode().value()).isEqualTo(200); // first violation = WARN, still served
        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> {
            Integer warns = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM TB_DTC_EVENT WHERE RULE_ID='R01' AND ACTION='WARN'", Integer.class);
            assertThat(warns).isGreaterThanOrEqualTo(1);
        });
    }
}
