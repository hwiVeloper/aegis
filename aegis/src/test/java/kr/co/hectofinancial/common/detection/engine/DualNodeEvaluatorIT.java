package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.lettuce.core.ClientOptions;
import io.lettuce.core.SocketOptions;
import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ExecutorService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

class DualNodeEvaluatorIT {

    private static final String USER = "U:x";
    private static final long T0 = 1_765_000_000_000L;

    private static ExecutorService executor;
    private static DetectionScriptRunner runner;

    private final EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());
    private final DetectionAlertNotifier alert = mock(DetectionAlertNotifier.class);

    @BeforeAll
    static void setUp() {
        executor = DetectionScriptRunner.newDefaultExecutor();
        runner = new DetectionScriptRunner(new ObjectMapper(), "det:", executor);
    }

    @AfterAll
    static void tearDown() {
        executor.shutdownNow();
    }

    @BeforeEach
    void flush() {
        RedisTestSupport.flushAll();
    }

    @Test
    void bothNodesWritten() {
        MergedResult r = evaluator(1000, RedisTestSupport.nodeA(), RedisTestSupport.nodeB())
                .evaluate(T0, List.of(user(rate(10))), policy);
        assertThat(r.succeededNodes()).isEqualTo(2);
        assertThat(r.failed()).isFalse();
        assertThat(keys(RedisTestSupport.nodeA())).isPositive();
        assertThat(keys(RedisTestSupport.nodeB())).isPositive();
    }

    @Test
    void oneNodeDown_usesSurvivor() {
        NamedNode dead = deadNode("DEAD");
        MergedResult r = evaluator(1000, RedisTestSupport.nodeA(), dead)
                .evaluate(T0, List.of(user(rate(10))), policy);
        assertThat(r.succeededNodes()).isEqualTo(1);
        assertThat(r.failed()).isFalse();
        assertThat(r.subjects()).hasSize(1);
        assertThat(r.subjects().get(0).stage()).isEqualTo(Stage.NORMAL);
        assertThat(keys(RedisTestSupport.nodeA())).isPositive();
    }

    @Test
    void bothNodesDown_failOpen() {
        MergedResult r = evaluator(1000, deadNode("D1"), deadNode("D2"))
                .evaluate(T0, List.of(user(rate(10))), policy);
        assertThat(r.failed()).isTrue();
        assertThat(r.succeededNodes()).isZero();
        assertThat(r.subjects()).isEmpty();
        verify(alert, times(1)).redisUnavailable(anyString());
    }

    @Test
    void timeoutRespected() {
        NamedNode a = RedisTestSupport.nodeA();
        NamedNode b = RedisTestSupport.nodeB();
        SubjectCheck check = user(rate(10));
        // warm up connections so connect cost does not eat the 50ms budget
        evaluator(5000, a, b).evaluate(T0 - 10_000, List.of(check), policy);

        try (RedisConnection control = RedisTestSupport.connectionFactory(RedisTestSupport.portB()).getConnection()) {
            control.execute("CLIENT", "PAUSE".getBytes(StandardCharsets.UTF_8), "500".getBytes(StandardCharsets.UTF_8));
        }
        long start = System.nanoTime();
        MergedResult r = evaluator(50, a, b).evaluate(T0, List.of(check), policy);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertThat(r.succeededNodes()).isEqualTo(1);
        assertThat(elapsedMs).isLessThan(400);
        // let the pause lapse so other test classes are not affected
        try {
            Thread.sleep(600);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void enumDistinctAndStreakBothFire_twoR05Violations_survivingMerge() {
        // distinct threshold 5 / streak 4: 10, 20, 31, 32, 33, 34 -> 6 distinct (>5) and streak 4 on the last request
        long now = T0;
        DualNodeEvaluator evaluator = evaluator(1000, RedisTestSupport.nodeA(), RedisTestSupport.nodeB());
        MergedResult last = null;
        for (String v : List.of("10", "20", "31", "32", "33", "34")) {
            last = evaluator.evaluate(now++, List.of(user(enumCheck(v))), policy);
            if (!v.equals("34")) {
                assertThat(last.subjects().get(0).violations()).isEmpty();
            }
        }
        List<Violation> violations = last.subjects().get(0).violations();
        assertThat(violations).hasSize(2).allMatch(v -> v.rule() == RuleId.R05 && v.first());
        assertThat(violations).extracting(Violation::threshold).containsExactlyInAnyOrder(5.0, 4.0);
    }

    // ------------------------------------------------------------ helpers

    private DualNodeEvaluator evaluator(long timeoutMs, NamedNode... nodes) {
        DetectionRedisNodes redisNodes = new DetectionRedisNodes() {
            @Override
            public List<NamedNode> writeNodes() {
                return List.of(nodes);
            }

            @Override
            public RedisConnectionFactory readNode() {
                return nodes[0].factory();
            }
        };
        return new DualNodeEvaluator(redisNodes, runner, timeoutMs, alert);
    }

    private static NamedNode deadNode(String name) {
        int port;
        try (ServerSocket s = new ServerSocket(0, 1, java.net.InetAddress.getByName(RedisTestSupport.HOST))) {
            port = s.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        LettuceClientConfiguration cfg = LettuceClientConfiguration.builder()
                .commandTimeout(Duration.ofMillis(200))
                .clientOptions(ClientOptions.builder()
                        .socketOptions(SocketOptions.builder().connectTimeout(Duration.ofMillis(200)).build())
                        .disconnectedBehavior(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS)
                        .autoReconnect(false)
                        .build())
                .build();
        LettuceConnectionFactory f = new LettuceConnectionFactory(
                new RedisStandaloneConfiguration(RedisTestSupport.HOST, port), cfg);
        f.afterPropertiesSet();
        f.start();
        return new NamedNode(name, f);
    }

    private static CheckSpec rate(long threshold) {
        return new CheckSpec(RuleId.R01, CheckType.RATE, true, threshold, 1, null, null, null, null, null);
    }

    private static CheckSpec enumCheck(String value) {
        return new CheckSpec(RuleId.R05, CheckType.ENUM, true, 5, 600, value, 4, null, null, null);
    }

    private static SubjectCheck user(CheckSpec... checks) {
        return new SubjectCheck(USER, Dimension.USER, Stage.LONG_BLOCK, List.of(checks));
    }

    private static int keys(NamedNode node) {
        try (RedisConnection c = node.factory().getConnection()) {
            return c.keyCommands().keys("det:r:*".getBytes(StandardCharsets.UTF_8)).size();
        }
    }
}
