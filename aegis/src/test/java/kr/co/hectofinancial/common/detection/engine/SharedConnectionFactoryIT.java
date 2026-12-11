package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import static org.mockito.Mockito.mock;

/**
 * The detection nodes are the host's own Lettuce factories, i.e. they share one native connection with the host's
 * other Redis traffic. Detection must work on such a factory and must not poison it for the host.
 */
class SharedConnectionFactoryIT {

    private static final long T0 = 1_765_000_000_000L;

    private static ExecutorService scriptExecutor;
    private static DetectionScriptRunner runner;
    private static LettuceConnectionFactory fa;
    private static LettuceConnectionFactory fb;
    private static LettuceConnectionFactory control;

    private final EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());
    private final DetectionAlertNotifier alert = mock(DetectionAlertNotifier.class);

    @BeforeAll
    static void setUp() {
        scriptExecutor = DetectionScriptRunner.newDefaultExecutor();
        runner = new DetectionScriptRunner(new ObjectMapper(), "aegis:", scriptExecutor);
        fa = shared(RedisTestSupport.portA());
        fb = shared(RedisTestSupport.portB());
        control = shared(RedisTestSupport.portB());
    }

    @AfterAll
    static void tearDown() {
        scriptExecutor.shutdownNow();
        fa.destroy();
        fb.destroy();
        control.destroy();
    }

    @BeforeEach
    void flush() {
        RedisTestSupport.flushAll();
    }

    private static LettuceConnectionFactory shared(int port) {
        LettuceConnectionFactory f = new LettuceConnectionFactory(
                new RedisStandaloneConfiguration(RedisTestSupport.HOST, port));
        f.setShareNativeConnection(true);
        f.afterPropertiesSet();
        f.start();
        return f;
    }

    private DetectionRedisNodes nodes() {
        List<NamedNode> list = List.of(new NamedNode("redisConnectionFactory1", fa),
                new NamedNode("redisConnectionFactory2", fb));
        return () -> list;
    }

    private DualNodeEvaluator evaluator(long timeoutMs) {
        return new DualNodeEvaluator(nodes(), runner, timeoutMs, alert);
    }

    private static SubjectCheck user(String key) {
        return new SubjectCheck(key, Dimension.USER, Stage.LONG_BLOCK,
                List.of(new CheckSpec(RuleId.R01, CheckType.RATE, true, 1000, 1, null, null, null, null, null)));
    }

    @Test
    void parallelEvaluationsThenHostTrafficOnSameFactory() throws Exception {
        assertThat(fa.getShareNativeConnection()).isTrue();
        DualNodeEvaluator evaluator = evaluator(5000);
        ExecutorService pool = Executors.newFixedThreadPool(16);
        try {
            List<CompletableFuture<MergedResult>> all = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                String key = "U:p" + i;
                all.add(CompletableFuture.supplyAsync(() -> evaluator.evaluate(T0, List.of(user(key)), policy), pool));
            }
            for (CompletableFuture<MergedResult> f : all) {
                MergedResult r = f.get(20, TimeUnit.SECONDS);
                assertThat(r.failed()).isFalse();
                assertThat(r.succeededNodes()).isEqualTo(2);
            }
        } finally {
            pool.shutdownNow();
        }
        for (LettuceConnectionFactory f : List.of(fa, fb)) {
            StringRedisTemplate t = new StringRedisTemplate(f);
            t.opsForValue().set("host:k", "v");
            assertThat(t.opsForValue().get("host:k")).isEqualTo("v");
        }
    }

    @Test
    void timedOutCallDoesNotBreakTheSharedConnection() {
        DualNodeEvaluator warm = evaluator(5000);
        assertThat(warm.evaluate(T0 - 1000, List.of(user("U:warm")), policy).succeededNodes()).isEqualTo(2);
        StringRedisTemplate hostTemplate = new StringRedisTemplate(fb);
        hostTemplate.opsForValue().set("host:before", "1");

        try (RedisConnection c = control.getConnection()) {
            c.execute("CLIENT", "PAUSE".getBytes(StandardCharsets.UTF_8), "300".getBytes(StandardCharsets.UTF_8));
        }
        MergedResult r = evaluator(50).evaluate(T0, List.of(user("U:slow")), policy);
        assertThat(r.failed()).isFalse();
        assertThat(r.succeededNodes()).as("the paused node timed out, the other answered").isEqualTo(1);

        long start = System.nanoTime();
        String value = hostTemplate.opsForValue().get("host:before");
        long ms = (System.nanoTime() - start) / 1_000_000;
        assertThat(value).isEqualTo("1");
        assertThat(ms).as("host GET after the pause lapses").isLessThan(1000);

        // the node is healthy again for detection on the same shared connection
        assertThat(evaluator(2000).evaluate(T0 + 1, List.of(user("U:after")), policy).succeededNodes()).isEqualTo(2);
    }

    @Test
    void jobLockOnSharedFactories() {
        RedisJobLock lock = new RedisJobLock(nodes(), "aegis:", "srv1");
        assertThat(lock.tryLock("job", Duration.ofSeconds(30))).isTrue();
        assertThat(new RedisJobLock(nodes(), "aegis:", "srv2").tryLock("job", Duration.ofSeconds(30))).isFalse();
        lock.release("job");
        assertThat(new RedisJobLock(nodes(), "aegis:", "srv2").tryLock("job", Duration.ofSeconds(30))).isTrue();
        new StringRedisTemplate(fa).opsForValue().set("host:after-lock", "ok");
        assertThat(new StringRedisTemplate(fa).opsForValue().get("host:after-lock")).isEqualTo("ok");
    }
}
