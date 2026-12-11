package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import kr.co.hectofinancial.common.detection.block.BlockTestSupport;
import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import kr.co.hectofinancial.common.detection.support.TestClock;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ExecutorService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/** R12 per-node failure WARN throttling and the node error metric. */
class DualNodeEvaluatorThrottleIT {

    private static ExecutorService executor;
    private static DetectionScriptRunner runner;

    private final TestClock clock = new TestClock(Instant.parse("2026-12-10T00:00:00Z"));
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());
    private Logger logger;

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
    void attach() {
        RedisTestSupport.flushAll();
        logger = (Logger) LoggerFactory.getLogger(DualNodeEvaluator.class);
        logger.setLevel(Level.WARN);
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void detach() {
        logger.detachAppender(appender);
    }

    private List<String> nodeWarnings(String node) {
        return appender.list.stream().map(ILoggingEvent::getFormattedMessage)
                .filter(m -> m.contains("'" + node + "'")).toList();
    }

    private MergedResult evaluate(DualNodeEvaluator e) {
        SubjectCheck check = new SubjectCheck("U:x", Dimension.USER, Stage.LONG_BLOCK,
                List.of(new CheckSpec(RuleId.R01, CheckType.RATE, true, 10, 1, null, null, null, null, null)));
        return e.evaluate(1_765_000_000_000L, List.of(check), policy);
    }

    @Test
    void perNodeFailureWarnIsThrottled_andMetricCountsEveryFailure() {
        NamedNode dead = BlockTestSupport.deadNode("DEAD");
        DualNodeEvaluator e = new DualNodeEvaluator(BlockTestSupport.nodes(RedisTestSupport.nodeA(), dead), runner,
                1000, mock(DetectionAlertNotifier.class), new DetectionMetrics(registry), clock);

        for (int i = 0; i < 4; i++) {
            evaluate(e);
        }
        assertThat(nodeWarnings("DEAD")).hasSize(1);
        assertThat(registry.get("detection.redis.node.errors").tag("node", "DEAD").counter().count()).isEqualTo(4);
        assertThat(registry.find("detection.redis.node.errors").tag("node", "A").counter()).isNull();

        clock.advance(Duration.ofSeconds(61));
        evaluate(e);
        List<String> warnings = nodeWarnings("DEAD");
        assertThat(warnings).hasSize(2);
        assertThat(warnings.get(1)).contains("3 similar").contains("suppressed");
        assertThat(registry.get("detection.evaluation.duration").timer().count()).isEqualTo(5);
    }

    @Test
    void nodesAreThrottledIndependently() {
        NamedNode deadA = BlockTestSupport.deadNode("DEAD_A");
        NamedNode deadB = BlockTestSupport.deadNode("DEAD_B");
        DualNodeEvaluator e = new DualNodeEvaluator(BlockTestSupport.nodes(deadA, deadB), runner, 1000,
                mock(DetectionAlertNotifier.class), new DetectionMetrics(registry), clock);
        evaluate(e);
        evaluate(e);
        assertThat(nodeWarnings("DEAD_A")).hasSize(1);
        assertThat(nodeWarnings("DEAD_B")).hasSize(1);
    }

    @Test
    void failingMeterRegistryNeverAffectsEvaluation() {
        DetectionMetrics broken = new DetectionMetrics(registry) {
            @Override
            public io.micrometer.core.instrument.Timer.Sample startEvaluation() {
                throw new IllegalStateException("registry down");
            }

            @Override
            public void stopEvaluation(io.micrometer.core.instrument.Timer.Sample s) {
                throw new IllegalStateException("registry down");
            }

            @Override
            public void redisNodeError(String node) {
                throw new IllegalStateException("registry down");
            }
        };
        NamedNode dead = BlockTestSupport.deadNode("DEAD");
        DualNodeEvaluator e = new DualNodeEvaluator(BlockTestSupport.nodes(RedisTestSupport.nodeA(), dead), runner,
                1000, mock(DetectionAlertNotifier.class), broken, clock);
        MergedResult r = evaluate(e);
        assertThat(r.failed()).isFalse();
        assertThat(r.succeededNodes()).isEqualTo(1);
        assertThat(nodeWarnings("DEAD")).hasSize(1);
    }
}
