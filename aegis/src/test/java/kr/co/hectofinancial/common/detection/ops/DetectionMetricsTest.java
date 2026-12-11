package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.RuleId;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class DetectionMetricsTest {

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final DetectionMetrics metrics = new DetectionMetrics(registry);

    @Test
    void countsViolationsByRuleAndMode() {
        metrics.violation(RuleId.R01, true);
        metrics.violation(RuleId.R01, true);
        metrics.violation(RuleId.R01, false);
        metrics.violation(RuleId.R05, true);
        assertThat(registry.get("detection.violations").tag("rule", "R01").tag("enforce", "true").counter().count())
                .isEqualTo(2);
        assertThat(registry.get("detection.violations").tag("rule", "R01").tag("enforce", "false").counter().count())
                .isEqualTo(1);
        assertThat(registry.get("detection.violations").tag("rule", "R05").tag("enforce", "true").counter().count())
                .isEqualTo(1);
    }

    @Test
    void countsDecisions() {
        metrics.decision(Action.ALLOW);
        metrics.decision(Action.REJECT);
        metrics.decision(Action.REJECT);
        assertThat(registry.get("detection.decisions").tag("action", "REJECT").counter().count()).isEqualTo(2);
        assertThat(registry.get("detection.decisions").tag("action", "ALLOW").counter().count()).isEqualTo(1);
    }

    @Test
    void redisErrorTaggedByNode() {
        metrics.redisNodeError("A");
        metrics.redisNodeError("A");
        metrics.redisNodeError("B");
        assertThat(registry.get("detection.redis.node.errors").tag("node", "A").counter().count()).isEqualTo(2);
        assertThat(registry.get("detection.redis.node.errors").tag("node", "B").counter().count()).isEqualTo(1);
    }

    @Test
    void evaluationTimerRecords() {
        Timer.Sample s = metrics.startEvaluation();
        metrics.stopEvaluation(s);
        assertThat(registry.get("detection.evaluation.duration").timer().count()).isEqualTo(1);
    }

    @Test
    void evidenceFallbackCountsEvents() {
        metrics.evidenceFallback(3);
        metrics.evidenceFallback(2);
        assertThat(registry.get("detection.evidence.fallback").counter().count()).isEqualTo(5);
    }

    @Test
    void queueSizeGaugeFollowsSupplier() {
        AtomicInteger size = new AtomicInteger(4);
        metrics.bindQueueSize(size::get);
        System.gc(); // the gauge must not depend on the caller keeping the supplier reachable
        assertThat(registry.get("detection.evidence.queue.size").gauge().value()).isEqualTo(4);
        size.set(9);
        assertThat(registry.get("detection.evidence.queue.size").gauge().value()).isEqualTo(9);
    }

    @Test
    void bindingTwiceReplacesSupplier() {
        metrics.bindQueueSize(() -> 1);
        metrics.bindQueueSize(() -> 7);
        assertThat(registry.get("detection.evidence.queue.size").gauge().value()).isEqualTo(7);
    }
}
