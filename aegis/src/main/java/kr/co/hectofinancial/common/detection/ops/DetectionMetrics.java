package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.RuleId;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Micrometer meters of the detection library. Tag values are bounded: rule ids, actions and Redis node names (a
 * handful configured at startup) - never subjects, IPs or paths. Counters are looked up per call; the registry caches
 * meters by name and tags, so repeated calls are a map lookup.
 */
public class DetectionMetrics {

    private final MeterRegistry registry;
    private final AtomicReference<Supplier<Number>> queueSize = new AtomicReference<>(() -> 0);

    public DetectionMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    public void violation(RuleId id, boolean enforce) {
        Counter.builder("detection.violations").description("Newly detected rule violations")
                .tag("rule", id.name()).tag("enforce", Boolean.toString(enforce)).register(registry).increment();
    }

    public void decision(Action a) {
        Counter.builder("detection.decisions").description("Final per-request detection decisions")
                .tag("action", a.name()).register(registry).increment();
    }

    public void redisNodeError(String node) {
        Counter.builder("detection.redis.node.errors").description("Failed detection evaluations per Redis node")
                .tag("node", node).register(registry).increment();
    }

    public Timer.Sample startEvaluation() {
        return Timer.start(registry);
    }

    public void stopEvaluation(Timer.Sample s) {
        s.stop(Timer.builder("detection.evaluation.duration").description("Dual-node Redis evaluation time")
                .register(registry));
    }

    public void evidenceFallback(int n) {
        if (n > 0) {
            Counter.builder("detection.evidence.fallback").description("Evidence events diverted to the fallback file")
                    .register(registry).increment(n);
        }
    }

    /**
     * Binds the evidence queue gauge. The gauge observes this object (strongly held by the application context)
     * rather than the supplier, so the supplier cannot be garbage collected; binding again replaces the supplier.
     */
    public void bindQueueSize(Supplier<Number> s) {
        queueSize.set(s);
        Gauge.builder("detection.evidence.queue.size", this, m -> m.queueSize.get().get().doubleValue())
                .description("Evidence events waiting to be written").register(registry);
    }
}
