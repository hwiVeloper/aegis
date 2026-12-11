package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import kr.co.hectofinancial.common.detection.ops.LogThrottle;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Runs the detection script on every write node concurrently and merges the stricter surviving results. */
public class DualNodeEvaluator {

    private static final Logger LOG = LoggerFactory.getLogger(DualNodeEvaluator.class);

    private final DetectionRedisNodes nodes;
    private final DetectionScriptRunner runner;
    private final long timeoutMs;
    private final DetectionAlertNotifier alert;
    private final DetectionMetrics metrics;
    private final LogThrottle nodeWarnThrottle;

    public DualNodeEvaluator(DetectionRedisNodes nodes, DetectionScriptRunner runner, long timeoutMs,
            DetectionAlertNotifier alert) {
        this(nodes, runner, timeoutMs, alert, new DetectionMetrics(new SimpleMeterRegistry()));
    }

    public DualNodeEvaluator(DetectionRedisNodes nodes, DetectionScriptRunner runner, long timeoutMs,
            DetectionAlertNotifier alert, DetectionMetrics metrics) {
        this(nodes, runner, timeoutMs, alert, metrics, Clock.systemUTC());
    }

    public DualNodeEvaluator(DetectionRedisNodes nodes, DetectionScriptRunner runner, long timeoutMs,
            DetectionAlertNotifier alert, DetectionMetrics metrics, Clock clock) {
        this.nodes = nodes;
        this.runner = runner;
        this.timeoutMs = timeoutMs;
        this.alert = alert;
        this.metrics = metrics;
        this.nodeWarnThrottle = new LogThrottle(clock);
    }

    public MergedResult evaluate(long nowMs, List<SubjectCheck> checks, EscalationPolicy p) {
        Timer.Sample sample = null;
        try {
            sample = metrics.startEvaluation();
        } catch (RuntimeException e) {
            LOG.debug("evaluation metric failed", e);
        }
        try {
            return doEvaluate(nowMs, checks, p);
        } finally {
            if (sample != null) {
                try {
                    metrics.stopEvaluation(sample);
                } catch (RuntimeException e) {
                    LOG.debug("evaluation metric failed", e);
                }
            }
        }
    }

    private MergedResult doEvaluate(long nowMs, List<SubjectCheck> checks, EscalationPolicy p) {
        List<NamedNode> writeNodes = nodes.writeNodes();
        List<CompletableFuture<NodeResult>> futures = new ArrayList<>(writeNodes.size());
        for (NamedNode node : writeNodes) {
            futures.add(runner.run(node, nowMs, checks, p).orTimeout(timeoutMs, TimeUnit.MILLISECONDS));
        }
        CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).handle((v, e) -> null).join();

        List<NodeResult> ok = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        for (int i = 0; i < futures.size(); i++) {
            CompletableFuture<NodeResult> f = futures.get(i);
            String name = writeNodes.get(i).name();
            if (f.isCompletedExceptionally()) {
                String cause = describe(f);
                failures.add(name + ": " + cause);
                try {
                    metrics.redisNodeError(name);
                } catch (RuntimeException e) {
                    LOG.debug("node error metric failed", e);
                }
                long suppressed = nodeWarnThrottle.tryAcquire(name);
                if (suppressed >= 0) {
                    LOG.warn("Detection evaluation failed on Redis node '{}': {}{}", name, cause,
                            LogThrottle.suffix(suppressed));
                }
            } else {
                ok.add(f.join());
            }
        }
        if (ok.isEmpty()) {
            alert.redisUnavailable("all detection Redis nodes failed: " + String.join("; ", failures));
            return new MergedResult(List.of(), 0);
        }
        return new MergedResult(VerdictMerger.merge(ok), ok.size());
    }

    private static String describe(CompletableFuture<?> f) {
        try {
            f.join();
            return "unknown";
        } catch (RuntimeException e) {
            Throwable t = e.getCause() != null ? e.getCause() : e;
            return t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }
}
