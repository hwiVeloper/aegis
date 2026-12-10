package com.example.detection.engine;

import com.example.detection.ops.DetectionAlertNotifier;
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

    public DualNodeEvaluator(DetectionRedisNodes nodes, DetectionScriptRunner runner, long timeoutMs,
            DetectionAlertNotifier alert) {
        this.nodes = nodes;
        this.runner = runner;
        this.timeoutMs = timeoutMs;
        this.alert = alert;
    }

    public MergedResult evaluate(long nowMs, List<SubjectCheck> checks, EscalationPolicy p) {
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
                LOG.warn("Detection evaluation failed on Redis node '{}': {}", name, cause);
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
