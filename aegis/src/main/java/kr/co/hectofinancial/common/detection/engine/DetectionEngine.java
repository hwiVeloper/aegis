package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.SafeText;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.SubjectLabeler;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import kr.co.hectofinancial.common.detection.ops.LogThrottle;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import kr.co.hectofinancial.common.detection.rule.ClientAnomalyRule;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import java.time.Clock;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Turns a request and identity into Redis checks, decides the response, and emits evidence. Never throws. */
public class DetectionEngine {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionEngine.class);

    private static final int R07_SEEN_MAX = 10_000;
    /** Most UTF-8 bytes of an alert subject label. */
    static final int LABEL_MAX_BYTES = 128;
    /** No raw subject values: alerts carry no label. */
    private static final Function<Dimension, String> NO_RAW = d -> null;

    private final RuleProvider rules;
    private final RequestPathMatcher matcher;
    private final ClientAnomalyRule anomalyRule;
    private final DualNodeEvaluator evaluator;
    private final EscalationPolicy policy;
    private final DetectionEventSink sink;
    private final BlockRecorder blockRecorder;
    private final DetectionAlertNotifier alert;
    private final Clock clock;
    private final String serverId;
    private final boolean forceMonitor;
    private final Set<String> excluded;
    private final Map<String, Long> r07Seen = new ConcurrentHashMap<>();
    private final DetectionMetrics metrics;
    private final SubjectLabeler labeler;
    private final LogThrottle labelFailures;

    public DetectionEngine(RuleProvider rules, RequestPathMatcher matcher, ClientAnomalyRule anomalyRule,
            DualNodeEvaluator evaluator, EscalationPolicy policy, DetectionEventSink sink,
            BlockRecorder blockRecorder, DetectionAlertNotifier alert, Clock clock, String serverId,
            boolean forceMonitor, Set<String> excludedSubjectHashes) {
        this(rules, matcher, anomalyRule, evaluator, policy, sink, blockRecorder, alert, clock, serverId,
                forceMonitor, excludedSubjectHashes, new DetectionMetrics(new SimpleMeterRegistry()));
    }

    public DetectionEngine(RuleProvider rules, RequestPathMatcher matcher, ClientAnomalyRule anomalyRule,
            DualNodeEvaluator evaluator, EscalationPolicy policy, DetectionEventSink sink,
            BlockRecorder blockRecorder, DetectionAlertNotifier alert, Clock clock, String serverId,
            boolean forceMonitor, Set<String> excludedSubjectHashes, DetectionMetrics metrics) {
        this(rules, matcher, anomalyRule, evaluator, policy, sink, blockRecorder, alert, clock, serverId,
                forceMonitor, excludedSubjectHashes, metrics, null);
    }

    /** @param labeler the service's {@link SubjectLabeler} for alert labels, or {@code null} for none */
    public DetectionEngine(RuleProvider rules, RequestPathMatcher matcher, ClientAnomalyRule anomalyRule,
            DualNodeEvaluator evaluator, EscalationPolicy policy, DetectionEventSink sink,
            BlockRecorder blockRecorder, DetectionAlertNotifier alert, Clock clock, String serverId,
            boolean forceMonitor, Set<String> excludedSubjectHashes, DetectionMetrics metrics,
            SubjectLabeler labeler) {
        this.metrics = metrics;
        this.labeler = labeler;
        this.labelFailures = new LogThrottle(clock);
        this.rules = rules;
        this.matcher = matcher;
        this.anomalyRule = anomalyRule;
        this.evaluator = evaluator;
        this.policy = policy;
        this.sink = sink;
        this.blockRecorder = blockRecorder;
        this.alert = alert;
        this.clock = clock;
        this.serverId = serverId;
        this.forceMonitor = forceMonitor;
        this.excluded = excludedSubjectHashes == null ? Set.of() : Set.copyOf(excludedSubjectHashes);
    }

    public Decision evaluatePreAuth(RequestInfo req, ClientIdentity id, Consumer<String> deferR07) {
        return evaluatePreAuth(req, id, deferR07, NO_RAW);
    }

    /**
     * @param rawSubjects the raw value behind the USER/DEVICE subject of the request, read only when an alert is
     *                    raised, to build its label with the {@link SubjectLabeler} (never stored or logged)
     */
    public Decision evaluatePreAuth(RequestInfo req, ClientIdentity id, Consumer<String> deferR07,
            Function<Dimension, String> rawSubjects) {
        try {
            Map<RuleId, RuleDefinition> defs = definitions();
            CheckPlanner planner = new CheckPlanner(defs, matcher, forceMonitor);
            String r07 = r07Reason(id, req.path(), defs.get(RuleId.R07));
            String deviceReason = id.hasDevice() ? r07 : null;
            if (r07 != null && deferR07 != null) {
                // M2: carried to post-auth in every case, so a logged-in client is also counted on USER (once);
                // without a user it becomes the IP-only rejection unless DEVICE already counted it here
                deferR07.accept(r07);
            }
            List<SubjectCheck> checks = new ArrayList<>();
            add(checks, planner, id, Dimension.IP, Stage.TEMP_BLOCK, planner.ipChecks());
            add(checks, planner, id, Dimension.DEVICE, Stage.THROTTLE, planner.deviceChecks(req.path(), deviceReason));
            return run(req, id, defs, checks, Map.of(Dimension.DEVICE, deviceReason == null ? "" : deviceReason), true,
                    new Labels(rawSubjects));
        } catch (RuntimeException e) {
            LOG.warn("Pre-auth detection failed, allowing request", e);
            return Decision.allow();
        }
    }

    public Decision evaluatePostAuth(RequestInfo req, ClientIdentity id, String deferredR07) {
        return evaluatePostAuth(req, id, deferredR07, NO_RAW);
    }

    /** @param rawSubjects see {@link #evaluatePreAuth(RequestInfo, ClientIdentity, Consumer, Function)} */
    public Decision evaluatePostAuth(RequestInfo req, ClientIdentity id, String deferredR07,
            Function<Dimension, String> rawSubjects) {
        try {
            Map<RuleId, RuleDefinition> defs = definitions();
            if (id.hasUser()) {
                CheckPlanner planner = new CheckPlanner(defs, matcher, forceMonitor);
                List<SubjectCheck> checks = new ArrayList<>();
                add(checks, planner, id, Dimension.USER, Stage.LONG_BLOCK, planner.userChecks(req.path(), deferredR07));
                return run(req, id, defs, checks, Map.of(Dimension.USER, deferredR07 == null ? "" : deferredR07), false,
                        new Labels(rawSubjects));
            }
            if (deferredR07 != null && !id.hasDevice()) {
                return ipOnlyR07(req, id, defs, deferredR07);
            }
            return Decision.allow();
        } catch (RuntimeException e) {
            LOG.warn("Post-auth detection failed, allowing request", e);
            return Decision.allow();
        }
    }

    private Map<RuleId, RuleDefinition> definitions() {
        Map<RuleId, RuleDefinition> m = new EnumMap<>(RuleId.class);
        for (RuleDefinition d : rules.all()) {
            m.put(d.id(), d);
        }
        return m;
    }

    private void add(List<SubjectCheck> out, CheckPlanner planner, ClientIdentity id, Dimension d, Stage cap,
            List<CheckSpec> specs) {
        Optional<String> key = id.subjectKey(d);
        if (key.isEmpty() || excluded.contains(hashOf(d, key.get()))) {
            return;
        }
        out.add(planner.subject(d, key.get(), cap, specs));
    }

    private String r07Reason(ClientIdentity id, String path, RuleDefinition r07) {
        try {
            return anomalyRule.check(id, path, r07).orElse(null);
        } catch (RuntimeException e) {
            CheckPlanner.logOnce(RuleId.R07, "headerExemptPaths", e);
            return null;
        }
    }

    private static String hashOf(Dimension d, String key) {
        return key.substring(d.prefix().length());
    }

    private Decision run(RequestInfo req, ClientIdentity id, Map<RuleId, RuleDefinition> defs,
            List<SubjectCheck> checks, Map<Dimension, String> r07Reasons, boolean preAuth, Labels labels) {
        if (checks.isEmpty()) {
            return Decision.allow();
        }
        MergedResult merged = evaluator.evaluate(clock.millis(), checks, policy);
        if (merged.failed()) {
            return Decision.allow();
        }
        Map<String, SubjectCheck> byKey = new HashMap<>();
        checks.forEach(c -> byKey.put(c.subjectKey(), c));
        List<Decision> decisions = new ArrayList<>();
        boolean onlyDeviceRejects = true;
        for (SubjectResult r : merged.subjects()) {
            SubjectCheck sc = byKey.get(r.subjectKey());
            if (sc == null) {
                continue;
            }
            Decision d = DecisionPolicy.decide(r, defs, policy);
            decisions.add(d);
            if (d.rejects() && (sc.dimension() != Dimension.DEVICE || d.code() != ResponseCode.RATE_LIMITED)) {
                onlyDeviceRejects = false;
            }
            String reason = r07Reasons.getOrDefault(sc.dimension(), "");
            publishEvents(req, id, sc.dimension(), r, d, reason.isEmpty() ? null : reason, labels);
            recordBlock(sc.dimension(), r, labels);
        }
        Decision strictest = DecisionPolicy.strictest(decisions);
        // R35: a rejection caused only by a DEVICE throttle is parked by the web layer until USER is counted too.
        return preAuth && strictest.rejects() && onlyDeviceRejects ? strictest.asDeferrable() : strictest;
    }

    /**
     * Counts the final decision of one request (R33). The web layer calls this exactly once per evaluated request:
     * at the pre-auth filter when it rejects, otherwise at the post-auth interceptor with the stricter of both phases.
     */
    public void recordFinalDecision(Decision d) {
        try {
            metrics.decision(d.action());
        } catch (RuntimeException e) {
            LOG.debug("decision metric failed", e);
        }
    }

    private void countViolation(Violation v) {
        try {
            metrics.violation(v.rule(), v.enforce());
        } catch (RuntimeException e) {
            LOG.debug("violation metric failed", e);
        }
    }

    private void publishEvents(RequestInfo req, ClientIdentity id, Dimension dim, SubjectResult r, Decision d,
            String r07Reason, Labels labels) {
        String hash = hashOf(dim, r.subjectKey());
        for (Violation v : r.violations()) {
            // one event per rule window even with two write nodes: see VerdictMerger
            if (!v.recorded()) {
                continue;
            }
            countViolation(v);
            Action action = v.enforce() ? d.action() : Action.MONITOR_ONLY;
            Action would = v.enforce() ? null : Action.fromStage(r.shadowStage());
            String detail = v.rule() == RuleId.R07 ? r07Reason : null;
            emit(new DetectionEvent(UUID.randomUUID().toString(), clock.instant(), serverId, dim, hash,
                    id.clientIp(), id.deviceHash(), id.clientHeaders(), id.userAgent(),
                    req.method(), req.path(), v.rule(), v.enforce() ? RuleMode.ENFORCE : RuleMode.MONITOR,
                    v.observed(), v.threshold(), r.prevStage(), r.stage(), action, would, req.traceId(), detail),
                    labels.of(dim));
        }
    }

    /**
     * R36: records a SYSTEM block only when the script created one in this request on at least one node (merged
     * {@code createdStage}, TEMP or LONG). A block that was only found on a node (e.g. a MANUAL or LONG block on node
     * A while node B counts a fresh violation) is never recorded again: its merged stage would otherwise produce a fake
     * SYSTEM row with a fresh expiry that survives an operator release.
     */
    private void recordBlock(Dimension dim, SubjectResult r, Labels labels) {
        Stage created = r.createdStage();
        if (created != Stage.TEMP_BLOCK && created != Stage.LONG_BLOCK) {
            return;
        }
        RuleId cause = r.violations().stream().filter(v -> v.first() && v.enforce()).map(Violation::rule)
                .findFirst().orElse(null);
        String hash = hashOf(dim, r.subjectKey());
        long ttlMs = (created == Stage.TEMP_BLOCK ? policy.tempBlockSeconds() : policy.longBlockSeconds()) * 1000L;
        try {
            blockRecorder.recordSystemBlock(dim, hash, created, cause, ttlMs);
        } catch (RuntimeException e) {
            LOG.warn("Failed to record system block", e);
        }
        try {
            alert.blockStarted(dim, hash, created, cause, labels.of(dim));
        } catch (RuntimeException e) {
            LOG.warn("Failed to raise block alert", e);
        }
    }

    private Decision ipOnlyR07(RequestInfo req, ClientIdentity id, Map<RuleId, RuleDefinition> defs, String reason) {
        RuleDefinition r07 = defs.get(RuleId.R07);
        if (r07 == null || !r07.enabled() || id.clientIp() == null || excluded.contains(id.clientIp())) {
            return Decision.allow();
        }
        boolean enforce = r07.enforce(forceMonitor);
        if (shouldEmitR07(id.clientIp() + "|" + reason, r07.windowSeconds())) {
            try {
                metrics.violation(RuleId.R07, enforce);
            } catch (RuntimeException e) {
                LOG.debug("violation metric failed", e);
            }
            emitIpOnlyR07(req, id, reason, enforce);
        }
        return enforce ? new Decision(Action.REJECT, ResponseCode.BLOCKED, 0) : Decision.allow();
    }

    /** At most one evidence event per (ip, reason) per window; the map is bounded and drops new keys when full. */
    private boolean shouldEmitR07(String key, long windowSeconds) {
        long now = clock.millis();
        if (r07Seen.size() >= R07_SEEN_MAX && !r07Seen.containsKey(key)) {
            r07Seen.values().removeIf(expiry -> expiry <= now);
            if (r07Seen.size() >= R07_SEEN_MAX) {
                return false;
            }
        }
        boolean[] emit = {false};
        r07Seen.compute(key, (k, expiry) -> {
            if (expiry == null || expiry <= now) {
                emit[0] = true;
                return now + windowSeconds * 1000L;
            }
            return expiry;
        });
        return emit[0];
    }

    private void emitIpOnlyR07(RequestInfo req, ClientIdentity id, String reason, boolean enforce) {
        emit(new DetectionEvent(UUID.randomUUID().toString(), clock.instant(), serverId, Dimension.IP,
                id.clientIp(), id.clientIp(), id.deviceHash(), id.clientHeaders(),
                id.userAgent(), req.method(), req.path(), RuleId.R07,
                enforce ? RuleMode.ENFORCE : RuleMode.MONITOR, null, null, Stage.NORMAL, Stage.NORMAL,
                enforce ? Action.REJECT : Action.MONITOR_ONLY, enforce ? null : Action.REJECT, req.traceId(),
                reason), null);
    }

    private void emit(DetectionEvent e, String label) {
        try {
            sink.publish(e);
        } catch (RuntimeException ex) {
            LOG.warn("Failed to publish detection event", ex);
        }
        try {
            alert.detected(e, label);
        } catch (RuntimeException ex) {
            LOG.warn("Failed to raise detected alert: {}", ex.toString());
        }
    }

    /**
     * Alert labels of one request: the {@link SubjectLabeler} is asked at most once per dimension and only when an
     * alert needs the label. USER and DEVICE only; an unknown or blank raw value, a missing labeler or a labeler
     * failure gives {@code null}. A failure is logged by exception class only (its message may hold the raw value).
     */
    private final class Labels {
        private final Function<Dimension, String> raw;
        private final Map<Dimension, String> done = new EnumMap<>(Dimension.class);

        Labels(Function<Dimension, String> raw) {
            this.raw = raw == null ? NO_RAW : raw;
        }

        String of(Dimension d) {
            if (labeler == null || d == Dimension.IP) {
                return null;
            }
            if (!done.containsKey(d)) {
                done.put(d, compute(d));
            }
            return done.get(d);
        }

        private String compute(Dimension d) {
            try {
                String value = raw.apply(d);
                if (value == null || value.isBlank()) {
                    return null;
                }
                String label = SafeText.of(labeler.label(d, value), LABEL_MAX_BYTES);
                return label == null || label.isBlank() ? null : label;
            } catch (OutOfMemoryError e) {
                throw e;
            } catch (Throwable e) {
                // Errors too (AssertionError, ExceptionInInitializerError ...): the host's code must not change the
                // decision, and its message may carry the raw value, which the web layer would log in full.
                long suppressed = labelFailures.tryAcquire("subject-labeler");
                if (suppressed >= 0) {
                    LOG.warn("SubjectLabeler failed ({}), alert sent without a label{}", e.getClass().getName(),
                            LogThrottle.suffix(suppressed));
                }
                return null;
            }
        }
    }
}
