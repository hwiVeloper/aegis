package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleParams;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Builds the per-rule {@link CheckSpec}s for a request. Package-private helper of {@link DetectionEngine}. */
final class CheckPlanner {

    private static final Logger LOG = LoggerFactory.getLogger(CheckPlanner.class);
    private static final Set<String> LOGGED = ConcurrentHashMap.newKeySet();

    private final Map<RuleId, RuleDefinition> rules;
    private final RequestPathMatcher matcher;
    private final boolean forceMonitor;

    CheckPlanner(Map<RuleId, RuleDefinition> rules, RequestPathMatcher matcher, boolean forceMonitor) {
        this.rules = rules;
        this.matcher = matcher;
        this.forceMonitor = forceMonitor;
    }

    List<CheckSpec> ipChecks() {
        List<CheckSpec> out = new ArrayList<>();
        rate(out, RuleId.R03);
        return out;
    }

    List<CheckSpec> deviceChecks(String path, String r07Reason) {
        List<CheckSpec> out = new ArrayList<>();
        rate(out, RuleId.R01);
        rate(out, RuleId.R02);
        enumeration(out, path);
        interval(out);
        flag(out, r07Reason);
        return out;
    }

    List<CheckSpec> userChecks(String path, String r07Reason) {
        List<CheckSpec> out = new ArrayList<>();
        rate(out, RuleId.R01);
        rate(out, RuleId.R02);
        RuleDefinition r04 = active(RuleId.R04);
        if (r04 != null && r04.params() != null && matches(RuleId.R04, r04.params().pathPatterns(), path)) {
            out.add(new CheckSpec(RuleId.R04, CheckType.RATE, r04.enforce(forceMonitor), r04.threshold(),
                    r04.windowSeconds(), null, null, null, null, null));
        }
        enumeration(out, path);
        interval(out);
        flag(out, r07Reason);
        return out;
    }

    SubjectCheck subject(Dimension d, String key, Stage cap, List<CheckSpec> checks) {
        return new SubjectCheck(key, d, cap, checks);
    }

    private RuleDefinition active(RuleId id) {
        RuleDefinition def = rules.get(id);
        return def != null && def.enabled() ? def : null;
    }

    private void rate(List<CheckSpec> out, RuleId id) {
        RuleDefinition def = active(id);
        if (def != null) {
            out.add(new CheckSpec(id, CheckType.RATE, def.enforce(forceMonitor), def.threshold(),
                    def.windowSeconds(), null, null, null, null, null));
        }
    }

    private void enumeration(List<CheckSpec> out, String path) {
        RuleDefinition def = active(RuleId.R05);
        if (def == null || def.params() == null) {
            return;
        }
        RuleParams p = def.params();
        Optional<String> value = extract(p, path);
        value.ifPresent(v -> out.add(new CheckSpec(RuleId.R05, CheckType.ENUM, def.enforce(forceMonitor),
                def.threshold(), def.windowSeconds(), v, p.seqThreshold(), null, null, null)));
    }

    private void interval(List<CheckSpec> out) {
        RuleDefinition def = active(RuleId.R06);
        if (def == null || def.params() == null) {
            return;
        }
        RuleParams p = def.params();
        out.add(new CheckSpec(RuleId.R06, CheckType.INTERVAL, def.enforce(forceMonitor), def.threshold(),
                def.windowSeconds(), null, null, p.samples(), p.cvThreshold(), p.maxMeanMs()));
    }

    private void flag(List<CheckSpec> out, String reason) {
        RuleDefinition def = active(RuleId.R07);
        if (reason != null && def != null) {
            out.add(new CheckSpec(RuleId.R07, CheckType.FLAG, def.enforce(forceMonitor), def.threshold(),
                    def.windowSeconds(), null, null, null, null, null));
        }
    }

    private boolean matches(RuleId id, List<String> patterns, String path) {
        try {
            return matcher.matches(patterns, path);
        } catch (RuntimeException e) {
            logOnce(id, patterns, e);
            return false;
        }
    }

    private Optional<String> extract(RuleParams p, String path) {
        try {
            return matcher.extract(p.pathPatterns(), path, p.idVariable());
        } catch (RuntimeException e) {
            logOnce(RuleId.R05, p.pathPatterns(), e);
            return Optional.empty();
        }
    }

    /** A malformed pattern skips only its rule; it is logged once per rule and pattern set, without a stack trace. */
    static void logOnce(RuleId id, Object patterns, RuntimeException e) {
        if (LOGGED.size() < 1000 && LOGGED.add(id + "|" + patterns)) {
            LOG.warn("Rule {} skipped: invalid path pattern {} ({})", id, patterns, e.getMessage());
        }
    }
}
