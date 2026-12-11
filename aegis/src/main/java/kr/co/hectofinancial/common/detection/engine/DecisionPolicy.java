package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/** Maps one subject's evaluation result to a response decision. */
public final class DecisionPolicy {

    private DecisionPolicy() {
    }

    public static Decision decide(SubjectResult r, Map<RuleId, RuleDefinition> rules, EscalationPolicy p) {
        Stage blocked = r.blockedStage();
        if (blocked != null && blocked.isBlock()) {
            long retry = (r.blockTtlMs() + 999) / 1000;
            return blocked == Stage.TEMP_BLOCK
                    ? new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, retry)
                    : new Decision(Action.fromStage(blocked), ResponseCode.BLOCKED, retry);
        }
        boolean anyEnforce = false;
        boolean freshBlock = false;
        long maxWindow = 0;
        for (Violation v : r.violations()) {
            if (!v.enforce()) {
                continue;
            }
            anyEnforce = true;
            if (v.first()) {
                freshBlock = true;
            }
            RuleDefinition def = rules.get(v.rule());
            if (def != null) {
                maxWindow = Math.max(maxWindow, def.windowSeconds());
            }
        }
        if (!anyEnforce) {
            return Decision.allow();
        }
        Stage stage = r.stage();
        if (freshBlock && stage.isBlock()) {
            return switch (stage) {
                case TEMP_BLOCK -> new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED,
                        p.tempBlockSeconds());
                case LONG_BLOCK -> new Decision(Action.LONG_BLOCK, ResponseCode.BLOCKED, p.longBlockSeconds());
                default -> new Decision(Action.fromStage(stage), ResponseCode.BLOCKED, 0);
            };
        }
        if (stage.level() >= Stage.THROTTLE.level()) {
            return new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, maxWindow);
        }
        if (stage == Stage.WARN) {
            return new Decision(Action.WARN, null, 0);
        }
        return Decision.allow();
    }

    /**
     * The strictest decision: by response-code severity first (BLOCKED &gt; TEMPORARILY_BLOCKED &gt; RATE_LIMITED &gt;
     * proceed), then the longest Retry-After, then the action. A 24h R04 throttle therefore never outranks a TEMP
     * block (M1).
     */
    public static Decision strictest(List<Decision> ds) {
        return ds.stream().max(Comparator
                .comparingInt((Decision d) -> severity(d.code()))
                .thenComparingLong(Decision::retryAfterSeconds)
                .thenComparing(d -> d.action().ordinal()))
                .orElse(Decision.allow());
    }

    private static int severity(ResponseCode code) {
        if (code == null) {
            return 0;
        }
        return switch (code) {
            case BLOCKED -> 4;
            case TEMPORARILY_BLOCKED -> 3;
            case RATE_LIMITED -> 2;
            default -> 1;
        };
    }
}
