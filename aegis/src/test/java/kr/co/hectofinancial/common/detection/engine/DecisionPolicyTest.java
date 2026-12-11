package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleParams;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DecisionPolicyTest {
    private static final EscalationPolicy P = new EscalationPolicy(2, 4, 3600, 600, 3, 86400, 86400);
    private static final Map<RuleId, RuleDefinition> RULES = new EnumMap<>(RuleId.class);

    static {
        RuleParams none = new RuleParams(null, null, null, null, null, null, null, null);
        RULES.put(RuleId.R01, new RuleDefinition(RuleId.R01, true, RuleMode.ENFORCE, 10, 1, none));
        RULES.put(RuleId.R02, new RuleDefinition(RuleId.R02, true, RuleMode.ENFORCE, 300, 60, none));
    }

    private static Violation v(RuleId r, boolean enforce, boolean first) {
        return new Violation(r, enforce, first, 11, 10);
    }

    private static SubjectResult res(Stage blocked, long ttl, Stage stage, Violation... vs) {
        return new SubjectResult("U:x", blocked, ttl, Stage.NORMAL, stage, stage, List.of(vs));
    }

    @Test void tempBlocked_429WithTtl() {
        Decision d = DecisionPolicy.decide(res(Stage.TEMP_BLOCK, 1500, Stage.NORMAL), RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 2));
    }

    @Test void longBlocked_403() {
        Decision d = DecisionPolicy.decide(res(Stage.LONG_BLOCK, 5000, Stage.NORMAL), RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.LONG_BLOCK, ResponseCode.BLOCKED, 5));
    }

    @Test void manualBlocked_403() {
        Decision d = DecisionPolicy.decide(res(Stage.MANUAL_BLOCK, 1000, Stage.NORMAL), RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.MANUAL_BLOCK, ResponseCode.BLOCKED, 1));
    }

    @Test void throttleStage_enforceViolation_429() {
        Decision d = DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.THROTTLE,
                v(RuleId.R02, true, false)), RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 60));
    }

    @Test void warnStage_allows() {
        Decision d = DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.WARN, v(RuleId.R01, true, true)), RULES, P);
        assertThat(d.rejects()).isFalse();
        assertThat(d.action()).isEqualTo(Action.WARN);
    }

    @Test void monitorViolationOnly_allows() {
        Decision d = DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.THROTTLE, v(RuleId.R01, false, true)),
                RULES, P);
        assertThat(d).isEqualTo(Decision.allow());
    }

    @Test void staleTempStage_nonFirstViolation_throttlesNotBlocks() {
        Decision d = DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.TEMP_BLOCK, v(RuleId.R01, true, false)),
                RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 1));
    }

    @Test void staleTempStage_noViolation_allows() {
        assertThat(DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.TEMP_BLOCK), RULES, P))
                .isEqualTo(Decision.allow());
    }

    @Test void freshTempFromFirstViolation_blocks() {
        Decision d = DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.TEMP_BLOCK, v(RuleId.R01, true, true)),
                RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600));
    }

    @Test void freshLongFromFirstViolation_blocks() {
        Decision d = DecisionPolicy.decide(res(Stage.NORMAL, 0, Stage.LONG_BLOCK, v(RuleId.R01, true, true)),
                RULES, P);
        assertThat(d).isEqualTo(new Decision(Action.LONG_BLOCK, ResponseCode.BLOCKED, 86400));
    }

    @Test void strictest_prefers403() {
        Decision t = new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600);
        Decision l = new Decision(Action.LONG_BLOCK, ResponseCode.BLOCKED, 5);
        assertThat(DecisionPolicy.strictest(List.of(Decision.allow(), t, l))).isEqualTo(l);
        assertThat(DecisionPolicy.strictest(List.of(Decision.allow(), t))).isEqualTo(t);
        assertThat(DecisionPolicy.strictest(List.of())).isEqualTo(Decision.allow());
    }

    /** M1: code severity first (403 > 429 temp block > 429 rate limit), then the longest Retry-After. */
    @Test void strictest_tempBlockBeatsRateLimitWithLongerRetry() {
        Decision temp = new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600);
        Decision r04 = new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 86400);
        assertThat(DecisionPolicy.strictest(List.of(r04, temp))).isEqualTo(temp);
        assertThat(DecisionPolicy.strictest(List.of(temp, r04))).isEqualTo(temp);
    }

    @Test void strictest_sameCode_longestRetryAfterWins() {
        Decision shortT = new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 1);
        Decision longT = new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 60);
        assertThat(DecisionPolicy.strictest(List.of(longT, shortT))).isEqualTo(longT);
        assertThat(DecisionPolicy.strictest(List.of(shortT, longT))).isEqualTo(longT);
        Decision manual = new Decision(Action.MANUAL_BLOCK, ResponseCode.BLOCKED, 3);
        Decision reject = new Decision(Action.REJECT, ResponseCode.BLOCKED, 0);
        assertThat(DecisionPolicy.strictest(List.of(reject, manual))).isEqualTo(manual);
    }
}
