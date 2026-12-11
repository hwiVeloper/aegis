package kr.co.hectofinancial.common.detection.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DualNodeEvaluator;
import kr.co.hectofinancial.common.detection.engine.EscalationPolicy;
import kr.co.hectofinancial.common.detection.engine.MergedResult;
import kr.co.hectofinancial.common.detection.engine.SubjectCheck;
import kr.co.hectofinancial.common.detection.engine.SubjectResult;
import kr.co.hectofinancial.common.detection.engine.Violation;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.ClientIdentityResolver;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import kr.co.hectofinancial.common.detection.rule.ClientAnomalyRule;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** R33: detection.decisions counts once per request (the final decision), through the real engine + web wiring. */
class DetectionDecisionMetricsTest {

    @RestController
    static class Ctl {
        @GetMapping("/api/ping")
        String ping() {
            return "ok";
        }
    }

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final DualNodeEvaluator evaluator = mock(DualNodeEvaluator.class);
    private boolean authenticated;

    private static SubjectResult clean(String key) {
        return new SubjectResult(key, Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL, List.of());
    }

    private void evaluatorAnswers(Function<String, SubjectResult> perSubject) {
        when(evaluator.evaluate(anyLong(), anyList(), any())).thenAnswer(inv -> {
            List<SubjectCheck> checks = inv.getArgument(1);
            return new MergedResult(checks.stream().map(c -> perSubject.apply(c.subjectKey())).toList(), 2);
        });
    }

    private MockMvc mvc() {
        return mvc(null, null);
    }

    /** @param hostFilter a host-style filter placed after the detection filter (e.g. authentication) */
    private MockMvc mvc(jakarta.servlet.Filter hostFilter, ClientIdentityResolver interceptorResolver) {
        RuleProvider rules = new RuleProvider() {
            @Override
            public RuleDefinition get(RuleId id) {
                return null;
            }

            @Override
            public List<RuleDefinition> all() {
                return List.of();
            }
        };
        RequestPathMatcher matcher = new RequestPathMatcher();
        DetectionEngine engine = new DetectionEngine(rules, matcher, new ClientAnomalyRule(matcher), evaluator,
                new EscalationPolicy(2, 4, 3600, 600, 3, 86400, 86400), e -> { }, mock(BlockRecorder.class),
                mock(DetectionAlertNotifier.class), Clock.systemUTC(), "srv", false, Set.of(),
                new DetectionMetrics(registry));
        ClientIdentityResolver resolver = req -> new ClientIdentity("9.9.9.9", authenticated ? "u1" : null, "dev1",
                java.util.Map.of(), java.util.List.of(), "UA");
        DetectionResponseWriter writer = new DetectionResponseWriter();
        DetectionProperties props = new DetectionProperties();
        var builder = MockMvcBuilders.standaloneSetup(new Ctl())
                .addInterceptors(new PostAuthDetectionInterceptor(engine,
                        interceptorResolver != null ? interceptorResolver : resolver, writer, new kr.co.hectofinancial.common.detection.ops.DetectionActivation()));
        PreAuthDetectionFilter detection =
                new PreAuthDetectionFilter(engine, resolver, matcher, props.getExclusions(), writer, null, true,
                        new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        return hostFilter == null ? builder.addFilters(detection).build()
                : builder.addFilters(detection, hostFilter).build();
    }

    private double decisions(String action) {
        var c = registry.find("detection.decisions").tag("action", action).counter();
        return c == null ? 0 : c.count();
    }

    @BeforeEach
    void reset() {
        authenticated = false;
    }

    @Test
    void authenticatedAllowedRequest_countsAllowOnce() throws Exception {
        authenticated = true;
        evaluatorAnswers(DetectionDecisionMetricsTest::clean);
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        assertThat(decisions("ALLOW")).isEqualTo(1);
    }

    @Test
    void anonymousAllowedRequest_countsAllowOnce() throws Exception {
        evaluatorAnswers(DetectionDecisionMetricsTest::clean);
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        assertThat(decisions("ALLOW")).isEqualTo(1);
    }

    @Test
    void postAuthReject_countsRejectOnlyNotAllow() throws Exception {
        authenticated = true;
        evaluatorAnswers(key -> key.startsWith("U:")
                ? new SubjectResult(key, Stage.MANUAL_BLOCK, 3000, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL, List.of())
                : clean(key));
        mvc().perform(get("/api/ping")).andExpect(status().isForbidden());
        assertThat(decisions("ALLOW")).isZero();
        assertThat(registry.find("detection.decisions").counters().stream().mapToDouble(c -> c.count()).sum())
                .isEqualTo(1);
    }

    @Test
    void anonymousPreAuthReject_countsOnce() throws Exception {
        evaluatorAnswers(key -> key.startsWith("I:")
                ? new SubjectResult(key, Stage.TEMP_BLOCK, 5000, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL, List.of())
                : clean(key));
        mvc().perform(get("/api/ping")).andExpect(status().isTooManyRequests());
        assertThat(decisions("TEMP_BLOCK")).isEqualTo(1);
        assertThat(decisions("ALLOW")).isZero();
        assertThat(registry.find("detection.decisions").counters().stream().mapToDouble(c -> c.count()).sum())
                .isEqualTo(1);
    }

    @Test
    void preAuthWarnThenPostAuthAllow_countsTheStricterOnce() throws Exception {
        authenticated = true;
        evaluatorAnswers(key -> key.startsWith("D:")
                ? new SubjectResult(key, Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.WARN,
                        List.of(new Violation(RuleId.R01, true, true, 11, 10)))
                : clean(key));
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        assertThat(decisions("WARN")).isEqualTo(1);
        assertThat(decisions("ALLOW")).isZero();
        assertThat(registry.get("detection.violations").tag("rule", "R01").tag("enforce", "true").counter().count())
                .isEqualTo(1);
    }

    @Test
    void hostAuthRejectsAfterDetectionFilter_preDecisionIsStillCountedOnce() throws Exception {
        evaluatorAnswers(DetectionDecisionMetricsTest::clean);
        jakarta.servlet.Filter hostAuth = (req, res, chain) ->
                ((jakarta.servlet.http.HttpServletResponse) res).setStatus(401);
        mvc(hostAuth, null).perform(get("/api/ping")).andExpect(status().isUnauthorized());
        assertThat(decisions("ALLOW")).isEqualTo(1);
    }

    @Test
    void interceptorFailingOpen_preDecisionCountedOnce() throws Exception {
        authenticated = true;
        evaluatorAnswers(DetectionDecisionMetricsTest::clean);
        ClientIdentityResolver failing = req -> {
            throw new IllegalStateException("boom");
        };
        mvc(null, failing).perform(get("/api/ping")).andExpect(status().isOk());
        assertThat(decisions("ALLOW")).isEqualTo(1);
    }

    @Test
    void unmappedUrl_stillCounted() throws Exception {
        evaluatorAnswers(DetectionDecisionMetricsTest::clean);
        mvc().perform(get("/nothing/here")).andExpect(status().isNotFound());
        assertThat(decisions("ALLOW")).isEqualTo(1);
    }

    @Test
    void deferredDeviceThrottle_countedOnceAsThrottle() throws Exception {
        authenticated = true;
        evaluatorAnswers(key -> key.startsWith("D:")
                ? new SubjectResult(key, Stage.NORMAL, 0, Stage.WARN, Stage.THROTTLE, Stage.THROTTLE,
                        List.of(new Violation(RuleId.R01, true, true, 11, 10)))
                : clean(key));
        mvc().perform(get("/api/ping")).andExpect(status().isTooManyRequests());
        assertThat(decisions("THROTTLE")).isEqualTo(1);
        assertThat(decisions("ALLOW")).isZero();
        assertThat(registry.find("detection.decisions").counters().stream().mapToDouble(c -> c.count()).sum())
                .isEqualTo(1);
    }

    @Test
    void deferredDeviceThrottle_hostAuth401_countedOnce() throws Exception {
        evaluatorAnswers(key -> key.startsWith("D:")
                ? new SubjectResult(key, Stage.NORMAL, 0, Stage.WARN, Stage.THROTTLE, Stage.THROTTLE,
                        List.of(new Violation(RuleId.R01, true, true, 11, 10)))
                : clean(key));
        jakarta.servlet.Filter hostAuth = (req, res, chain) ->
                ((jakarta.servlet.http.HttpServletResponse) res).setStatus(401);
        mvc(hostAuth, null).perform(get("/api/ping")).andExpect(status().isUnauthorized());
        assertThat(registry.find("detection.decisions").counters().stream().mapToDouble(c -> c.count()).sum())
                .isEqualTo(1);
    }
}
