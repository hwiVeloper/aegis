package kr.co.hectofinancial.common.detection.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.engine.Decision;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.identity.DefaultClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatcher;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/** aegis.web.user-check=manual: the controller verifies the caller itself and then calls AegisUserCheck. */
class AegisUserCheckTest {

    static final AtomicInteger HITS = new AtomicInteger();
    static AegisUserCheck check;

    /** Stands for a service controller that verifies its token in the handler (e.g. a base-class preHandler). */
    @RestController
    static class Ctl {
        @GetMapping("/api/acct")
        ResponseEntity<String> acct(@RequestHeader(name = "X-Test-Ci", required = false) String ci) {
            HITS.incrementAndGet();
            AegisResult r = check.check(ci);
            if (r.rejected()) {
                // the service answers in its own format
                return ResponseEntity.status(r.httpStatus()).body("svc:" + r.code() + ":" + r.retryAfterSeconds());
            }
            return ResponseEntity.ok("ok");
        }

        @GetMapping("/api/twice")
        String twice(@RequestHeader("X-Test-Ci") String ci) {
            AegisResult first = check.check(ci);
            AegisResult second = check.check(ci);
            return first.code() + "|" + second.code() + "|" + (first == second);
        }

        @GetMapping("/api/public")
        String open() {
            HITS.incrementAndGet();
            return "public";
        }

        @GetMapping("/actuator/info")
        String info(@RequestHeader("X-Test-Ci") String ci) {
            return String.valueOf(check.check(ci).rejected());
        }
    }

    static final ArgumentMatcher<ClientIdentity> WITH_USER = ClientIdentity::hasUser;
    static final ArgumentMatcher<ClientIdentity> NO_USER = id -> !id.hasUser();

    DetectionEngine engine;
    DetectionProperties props;
    DefaultClientIdentityResolver resolver;
    SubjectHasher hasher;
    DetectionActivation activation;

    @BeforeEach
    void setUp() {
        HITS.set(0);
        engine = mock(DetectionEngine.class);
        props = new DetectionProperties();
        props.setHmacSecret("secret");
        props.getIdentity().setEncryptedCiAttribute("ci.attr");
        hasher = new SubjectHasher("secret");
        resolver = new DefaultClientIdentityResolver(hasher, new ClientIpResolver(List.of()), props.getIdentity());
        activation = new DetectionActivation();
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(Decision.allow());
        when(engine.evaluatePostAuth(any(), any(), any(), any())).thenReturn(Decision.allow());
        check = new AegisUserCheck(engine, resolver, hasher, activation, true);
    }

    MockMvc mvc(boolean manual) {
        DetectionResponseWriter writer = new DetectionResponseWriter();
        PreAuthDetectionFilter filter = new PreAuthDetectionFilter(engine, resolver, new RequestPathMatcher(),
                props.getExclusions(), writer, null, true, activation);
        PostAuthDetectionInterceptor interceptor = new PostAuthDetectionInterceptor(engine, resolver, writer,
                activation, manual);
        return MockMvcBuilders.standaloneSetup(new Ctl()).addInterceptors(interceptor).addFilters(filter).build();
    }

    @Test
    void manual_interceptorDecidesNoUser_evenWhenTheCiAttributeIsSet() throws Exception {
        mvc(true).perform(get("/api/public").requestAttr("ci.attr", "ENC-CI")).andExpect(status().isOk());
        verify(engine).evaluatePostAuth(any(), argThat(NO_USER), isNull(), any());
        verify(engine, never()).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
        // the controller never called check: the filter counts the request once
        verify(engine, times(1)).recordFinalDecision(any());
    }

    @Test
    void manual_checkEvaluatesTheCustomer_andTheServiceAnswersInItsOwnFormat() throws Exception {
        when(engine.evaluatePostAuth(any(), argThat(WITH_USER), any(), any()))
                .thenReturn(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600));
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI"))
                .andExpect(status().isTooManyRequests())
                .andExpect(content().string("svc:TEMPORARILY_BLOCKED:600"));
        verify(engine).evaluatePostAuth(any(),
                argThat(id -> hasher.hash("ENC-CI").equals(id.userHash())), isNull(), any());
        verify(engine, times(1)).recordFinalDecision(
                argThat(d -> d.code() == ResponseCode.TEMPORARILY_BLOCKED));
    }

    @Test
    @SuppressWarnings("unchecked")
    void manual_checkPassesTheGivenValueAsUserRaw_andTheDeviceHeaderAsDeviceRaw() throws Exception {
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "CUST-42").header("X-Device-Id", "dev-raw-7")
                        .requestAttr("ci.attr", "OTHER-ATTR-VALUE"))
                .andExpect(status().isOk());
        org.mockito.ArgumentCaptor<java.util.function.Function<kr.co.hectofinancial.common.detection.core.Dimension,
                String>> raw = org.mockito.ArgumentCaptor.forClass(java.util.function.Function.class);
        verify(engine).evaluatePostAuth(any(), argThat(WITH_USER), any(), raw.capture());
        assertThat(raw.getValue().apply(kr.co.hectofinancial.common.detection.core.Dimension.USER))
                .isEqualTo("CUST-42");
        assertThat(raw.getValue().apply(kr.co.hectofinancial.common.detection.core.Dimension.DEVICE))
                .isEqualTo("dev-raw-7");
        assertThat(raw.getValue().apply(kr.co.hectofinancial.common.detection.core.Dimension.IP)).isNull();
    }

    @Test
    @SuppressWarnings("unchecked")
    void preAuthFilter_passesTheDeviceHeaderAsDeviceRaw() throws Exception {
        mvc(true).perform(get("/api/public").header("X-Device-Id", "dev-raw-8")).andExpect(status().isOk());
        org.mockito.ArgumentCaptor<java.util.function.Function<kr.co.hectofinancial.common.detection.core.Dimension,
                String>> raw = org.mockito.ArgumentCaptor.forClass(java.util.function.Function.class);
        verify(engine).evaluatePreAuth(any(), any(), any(), raw.capture());
        assertThat(raw.getValue().apply(kr.co.hectofinancial.common.detection.core.Dimension.DEVICE))
                .isEqualTo("dev-raw-8");
    }

    @Test
    void manual_checkAllows() throws Exception {
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI"))
                .andExpect(status().isOk()).andExpect(content().string("ok"));
        verify(engine, times(1)).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
        verify(engine, times(1)).recordFinalDecision(any());
    }

    @Test
    void manual_secondCallReturnsTheFirstResultWithoutEvaluatingAgain() throws Exception {
        when(engine.evaluatePostAuth(any(), argThat(WITH_USER), any(), any()))
                .thenReturn(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 30));
        mvc(true).perform(get("/api/twice").header("X-Test-Ci", "ENC-CI"))
                .andExpect(content().string("RATE_LIMITED|RATE_LIMITED|true"));
        verify(engine, times(1)).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
        verify(engine, times(1)).recordFinalDecision(any());
    }

    @Test
    void manual_blankCi_doesNothing() throws Exception {
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "  ")).andExpect(content().string("ok"));
        mvc(true).perform(get("/api/acct")).andExpect(content().string("ok"));
        verify(engine, never()).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
    }

    @Test
    void manual_excludedPath_isAllowedWithoutEvaluation() throws Exception {
        mvc(true).perform(get("/actuator/info").header("X-Test-Ci", "ENC-CI")).andExpect(content().string("false"));
        verify(engine, never()).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
    }

    @Test
    void manual_inactive_isAllowedWithoutEvaluation() throws Exception {
        activation.deactivate("tables missing");
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI")).andExpect(content().string("ok"));
        verify(engine, never()).evaluatePostAuth(any(), any(), any(), any());
    }

    /** A parked DEVICE throttle (R35) is enforced by the interceptor before the controller runs, as in 1.0.0. */
    @Test
    void manual_parkedDeviceThrottle_isEnforcedBeforeTheController() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any()))
                .thenReturn(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 5, true));
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI"))
                .andExpect(status().isTooManyRequests()).andExpect(jsonPath("$.code").value("RATE_LIMITED"));
        assertThat(HITS.get()).isZero();
        verify(engine, never()).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
        verify(engine, times(1)).recordFinalDecision(any());
    }

    /** Without a device header the interceptor still records R07 by IP; the check counts it on the customer too. */
    @Test
    void manual_deferredR07_goesToTheInterceptorAndTheCheck() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenAnswer(inv -> {
            java.util.function.Consumer<String> sink = inv.getArgument(2);
            sink.accept("BAD_UA:curl");
            return Decision.allow();
        });
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI")).andExpect(status().isOk());
        verify(engine).evaluatePostAuth(any(), argThat(NO_USER), eq("BAD_UA:curl"), any());
        verify(engine).evaluatePostAuth(any(), argThat(WITH_USER), eq("BAD_UA:curl"), any());
    }

    @Test
    void manual_engineFailure_failsOpen() throws Exception {
        when(engine.evaluatePostAuth(any(), argThat(WITH_USER), any(), any())).thenThrow(new IllegalStateException("ENC-CI"));
        mvc(true).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI")).andExpect(content().string("ok"));
        verify(engine, times(1)).recordFinalDecision(any());
    }

    @Test
    void interceptorMode_checkDoesNothing_andTheInterceptorStillDecides() throws Exception {
        check = new AegisUserCheck(engine, resolver, hasher, activation, false);
        mvc(false).perform(get("/api/acct").header("X-Test-Ci", "ENC-CI").requestAttr("ci.attr", "ENC-CI"))
                .andExpect(content().string("ok"));
        verify(engine, times(1)).evaluatePostAuth(any(), argThat(WITH_USER), any(), any());
        verify(engine, times(1)).recordFinalDecision(any());
    }

    @Test
    void outsideARequest_orDisabled_allows() {
        assertThat(check.check("ENC-CI")).isEqualTo(AegisResult.allowed());
        assertThat(AegisUserCheck.disabled().check("ENC-CI").rejected()).isFalse();
        assertThat(AegisUserCheck.disabled().check(new MockHttpServletRequest(), "ENC-CI").rejected()).isFalse();
    }

    @Test
    void result_mapsStatusCodeMessageAndRetryAfter() {
        AegisResult blocked = AegisResult.of(new Decision(Action.LONG_BLOCK, ResponseCode.BLOCKED, 0));
        assertThat(blocked.rejected()).isTrue();
        assertThat(blocked.httpStatus()).isEqualTo(403);
        assertThat(blocked.code()).isEqualTo("BLOCKED");
        assertThat(blocked.message()).isEqualTo(DetectionResponseWriter.BLOCKED_MSG);
        assertThat(AegisResult.of(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 7)).retryAfterSeconds())
                .isEqualTo(7);
        assertThat(AegisResult.of(Decision.allow())).isEqualTo(AegisResult.allowed());
        assertThat(AegisResult.allowed().httpStatus()).isEqualTo(200);
    }
}
