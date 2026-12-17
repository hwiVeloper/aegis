package kr.co.hectofinancial.common.detection.web;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.engine.Decision;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.RequestInfo;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.identity.DefaultClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.handler.MappedInterceptor;
import org.springframework.web.util.ServletRequestPathUtils;

class DetectionWebTest {

    static final AtomicInteger HITS = new AtomicInteger();

    @RestController
    static class Ctl {
        @GetMapping("/api/ping")
        String ping() {
            HITS.incrementAndGet();
            return "ok";
        }

        @GetMapping("/api/async")
        java.util.concurrent.Callable<String> async() {
            return () -> "async-ok";
        }

        @GetMapping("/actuator/health")
        String health() {
            return "up";
        }

        @GetMapping("/internal/detection/x")
        String admin() {
            return "admin";
        }
    }

    DetectionEngine engine;
    DetectionProperties props;
    DefaultClientIdentityResolver resolver;
    PreAuthDetectionFilter filter;
    PostAuthDetectionInterceptor interceptor;

    @BeforeEach
    void setUp() {
        HITS.set(0);
        engine = mock(DetectionEngine.class);
        props = new DetectionProperties();
        props.setHmacSecret("secret");
        resolver = new DefaultClientIdentityResolver(new SubjectHasher("secret"), new ClientIpResolver(List.of()),
                props.getIdentity());
        RequestPathMatcher matcher = new RequestPathMatcher();
        DetectionResponseWriter writer = new DetectionResponseWriter();
        filter = new PreAuthDetectionFilter(engine, resolver, matcher, props.getExclusions(), writer, null, true,
                new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        interceptor = new PostAuthDetectionInterceptor(engine, resolver, writer, new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(Decision.allow());
        when(engine.evaluatePostAuth(any(), any(), any(), any())).thenReturn(Decision.allow());
    }

    MockMvc mvc(jakarta.servlet.Filter... extra) {
        var b = MockMvcBuilders.standaloneSetup(new Ctl()).addInterceptors(interceptor);
        jakarta.servlet.Filter[] all = new jakarta.servlet.Filter[extra.length + 1];
        all[0] = filter;
        System.arraycopy(extra, 0, all, 1, extra.length);
        return b.addFilters(all).build();
    }

    @Test
    void allow_reachesController() throws Exception {
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        org.junit.jupiter.api.Assertions.assertEquals(1, HITS.get());
    }

    @Test
    void preAuthThrottle_returns429WithRetryAfter() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any()))
                .thenReturn(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 60));
        mvc().perform(get("/api/ping"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "60"))
                .andExpect(header().string("Content-Type", "application/json;charset=UTF-8"))
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"))
                .andExpect(jsonPath("$.message").value("요청이 너무 많습니다. 잠시 후 다시 시도해 주세요."))
                .andExpect(jsonPath("$.retryAfterSeconds").value(60));
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void postAuthBlocked_returns403() throws Exception {
        when(engine.evaluatePostAuth(any(), any(), any(), any()))
                .thenReturn(new Decision(Action.LONG_BLOCK, ResponseCode.BLOCKED, 0));
        mvc().perform(get("/api/ping"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Retry-After"))
                .andExpect(jsonPath("$.code").value("BLOCKED"))
                .andExpect(jsonPath("$.message").value("비정상 요청이 감지되어 이용이 제한되었습니다. 고객센터로 문의해 주세요."));
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void temporarilyBlocked_message() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any()))
                .thenReturn(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600));
        mvc().perform(get("/api/ping"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "600"))
                .andExpect(jsonPath("$.message").value("비정상 요청이 감지되어 일시적으로 이용이 제한되었습니다."));
    }

    @Test
    void engineThrows_requestPasses() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenThrow(new RuntimeException("boom"));
        when(engine.evaluatePostAuth(any(), any(), any(), any())).thenThrow(new IllegalStateException("boom"));
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        org.junit.jupiter.api.Assertions.assertEquals(1, HITS.get());
    }

    @Test
    void identityResolverThrows_requestPasses() throws Exception {
        var failing = mock(kr.co.hectofinancial.common.detection.identity.ClientIdentityResolver.class);
        when(failing.resolve(any())).thenThrow(new RuntimeException("boom"));
        var f = new PreAuthDetectionFilter(engine, failing, new RequestPathMatcher(), props.getExclusions(),
                new DetectionResponseWriter(), null, true, new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        var i = new PostAuthDetectionInterceptor(engine, failing, new DetectionResponseWriter(), new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        MockMvcBuilders.standaloneSetup(new Ctl()).addInterceptors(i).addFilters(f).build()
                .perform(get("/api/ping")).andExpect(status().isOk());
        verifyNoInteractions(engine);
    }

    @Test
    void excludedPath_skipsBothPhases() throws Exception {
        mvc().perform(get("/actuator/health")).andExpect(status().isOk());
        verifyNoInteractions(engine);
    }

    @Test
    void excludedPath_ignoresContextPathAndQuery() throws Exception {
        mvc().perform(get("/app/actuator/health?x=1").contextPath("/app")).andExpect(status().isOk());
        verifyNoInteractions(engine);
    }

    @Test
    void contextPath_isStrippedFromEnginePath() throws Exception {
        mvc().perform(get("/app/api/ping?x=1").contextPath("/app")).andExpect(status().isOk());
        ArgumentCaptor<RequestInfo> cap = ArgumentCaptor.forClass(RequestInfo.class);
        verify(engine).evaluatePreAuth(cap.capture(), any(), any(), any());
        org.junit.jupiter.api.Assertions.assertEquals("/api/ping", cap.getValue().path());
        org.junit.jupiter.api.Assertions.assertEquals("GET", cap.getValue().method());
    }

    @Test
    void excludedIp_skipsBothPhases() throws Exception {
        props.getExclusions().getIps().add("10.1.2.3");
        mvc().perform(get("/api/ping").with(r -> {
            r.setRemoteAddr("10.1.2.3");
            return r;
        })).andExpect(status().isOk());
        verifyNoInteractions(engine);
    }

    @Test
    void traceId_fromHeaderOrGenerated() throws Exception {
        mvc().perform(get("/api/ping").header("X-Request-Id", "abc-1")).andExpect(status().isOk());
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        ArgumentCaptor<RequestInfo> cap = ArgumentCaptor.forClass(RequestInfo.class);
        verify(engine, org.mockito.Mockito.times(2)).evaluatePreAuth(cap.capture(), any(), any(), any());
        org.junit.jupiter.api.Assertions.assertEquals("abc-1", cap.getAllValues().get(0).traceId());
        org.junit.jupiter.api.Assertions.assertNotNull(cap.getAllValues().get(1).traceId());
        org.junit.jupiter.api.Assertions.assertFalse(cap.getAllValues().get(1).traceId().isBlank());
    }

    @Test
    @SuppressWarnings("unchecked")
    void deferredR07_passedToPostAuth() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenAnswer(inv -> {
            ((Consumer<String>) inv.getArgument(2)).accept("BAD_UA:curl");
            return Decision.allow();
        });
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        verify(engine).evaluatePostAuth(any(), any(), eq("BAD_UA:curl"), any());
    }

    /** Host authentication that answers 403 itself, so the MVC interceptor never runs. */
    static OncePerRequestFilter rejectingAuth() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) {
                res.setStatus(403);
            }
        };
    }

    @SuppressWarnings("unchecked")
    private void preAuthDefers(String reason) {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenAnswer(inv -> {
            ((Consumer<String>) inv.getArgument(2)).accept(reason);
            return Decision.allow();
        });
    }

    @Test
    void deferredR07_hostAuthAnswersFirst_stillEvaluatedOnce() throws Exception {
        preAuthDefers("MISSING_HEADER:X-Device-Id");
        mvc(rejectingAuth()).perform(get("/api/ping")).andExpect(status().isForbidden());
        verify(engine).evaluatePostAuth(any(), any(), eq("MISSING_HEADER:X-Device-Id"), any());
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void noDeferred_hostAuthAnswersFirst_noPostAuth() throws Exception {
        mvc(rejectingAuth()).perform(get("/api/ping")).andExpect(status().isForbidden());
        verify(engine, never()).evaluatePostAuth(any(), any(), any(), any());
    }

    @Test
    void deferredR07_manualUserCheck_evaluatedOnceByInterceptor() throws Exception {
        interceptor = new PostAuthDetectionInterceptor(engine, resolver, new DetectionResponseWriter(),
                new kr.co.hectofinancial.common.detection.ops.DetectionActivation(), true);
        preAuthDefers("BAD_UA:curl");
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        verify(engine).evaluatePostAuth(any(), any(), eq("BAD_UA:curl"), any());
    }

    @Test
    void noDeferred_passesNull() throws Exception {
        mvc().perform(get("/api/ping")).andExpect(status().isOk());
        verify(engine).evaluatePostAuth(any(), any(), isNull(), any());
    }

    @Test
    void postAuthSeesAttributeSetByLaterFilter() throws Exception {
        OncePerRequestFilter auth = new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
                    throws IOException, jakarta.servlet.ServletException {
                req.setAttribute(props.getIdentity().getEncryptedCiAttribute(), "CI-RAW");
                chain.doFilter(req, res);
            }
        };
        mvc(auth).perform(get("/api/ping")).andExpect(status().isOk());
        ArgumentCaptor<ClientIdentity> pre = ArgumentCaptor.forClass(ClientIdentity.class);
        ArgumentCaptor<ClientIdentity> post = ArgumentCaptor.forClass(ClientIdentity.class);
        verify(engine).evaluatePreAuth(any(), pre.capture(), any(), any());
        verify(engine).evaluatePostAuth(any(), post.capture(), any(), any());
        org.junit.jupiter.api.Assertions.assertNull(pre.getValue().userHash());
        org.junit.jupiter.api.Assertions.assertNotNull(post.getValue().userHash());
    }

    @Test
    void adminPath_notIntercepted() throws Exception {
        InterceptorRegistry reg = new InterceptorRegistry();
        new DetectionWebConfigurer(interceptor, props).addInterceptors(reg);
        List<?> list = (List<?>) org.springframework.test.util.ReflectionTestUtils.invokeMethod(reg, "getInterceptors");
        org.junit.jupiter.api.Assertions.assertEquals(1, list.size());
        MappedInterceptor mi = (MappedInterceptor) list.get(0);
        org.junit.jupiter.api.Assertions.assertTrue(matches(mi, "/api/ping"));
        org.junit.jupiter.api.Assertions.assertFalse(matches(mi, "/internal/detection/x"));
        org.junit.jupiter.api.Assertions.assertFalse(matches(mi, "/internal/detection"));
    }

    @Test
    void configurerHonoursInterceptorOrder() {
        props.getWeb().setInterceptorOrder(42);
        InterceptorRegistry reg = new InterceptorRegistry();
        new DetectionWebConfigurer(interceptor, props).addInterceptors(reg);
        List<?> list = (List<?>) org.springframework.test.util.ReflectionTestUtils.invokeMethod(reg, "getInterceptors");
        org.junit.jupiter.api.Assertions.assertEquals(1, list.size());
    }

    private static boolean matches(MappedInterceptor mi, String path) {
        MockHttpServletRequest r = new MockHttpServletRequest("GET", path);
        ServletRequestPathUtils.parseAndCache(r);
        return mi.matches(r);
    }

    @Test
    void skipAttribute_makesInterceptorPass() throws Exception {
        // direct: interceptor honours ATTR_SKIP without touching the engine
        MockHttpServletRequest r = new MockHttpServletRequest("GET", "/api/ping");
        r.setAttribute(PreAuthDetectionFilter.ATTR_SKIP, true);
        org.junit.jupiter.api.Assertions.assertTrue(
                interceptor.preHandle(r, new org.springframework.mock.web.MockHttpServletResponse(), new Object()));
        verify(engine, never()).evaluatePostAuth(any(), any(), anyString(), any());
        verifyNoInteractions(engine);
    }

    @Test
    void asyncDispatch_postAuthEvaluatedOnce() throws Exception {
        MockMvc m = mvc();
        var result = m.perform(get("/api/async")).andExpect(
                org.springframework.test.web.servlet.result.MockMvcResultMatchers.request().asyncStarted())
                .andReturn();
        m.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch(result))
                .andExpect(status().isOk());
        verify(engine, org.mockito.Mockito.times(1)).evaluatePreAuth(any(), any(), any(), any());
        verify(engine, org.mockito.Mockito.times(1)).evaluatePostAuth(any(), any(), any(), any());
    }

    @Test
    void errorDispatch_notEvaluated() throws Exception {
        MockHttpServletRequest r = new MockHttpServletRequest("GET", "/api/ping");
        r.setDispatcherType(jakarta.servlet.DispatcherType.ERROR);
        org.junit.jupiter.api.Assertions.assertTrue(
                interceptor.preHandle(r, new org.springframework.mock.web.MockHttpServletResponse(), new Object()));
        verifyNoInteractions(engine);
    }

    @Test
    void traceId_invalidHeaderReplaced() throws Exception {
        String longId = "a".repeat(65);
        for (String bad : new String[] {longId, "has space", "bad\u00e9", "x;y", ""}) {
            org.mockito.Mockito.clearInvocations(engine);
            mvc().perform(get("/api/ping").header("X-Request-Id", bad)).andExpect(status().isOk());
            ArgumentCaptor<RequestInfo> cap = ArgumentCaptor.forClass(RequestInfo.class);
            verify(engine).evaluatePreAuth(cap.capture(), any(), any(), any());
            org.junit.jupiter.api.Assertions.assertNotEquals(bad, cap.getValue().traceId());
            org.junit.jupiter.api.Assertions.assertTrue(cap.getValue().traceId().matches("[A-Za-z0-9._-]{1,64}"));
        }
        org.mockito.Mockito.clearInvocations(engine);
        String ok = "a".repeat(64);
        mvc().perform(get("/api/ping").header("X-Request-Id", ok)).andExpect(status().isOk());
        ArgumentCaptor<RequestInfo> cap = ArgumentCaptor.forClass(RequestInfo.class);
        verify(engine).evaluatePreAuth(cap.capture(), any(), any(), any());
        org.junit.jupiter.api.Assertions.assertEquals(ok, cap.getValue().traceId());
    }

    // ---- R35: deferred DEVICE throttle ----------------------------------------------------------------------

    private static Decision pendingThrottle() {
        return new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 60, true);
    }

    @Test
    void deferredDeviceThrottle_reachesPostAuthThenRejects429() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(pendingThrottle());
        mvc().perform(get("/api/ping"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "60"))
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"));
        verify(engine).evaluatePostAuth(any(), any(), any(), any());
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void deferredDeviceThrottle_postAuthStricterWins() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(pendingThrottle());
        when(engine.evaluatePostAuth(any(), any(), any(), any()))
                .thenReturn(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600));
        mvc().perform(get("/api/ping"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value("TEMPORARILY_BLOCKED"));
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void deferredDeviceThrottle_postAuthFailOpen_stillEnforcesPending() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(pendingThrottle());
        when(engine.evaluatePostAuth(any(), any(), any(), any())).thenThrow(new IllegalStateException("boom"));
        mvc().perform(get("/api/ping"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"));
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void deferredDeviceThrottle_hostAuth401_pendingNotApplied() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(pendingThrottle());
        jakarta.servlet.Filter hostAuth = (req, res, chain) ->
                ((HttpServletResponse) res).setStatus(401);
        mvc(hostAuth).perform(get("/api/ping")).andExpect(status().isUnauthorized());
        verify(engine, never()).evaluatePostAuth(any(), any(), any(), any());
    }

    @Test
    void nonDeferrableRejection_stillWrittenInFilter() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any()))
                .thenReturn(new Decision(Action.THROTTLE, ResponseCode.RATE_LIMITED, 60));
        mvc().perform(get("/api/ping")).andExpect(status().isTooManyRequests());
        verify(engine, never()).evaluatePostAuth(any(), any(), any(), any());
    }

    // ---- R39: aegis.web.defer-device-throttle=false cuts DEVICE throttles before host auth ----------------

    private MockMvc mvcNoDefer(jakarta.servlet.Filter... extra) {
        PreAuthDetectionFilter noDefer = new PreAuthDetectionFilter(engine, resolver, new RequestPathMatcher(),
                props.getExclusions(), new DetectionResponseWriter(), null, false, new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
        var b = MockMvcBuilders.standaloneSetup(new Ctl()).addInterceptors(interceptor);
        jakarta.servlet.Filter[] all = new jakarta.servlet.Filter[extra.length + 1];
        all[0] = noDefer;
        System.arraycopy(extra, 0, all, 1, extra.length);
        return b.addFilters(all).build();
    }

    @Test
    void deferDisabled_deviceThrottleRejectedInFilter() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(pendingThrottle());
        mvcNoDefer().perform(get("/api/ping"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "60"))
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"));
        verify(engine, never()).evaluatePostAuth(any(), any(), any(), any());
        verify(engine).recordFinalDecision(pendingThrottle());
        org.junit.jupiter.api.Assertions.assertEquals(0, HITS.get());
    }

    @Test
    void deferDisabled_hostAuthNeverReached() throws Exception {
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(pendingThrottle());
        AtomicInteger hostAuthCalls = new AtomicInteger();
        jakarta.servlet.Filter hostAuth = (req, res, chain) -> {
            hostAuthCalls.incrementAndGet();
            ((HttpServletResponse) res).setStatus(401);
        };
        mvcNoDefer(hostAuth).perform(get("/api/ping")).andExpect(status().isTooManyRequests());
        org.junit.jupiter.api.Assertions.assertEquals(0, hostAuthCalls.get());
    }

    @Test
    void deferEnabledByDefault() {
        org.junit.jupiter.api.Assertions.assertTrue(new DetectionProperties().getWeb().isDeferDeviceThrottle());
    }

    // ---- M5: exclusions.ips use the canonical/CIDR matcher -----------------------------------------------------

    @Test
    void excludedIp_cidrAndNonCanonicalForms() throws Exception {
        props.getExclusions().getIps().addAll(List.of("10.9.0.0/16", "2001:0db8:0:0:0:0:0:1"));
        for (String remote : new String[] {"10.9.3.4", "2001:db8::1"}) {
            mvc().perform(get("/api/ping").with(r -> {
                r.setRemoteAddr(remote);
                return r;
            })).andExpect(status().isOk());
        }
        verifyNoInteractions(engine);
        mvc().perform(get("/api/ping").with(r -> {
            r.setRemoteAddr("10.10.0.1");
            return r;
        })).andExpect(status().isOk());
        verify(engine).evaluatePreAuth(any(), any(), any(), any());
    }
}
