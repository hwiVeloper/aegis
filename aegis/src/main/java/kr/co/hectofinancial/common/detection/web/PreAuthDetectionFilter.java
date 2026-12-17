package kr.co.hectofinancial.common.detection.web;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.engine.Decision;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.RequestInfo;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.ClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UrlPathHelper;

/**
 * Phase 1: IP and device checks before authentication. Fail-open on any detection error. While aegis is inactive
 * ({@link DetectionActivation}) every request passes untouched.
 */
public class PreAuthDetectionFilter extends OncePerRequestFilter {

    /** Set when the request is excluded (admin path, excluded path or IP); the interceptor then does nothing. */
    public static final String ATTR_SKIP = "aegis.skip";
    /** R07 reason found in pre-auth, carried to post-auth so the USER subject counts it too (or IP-only, R14). */
    public static final String ATTR_DEFERRED_R07 = "aegis.deferredR07";
    /** Validated {@code X-Request-Id} or a generated UUID (R16). */
    public static final String ATTR_TRACE_ID = "aegis.traceId";
    /** Set once the final decision of the request has been counted (R33). */
    public static final String ATTR_COUNTED = "aegis.decisionCounted";
    /**
     * The pre-auth {@link Decision} when the filter did not answer the request itself: a proceed decision, or a parked
     * DEVICE-only throttle (R35). The interceptor combines it with its own decision.
     */
    public static final String ATTR_PRE_DECISION = "aegis.preDecision";
    /** Set by the interceptor once it has run the post-auth evaluation, so the filter does not run it again. */
    public static final String ATTR_POST_AUTH_RAN = "aegis.postAuthRan";
    static final String TRACE_HEADER = "X-Request-Id";

    private static final Pattern TRACE_ID_FORMAT = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Logger LOG = LoggerFactory.getLogger(PreAuthDetectionFilter.class);
    private static final UrlPathHelper PATHS = new UrlPathHelper();

    private final DetectionEngine engine;
    private final ClientIdentityResolver resolver;
    private final RequestPathMatcher matcher;
    private final DetectionProperties.Exclusions exclusions;
    private final DetectionResponseWriter writer;
    private final ThrottledLog failLog = new ThrottledLog(LOG);
    /** Admin API base path without trailing slash, or null; its subtree is never evaluated (R30c). */
    private final String adminBasePath;
    /** R39: park a DEVICE-only throttle until post-auth (true) or reject it here, before host authentication. */
    private final boolean deferDeviceThrottle;
    private final DetectionActivation activation;
    private volatile ExcludedIps excludedIps = new ExcludedIps(List.of(), ip -> false);

    /** Canonical/CIDR matcher of {@code exclusions.ips} (M5), rebuilt only when the list changes. */
    private record ExcludedIps(List<String> source, Predicate<String> matcher) {
    }

    public PreAuthDetectionFilter(DetectionEngine engine, ClientIdentityResolver resolver,
            RequestPathMatcher matcher, DetectionProperties.Exclusions exclusions, DetectionResponseWriter writer,
            String adminBasePath, boolean deferDeviceThrottle, DetectionActivation activation) {
        this.activation = activation;
        this.deferDeviceThrottle = deferDeviceThrottle;
        this.adminBasePath = adminBasePath == null || adminBasePath.isBlank() ? null
                : (adminBasePath.endsWith("/") ? adminBasePath.substring(0, adminBasePath.length() - 1)
                        : adminBasePath);
        this.engine = engine;
        this.resolver = resolver;
        this.matcher = matcher;
        this.exclusions = exclusions;
        this.writer = writer;
    }

    /** Request path without context path and query string. */
    static String pathOf(HttpServletRequest req) {
        return PATHS.getPathWithinApplication(req);
    }

    static String traceIdOf(HttpServletRequest req) {
        Object t = req.getAttribute(ATTR_TRACE_ID);
        if (t instanceof String s) {
            return s;
        }
        String h = req.getHeader(TRACE_HEADER);
        String id = h != null && TRACE_ID_FORMAT.matcher(h).matches() ? h : UUID.randomUUID().toString();
        req.setAttribute(ATTR_TRACE_ID, id);
        return id;
    }

    private boolean isAdminPath(String path) {
        return adminBasePath != null && (path.equals(adminBasePath) || path.startsWith(adminBasePath + "/"));
    }

    private boolean isExcludedIp(String ip) {
        List<String> configured = exclusions.getIps();
        if (configured == null || configured.isEmpty() || ip == null) {
            return false;
        }
        ExcludedIps current = excludedIps;
        if (!current.source().equals(configured)) {
            List<String> snapshot = List.copyOf(configured);
            current = new ExcludedIps(snapshot, ClientIpResolver.matcher(snapshot));
            excludedIps = current;
        }
        return current.matcher().test(ip);
    }

    /** A rejection the filter answers itself; a DEVICE-only throttle is parked instead when deferral is on (R35/R39). */
    private boolean rejectsHere(Decision d) {
        return d.rejects() && !(d.deferrable() && deferDeviceThrottle);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (!activation.isActive()) {
            chain.doFilter(req, res);
            return;
        }
        Decision decision = Decision.allow();
        ClientIdentity evaluated = null;
        try {
            String path = pathOf(req);
            String traceId = traceIdOf(req);
            if (isAdminPath(path) || matcher.matches(exclusions.getPaths(), path)) {
                req.setAttribute(ATTR_SKIP, Boolean.TRUE);
            } else {
                ClientIdentity id = resolver.resolvePreAuth(req);
                if (isExcludedIp(id.clientIp())) {
                    req.setAttribute(ATTR_SKIP, Boolean.TRUE);
                } else {
                    evaluated = id;
                    AtomicReference<String> deferred = new AtomicReference<>();
                    decision = engine.evaluatePreAuth(new RequestInfo(req.getMethod(), path, traceId), id,
                            deferred::set, d -> resolver.rawSubject(req, d));
                    if (deferred.get() != null) {
                        req.setAttribute(ATTR_DEFERRED_R07, deferred.get());
                    }
                    if (rejectsHere(decision)) {
                        engine.recordFinalDecision(decision);
                    } else {
                        // includes a deferrable (DEVICE-only throttle) rejection: parked until post-auth (R35)
                        req.setAttribute(ATTR_PRE_DECISION, decision);
                    }
                }
            }
        } catch (Throwable t) {
            failLog.error("Pre-auth detection", t);
            decision = Decision.allow();
        }
        if (rejectsHere(decision)) {
            writer.write(res, decision);
            return;
        }
        try {
            chain.doFilter(req, res);
        } finally {
            recordDeferredR07IfInterceptorDidNot(req, evaluated);
            countIfInterceptorDidNot(req);
        }
    }

    /**
     * A request without a device header carries its R07 reason to the interceptor, which records it on IP. When the
     * interceptor never ran (the host's authentication answered 401/403 first, no handler matched) the reason would be
     * lost, so a header-less flood rejected by the host left no evidence; it is evaluated here instead. The response
     * is already written, so the decision only records the event.
     */
    private void recordDeferredR07IfInterceptorDidNot(HttpServletRequest req, ClientIdentity id) {
        try {
            if (id == null || req.getAttribute(ATTR_POST_AUTH_RAN) != null
                    || !(req.getAttribute(ATTR_DEFERRED_R07) instanceof String reason)) {
                return;
            }
            req.setAttribute(ATTR_POST_AUTH_RAN, Boolean.TRUE);
            engine.evaluatePostAuth(new RequestInfo(req.getMethod(), pathOf(req), traceIdOf(req)), id, reason,
                    d -> resolver.rawSubject(req, d));
        } catch (Throwable t) {
            failLog.error("Deferred R07", t);
        }
    }

    /**
     * The interceptor counts the final decision. When it never ran (the host's authentication answered 401 first, no
     * handler matched) or failed open, the pre-auth decision is the final one and is counted here, exactly once.
     */
    private void countIfInterceptorDidNot(HttpServletRequest req) {
        try {
            Object pre = req.getAttribute(ATTR_PRE_DECISION);
            if (pre instanceof Decision d && req.getAttribute(ATTR_COUNTED) == null) {
                req.setAttribute(ATTR_COUNTED, Boolean.TRUE);
                engine.recordFinalDecision(d);
            }
        } catch (Throwable t) {
            failLog.error("Decision metric", t);
        }
    }
}
