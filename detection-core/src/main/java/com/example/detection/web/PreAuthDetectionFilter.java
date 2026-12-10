package com.example.detection.web;

import com.example.detection.config.DetectionProperties;
import com.example.detection.engine.Decision;
import com.example.detection.engine.DetectionEngine;
import com.example.detection.engine.RequestInfo;
import com.example.detection.identity.ClientIdentity;
import com.example.detection.identity.ClientIdentityResolver;
import com.example.detection.rule.RequestPathMatcher;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UrlPathHelper;

/** Phase 1: IP and device checks before authentication. Fail-open on any detection error. */
public class PreAuthDetectionFilter extends OncePerRequestFilter {

    public static final String ATTR_SKIP = "detection.skip";
    public static final String ATTR_DEFERRED_R07 = "detection.deferredR07";
    public static final String ATTR_TRACE_ID = "detection.traceId";
    /** The non-rejecting pre-auth {@link Decision}; the interceptor combines it with its own for the metric. */
    /** Set once the final decision of the request has been counted (R33). */
    public static final String ATTR_COUNTED = "detection.decisionCounted";
    public static final String ATTR_PRE_DECISION = "detection.preDecision";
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

    public PreAuthDetectionFilter(DetectionEngine engine, ClientIdentityResolver resolver,
            RequestPathMatcher matcher, DetectionProperties.Exclusions exclusions, DetectionResponseWriter writer) {
        this(engine, resolver, matcher, exclusions, writer, null);
    }

    public PreAuthDetectionFilter(DetectionEngine engine, ClientIdentityResolver resolver,
            RequestPathMatcher matcher, DetectionProperties.Exclusions exclusions, DetectionResponseWriter writer,
            String adminBasePath) {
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

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        Decision decision = Decision.allow();
        try {
            String path = pathOf(req);
            String traceId = traceIdOf(req);
            if (isAdminPath(path) || matcher.matches(exclusions.getPaths(), path)) {
                req.setAttribute(ATTR_SKIP, Boolean.TRUE);
            } else {
                ClientIdentity id = resolver.resolve(req);
                if (exclusions.getIps().contains(id.clientIp())) {
                    req.setAttribute(ATTR_SKIP, Boolean.TRUE);
                } else {
                    AtomicReference<String> deferred = new AtomicReference<>();
                    decision = engine.evaluatePreAuth(new RequestInfo(req.getMethod(), path, traceId), id,
                            deferred::set);
                    if (deferred.get() != null) {
                        req.setAttribute(ATTR_DEFERRED_R07, deferred.get());
                    }
                    if (decision.rejects() && !decision.deferrable()) {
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
        if (decision.rejects() && !decision.deferrable()) {
            writer.write(res, decision);
            return;
        }
        try {
            chain.doFilter(req, res);
        } finally {
            countIfInterceptorDidNot(req);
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
