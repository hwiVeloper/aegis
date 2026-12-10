package com.example.detection.web;

import com.example.detection.engine.Decision;
import com.example.detection.engine.DetectionEngine;
import com.example.detection.engine.RequestInfo;
import com.example.detection.identity.ClientIdentityResolver;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.servlet.HandlerInterceptor;

/** Phase 2: user checks once authentication has populated the request. Fail-open on any detection error. */
public class PostAuthDetectionInterceptor implements HandlerInterceptor {

    private static final Logger LOG = LoggerFactory.getLogger(PostAuthDetectionInterceptor.class);

    private final DetectionEngine engine;
    private final ClientIdentityResolver resolver;
    private final DetectionResponseWriter writer;
    private final ThrottledLog failLog = new ThrottledLog(LOG);

    public PostAuthDetectionInterceptor(DetectionEngine engine, ClientIdentityResolver resolver,
            DetectionResponseWriter writer) {
        this.engine = engine;
        this.resolver = resolver;
        this.writer = writer;
    }

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws Exception {
        if (req.getDispatcherType() != DispatcherType.REQUEST) {
            return true;
        }
        if (Boolean.TRUE.equals(req.getAttribute(PreAuthDetectionFilter.ATTR_SKIP))) {
            return true;
        }
        Decision decision;
        try {
            Object deferred = req.getAttribute(PreAuthDetectionFilter.ATTR_DEFERRED_R07);
            decision = engine.evaluatePostAuth(
                    new RequestInfo(req.getMethod(), PreAuthDetectionFilter.pathOf(req),
                            PreAuthDetectionFilter.traceIdOf(req)),
                    resolver.resolve(req), deferred instanceof String s ? s : null);
        } catch (Throwable t) {
            failLog.error("Post-auth detection", t);
            return true;
        }
        if (decision.rejects()) {
            writer.write(res, decision);
            return false;
        }
        return true;
    }
}
