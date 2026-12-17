package kr.co.hectofinancial.common.detection.web;

import kr.co.hectofinancial.common.detection.engine.Decision;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.RequestInfo;
import kr.co.hectofinancial.common.detection.identity.ClientIdentityResolver;
import kr.co.hectofinancial.common.detection.engine.DecisionPolicy;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Phase 2: user checks once authentication has populated the request. Fail-open on any detection error. While aegis
 * is inactive ({@link DetectionActivation}) every request passes untouched.
 *
 * <p>With {@code aegis.web.user-check=manual} the interceptor makes no USER decision: it enforces what pre-auth parked
 * (a DEVICE-only throttle, R35) and the IP-only R07 of a request without a device header, and leaves the customer to
 * {@link AegisUserCheck#check(String)} called by the controller. When that proceeds, the combined decision is stored as
 * {@link PreAuthDetectionFilter#ATTR_PRE_DECISION} (already enforced, so it only proceeds) for the check or, if the
 * controller never calls it, for the filter to count once.
 */
public class PostAuthDetectionInterceptor implements HandlerInterceptor {

    private static final Logger LOG = LoggerFactory.getLogger(PostAuthDetectionInterceptor.class);

    private final DetectionEngine engine;
    private final ClientIdentityResolver resolver;
    private final DetectionResponseWriter writer;
    private final ThrottledLog failLog = new ThrottledLog(LOG);
    private final DetectionActivation activation;
    private final boolean manualUserCheck;

    public PostAuthDetectionInterceptor(DetectionEngine engine, ClientIdentityResolver resolver,
            DetectionResponseWriter writer, DetectionActivation activation) {
        this(engine, resolver, writer, activation, false);
    }

    /** @param manualUserCheck {@code aegis.web.user-check=manual}: no USER decision here (see the class comment) */
    public PostAuthDetectionInterceptor(DetectionEngine engine, ClientIdentityResolver resolver,
            DetectionResponseWriter writer, DetectionActivation activation, boolean manualUserCheck) {
        this.manualUserCheck = manualUserCheck;
        this.activation = activation;
        this.engine = engine;
        this.resolver = resolver;
        this.writer = writer;
    }

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws Exception {
        if (req.getDispatcherType() != DispatcherType.REQUEST || !activation.isActive()) {
            return true;
        }
        if (Boolean.TRUE.equals(req.getAttribute(PreAuthDetectionFilter.ATTR_SKIP))) {
            return true;
        }
        Object pre = req.getAttribute(PreAuthDetectionFilter.ATTR_PRE_DECISION);
        Decision decision;
        req.setAttribute(PreAuthDetectionFilter.ATTR_POST_AUTH_RAN, Boolean.TRUE);
        try {
            Object deferred = req.getAttribute(PreAuthDetectionFilter.ATTR_DEFERRED_R07);
            decision = engine.evaluatePostAuth(
                    new RequestInfo(req.getMethod(), PreAuthDetectionFilter.pathOf(req),
                            PreAuthDetectionFilter.traceIdOf(req)),
                    manualUserCheck ? resolver.resolvePreAuth(req) : resolver.resolve(req),
                    deferred instanceof String s ? s : null,
                    // manual: USER is decided by AegisUserCheck, so only DEVICE/IP alerts can come from here
                    d -> resolver.rawSubject(req, d));
        } catch (Throwable t) {
            failLog.error("Post-auth detection", t);
            // fail-open for the post-auth phase only; a parked pre-auth rejection (R35) is still enforced
            if (pre instanceof Decision d && d.rejects()) {
                writer.write(res, d);
                return false;
            }
            return true;
        }
        Decision finalDecision = finalOf(decision, pre);
        if (manualUserCheck && !finalDecision.rejects()) {
            // not final yet: AegisUserCheck adds the USER decision and counts; else the filter counts this one
            req.setAttribute(PreAuthDetectionFilter.ATTR_PRE_DECISION, finalDecision);
            return true;
        }
        recordFinal(finalDecision, req);
        if (finalDecision.rejects()) {
            writer.write(res, finalDecision);
            return false;
        }
        return true;
    }

    private Decision finalOf(Decision post, Object pre) {
        List<Decision> both = new ArrayList<>(2);
        both.add(post);
        if (pre instanceof Decision d) {
            both.add(d);
        }
        return DecisionPolicy.strictest(both);
    }

    private void recordFinal(Decision finalDecision, HttpServletRequest req) {
        req.setAttribute(PreAuthDetectionFilter.ATTR_COUNTED, Boolean.TRUE);
        try {
            engine.recordFinalDecision(finalDecision);
        } catch (Throwable t) {
            failLog.error("Decision metric", t);
        }
    }
}
