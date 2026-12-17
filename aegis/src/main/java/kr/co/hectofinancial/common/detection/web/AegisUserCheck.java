package kr.co.hectofinancial.common.detection.web;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.engine.Decision;
import kr.co.hectofinancial.common.detection.engine.DecisionPolicy;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.RequestInfo;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.ClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.LogThrottle;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Customer (USER) check called by the service inside the controller, for hosts that verify the caller in the handler
 * method rather than in a filter ({@code aegis.web.user-check=manual}). Call it right after the token is verified, as
 * the first thing the handler does:
 *
 * <pre>
 * AegisResult r = aegisUserCheck.check(custInfo.getCi());
 * if (r.rejected()) {
 *     throw new ServiceException(r.httpStatus(), r.code());
 * }
 * </pre>
 *
 * <ul>
 *   <li>Counts once per request: a second call returns the first result without evaluating again.</li>
 *   <li>Does nothing (allowed) when the CI is null or blank, when the request is excluded (admin API, excluded path or
 *       IP), while aegis is inactive, outside a request thread, and with {@code user-check=interceptor} (the
 *       interceptor already decided).</li>
 *   <li>Fail-open: on any detection error the USER check is skipped; a pre-auth rejection parked for the request
 *       (DEVICE throttle) is still returned. The log names the exception class only.</li>
 *   <li>Writes no response: the service refuses in its own format with {@link AegisResult}.</li>
 * </ul>
 *
 * <p>컨트롤러 안에서 토큰을 검증한 직후 첫 줄에서 부른다. 요청당 한 번만 센다. CI 가 없거나 제외 대상·비활성이면 아무것도 하지 않는다.
 * 오류 시 고객 판정만 건너뛴다(fail-open). 응답은 쓰지 않으니 결과로 서비스가 직접 거절한다.
 */
public class AegisUserCheck {

    /** The {@link AegisResult} of the request, once {@link #check} has evaluated it. */
    public static final String ATTR_RESULT = "aegis.userCheckResult";

    private static final Logger LOG = LoggerFactory.getLogger(AegisUserCheck.class);

    private final DetectionEngine engine;
    private final ClientIdentityResolver resolver;
    private final SubjectHasher hasher;
    private final DetectionActivation activation;
    private final boolean manual;
    private final LogThrottle logs = new LogThrottle(Clock.systemUTC());

    public AegisUserCheck(DetectionEngine engine, ClientIdentityResolver resolver, SubjectHasher hasher,
            DetectionActivation activation, boolean manual) {
        this.engine = engine;
        this.resolver = resolver;
        this.hasher = hasher;
        this.activation = activation;
        this.manual = manual;
    }

    /** A check that always allows: aegis is disabled or has no detection engine (no Redis). */
    public static AegisUserCheck disabled() {
        return new AegisUserCheck(null, null, null, null, false);
    }

    /** Checks the customer of the current request (found with {@link RequestContextHolder}). */
    public AegisResult check(String encryptedCi) {
        if (engine == null) {
            return AegisResult.allowed();
        }
        RequestAttributes attrs = RequestContextHolder.getRequestAttributes();
        if (!(attrs instanceof ServletRequestAttributes sra)) {
            warn("no-request", "AegisUserCheck.check called outside a servlet request thread; customer check skipped");
            return AegisResult.allowed();
        }
        return check(sra.getRequest(), encryptedCi);
    }

    /** Checks the customer of {@code req}; for code that has the request at hand. */
    public AegisResult check(HttpServletRequest req, String encryptedCi) {
        if (engine == null || req == null) {
            return AegisResult.allowed();
        }
        if (!manual) {
            info("interceptor-mode",
                    "AegisUserCheck.check does nothing with aegis.web.user-check=interceptor (the interceptor decides)");
            return AegisResult.allowed();
        }
        if (req.getDispatcherType() != DispatcherType.REQUEST || !activation.isActive()
                || Boolean.TRUE.equals(req.getAttribute(PreAuthDetectionFilter.ATTR_SKIP))
                || encryptedCi == null || encryptedCi.isBlank()) {
            return AegisResult.allowed();
        }
        if (req.getAttribute(ATTR_RESULT) instanceof AegisResult earlier) {
            return earlier;
        }
        Object pre = req.getAttribute(PreAuthDetectionFilter.ATTR_PRE_DECISION);
        Decision post;
        try {
            ClientIdentity base = resolver.resolvePreAuth(req);
            ClientIdentity id = new ClientIdentity(base.clientIp(), hasher.hash(encryptedCi), base.deviceHash(),
                    base.clientHeaders(), base.missingHeaders(), base.userAgent());
            Object deferred = req.getAttribute(PreAuthDetectionFilter.ATTR_DEFERRED_R07);
            post = engine.evaluatePostAuth(new RequestInfo(req.getMethod(), PreAuthDetectionFilter.pathOf(req),
                    PreAuthDetectionFilter.traceIdOf(req)), id, deferred instanceof String s ? s : null,
                    d -> d == Dimension.USER ? encryptedCi : resolver.rawSubject(req, d));
        } catch (Throwable t) {
            // class name only: a host or driver message may carry the CI
            warn("failed", "AegisUserCheck failed (" + t.getClass().getName() + "), customer check skipped");
            post = Decision.allow();
        }
        List<Decision> both = new ArrayList<>(2);
        both.add(post);
        if (pre instanceof Decision d) {
            both.add(d);
        }
        Decision finalDecision = DecisionPolicy.strictest(both);
        count(req, finalDecision);
        AegisResult result = AegisResult.of(finalDecision);
        req.setAttribute(ATTR_RESULT, result);
        return result;
    }

    private void count(HttpServletRequest req, Decision d) {
        if (req.getAttribute(PreAuthDetectionFilter.ATTR_COUNTED) != null) {
            return;
        }
        req.setAttribute(PreAuthDetectionFilter.ATTR_COUNTED, Boolean.TRUE);
        try {
            engine.recordFinalDecision(d);
        } catch (Throwable t) {
            warn("metric", "Decision metric failed (" + t.getClass().getName() + ")");
        }
    }

    private void warn(String key, String msg) {
        long suppressed = logs.tryAcquire(key);
        if (suppressed >= 0) {
            LOG.warn("{}{}", msg, LogThrottle.suffix(suppressed));
        }
    }

    private void info(String key, String msg) {
        long suppressed = logs.tryAcquire(key);
        if (suppressed >= 0) {
            LOG.info("{}{}", msg, LogThrottle.suffix(suppressed));
        }
    }
}
