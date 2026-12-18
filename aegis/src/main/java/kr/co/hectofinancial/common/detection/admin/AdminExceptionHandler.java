package kr.co.hectofinancial.common.detection.admin;

import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.TypeMismatchException;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.BindException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.util.UrlPathHelper;

/**
 * Error mapping of the admin controller only (R30g). Bodies are {@code {"code","message"}}; the 500 body never carries
 * an exception message. Failures that happen before the controller method runs (argument binding, body parsing) are
 * audited here, so every outcome ends up in the audit trail exactly once.
 */
@Order(Ordered.HIGHEST_PRECEDENCE)
@RestControllerAdvice(assignableTypes = DetectionAdminController.class)
public class AdminExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(AdminExceptionHandler.class);
    private static final UrlPathHelper PATHS = new UrlPathHelper();

    /** HTTP status, public code, client message, audit RESULT (max 16 chars). */
    record Outcome(HttpStatusCode status, String code, String message, String result) {
    }

    private final AdminAuditRepository audit;
    private final String basePath;

    public AdminExceptionHandler(AdminAuditRepository audit, String basePath) {
        this.audit = audit;
        this.basePath = AdminAccessFilter.normalize(basePath);
    }

    static Outcome classify(Throwable e) {
        if (e instanceof AdminException a) {
            return new Outcome(a.status(), a.code(), a.getMessage(), switch (a.status()) {
                case NOT_FOUND -> "NOT_FOUND";
                case SERVICE_UNAVAILABLE -> "UNAVAILABLE";
                default -> "DENIED";
            });
        }
        if (e instanceof HttpMessageNotReadableException) {
            return invalid("request body is missing or malformed"); // never echo parser text
        }
        if (e instanceof TypeMismatchException tm) {
            return invalid("invalid value for parameter '" + safeName(tm.getPropertyName()) + "'");
        }
        if (e instanceof IllegalArgumentException || e instanceof BindException
                || isConstraintViolation(e) || e instanceof HandlerMethodValidationException
                || e instanceof ServletRequestBindingException) {
            return invalid(e instanceof IllegalArgumentException ? String.valueOf(e.getMessage())
                    : "request validation failed");
        }
        if (e instanceof IllegalStateException) {
            return new Outcome(HttpStatus.CONFLICT, "CONFLICT", String.valueOf(e.getMessage()), "CONFLICT");
        }
        if (e instanceof ErrorResponse er && er.getStatusCode().is4xxClientError()) {
            HttpStatusCode s = er.getStatusCode();
            return new Outcome(s, s.value() == 404 ? "NOT_FOUND" : s.value() == 400 ? "INVALID_REQUEST" : "REJECTED",
                    HttpStatus.valueOf(s.value()).getReasonPhrase(), s.value() == 404 ? "NOT_FOUND" : "INVALID");
        }
        return new Outcome(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "internal error", "ERROR");
    }

    /**
     * Bean Validation is optional on the host (R40): matched by class name so this handler loads without
     * jakarta.validation on the classpath.
     */
    private static boolean isConstraintViolation(Throwable e) {
        for (Class<?> c = e.getClass(); c != null; c = c.getSuperclass()) {
            if (c.getName().equals("jakarta.validation.ConstraintViolationException")) {
                return true;
            }
        }
        return false;
    }

    private static Outcome invalid(String message) {
        return new Outcome(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", message, "INVALID");
    }

    private static String safeName(String n) {
        return n == null ? "?" : n.replaceAll("[^A-Za-z0-9_.\\[\\]]", "_");
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> handle(Exception e, HttpServletRequest req) {
        Outcome o = classify(e);
        if (o.status().is5xxServerError() && o.status().value() == 500) {
            LOG.error("Admin API request failed unexpectedly: {} {}", req.getMethod(), safePath(req), e);
        }
        auditIfMissing(req, o);
        Map<String, String> body = new LinkedHashMap<>();
        body.put("code", o.code());
        body.put("message", o.message());
        return ResponseEntity.status(o.status()).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private void auditIfMissing(HttpServletRequest req, Outcome o) {
        if (Boolean.TRUE.equals(req.getAttribute(DetectionAdminController.ATTR_AUDITED))) {
            return;
        }
        req.setAttribute(DetectionAdminController.ATTR_AUDITED, Boolean.TRUE);
        Object op = req.getAttribute(AdminAccessFilter.ATTR_OPERATOR);
        Object ip = req.getAttribute(AdminAccessFilter.ATTR_CLIENT_IP);
        String path = safePath(req);
        if (!(op instanceof String operator)) {
            audit.recordDenied(null, path, "NO_ADMIN_CONTEXT", ip instanceof String s ? s : req.getRemoteAddr());
            return;
        }
        String rel = path.length() >= basePath.length() ? path.substring(basePath.length()) : path;
        // only parameter names: the values may hold identifiers that must not reach the audit table
        String summary = "params=" + String.join(",", req.getParameterMap().keySet());
        audit.record(operator, actionTypeOf(req.getMethod(), rel), rel, summary, o.result(),
                ip instanceof String s ? s : req.getRemoteAddr());
    }

    static String actionTypeOf(String method, String rel) {
        boolean get = "GET".equals(method);
        boolean post = "POST".equals(method);
        if (get && rel.equals("/events")) {
            return "EVENT_SEARCH";
        }
        if (get && rel.equals("/blocks")) {
            return "BLOCK_SEARCH";
        }
        if (post && rel.equals("/blocks")) {
            return "MANUAL_BLOCK";
        }
        if (post && rel.startsWith("/blocks/") && rel.endsWith("/release")) {
            return "RELEASE";
        }
        if (get && rel.equals("/rules")) {
            return "RULE_LIST";
        }
        if (("PUT".equals(method) || post) && rel.startsWith("/rules/")) {
            return "RULE_UPDATE";
        }
        if (post && rel.equals("/evidence/reimport")) {
            return "REIMPORT";
        }
        return "UNKNOWN";
    }

    private static String safePath(HttpServletRequest req) {
        return PATHS.getPathWithinApplication(req);
    }
}
