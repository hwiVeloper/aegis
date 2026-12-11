package kr.co.hectofinancial.common.detection.admin;

import kr.co.hectofinancial.common.detection.core.SafeText;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.function.Predicate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UrlPathHelper;

/**
 * Gate of the admin API (only the base-path subtree is handled): client address allow-list (403), then API key
 * (constant-time, 401), then operator id (required, at most {@value #MAX_OPERATOR_BYTES} UTF-8 bytes, no control,
 * line-separator or format characters; 400). Fails closed: with no key configured every request is refused. Refusals
 * are audited (throttled) as {@code ACCESS_DENIED}. On success the operator id and canonical client IP are stored as
 * request attributes for the controller. While aegis is inactive ({@link DetectionActivation}: tables missing) the same
 * checks still run first (normal 401/403/400 answers, so an unauthorised caller learns nothing about the state), but
 * nothing is audited (the tables may not exist); a caller who passes them gets 503 {@code DETECTION_INACTIVE}.
 */
public class AdminAccessFilter extends OncePerRequestFilter {

    public static final String ATTR_OPERATOR = "aegis.operatorId";
    public static final String ATTR_CLIENT_IP = "aegis.adminClientIp";
    static final String HEADER_KEY = "X-Admin-Api-Key";
    static final String HEADER_OPERATOR = "X-Operator-Id";
    static final int MAX_OPERATOR_BYTES = 64;
    static final int MIN_KEY_LENGTH = 32;

    private static final Logger LOG = LoggerFactory.getLogger(AdminAccessFilter.class);
    private static final UrlPathHelper PATHS = new UrlPathHelper();

    private final String basePath;
    private final byte[] apiKey;
    private final Predicate<String> ipAllowed;
    private final boolean denyAllIps;
    private final ClientIpResolver ipResolver;
    private final AdminAuditRepository audit;
    private final DetectionActivation activation;

    /**
     * @param allowedIps single IPs and CIDRs; empty = any address (the key is still required)
     * @param activation while inactive, calls that pass the access checks get 503 {@code DETECTION_INACTIVE}
     */
    public AdminAccessFilter(String basePath, String apiKey, List<String> allowedIps, ClientIpResolver ipResolver,
            AdminAuditRepository audit, DetectionActivation activation) {
        this.activation = activation;
        this.basePath = normalize(basePath);
        this.apiKey = apiKey == null || apiKey.isBlank() ? null : apiKey.getBytes(StandardCharsets.UTF_8);
        this.ipResolver = ipResolver;
        this.audit = audit;
        if (apiKey != null && !apiKey.isBlank() && apiKey.length() < MIN_KEY_LENGTH) {
            LOG.warn("aegis.admin.api-key is shorter than {} characters; use a long random key", MIN_KEY_LENGTH);
        }
        List<String> entries = allowedIps == null ? List.of()
                : allowedIps.stream().filter(s -> s != null && !s.isBlank()).toList();
        Predicate<String> matcher = null;
        boolean deny = false;
        if (!entries.isEmpty()) {
            try {
                matcher = ClientIpResolver.matcher(entries);
            } catch (IllegalArgumentException e) {
                // dropping the bad entry could widen access (or empty the list = allow all): refuse everything
                LOG.error("aegis.admin.allowed-ips is invalid ({}); admin API refuses all clients until fixed",
                        e.getMessage());
                deny = true;
            }
        }
        this.ipAllowed = matcher;
        this.denyAllIps = deny;
    }

    public static String normalize(String path) {
        String p = path == null || path.isBlank() ? "/" : path.trim();
        return p.length() > 1 && p.endsWith("/") ? p.substring(0, p.length() - 1) : p;
    }

    /** True when {@code path} (without context path) is the base path or below it. */
    public static boolean isAdminPath(String basePath, String path) {
        String b = normalize(basePath);
        return path.equals(b) || path.startsWith(b.equals("/") ? "/" : b + "/");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        return !isAdminPath(basePath, PATHS.getPathWithinApplication(req));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String clientIp = ipResolver.resolve(req);
        String path = PATHS.getPathWithinApplication(req);
        String operatorHeader = req.getHeader(HEADER_OPERATOR);

        // address first: a client outside the allow-list learns nothing about the key
        if (denyAllIps || (ipAllowed != null && !ipAllowed.test(clientIp))) {
            deny(res, path, operatorHeader, clientIp, 403, "FORBIDDEN", "client address is not allowed");
            return;
        }
        if (apiKey == null) {
            deny(res, path, operatorHeader, clientIp, 401, "ADMIN_KEY_NOT_CONFIGURED",
                    "admin API key is not configured");
            return;
        }
        String supplied = req.getHeader(HEADER_KEY);
        if (supplied == null || !MessageDigest.isEqual(supplied.getBytes(StandardCharsets.UTF_8), apiKey)) {
            deny(res, path, operatorHeader, clientIp, 401, "UNAUTHORIZED", "missing or invalid API key");
            return;
        }
        String operator = operatorHeader == null ? "" : utf8FromLatin1(operatorHeader).trim();
        if (operator.isEmpty()) {
            deny(res, path, operatorHeader, clientIp, 401, "OPERATOR_REQUIRED", "X-Operator-Id header is required");
            return;
        }
        if (operator.getBytes(StandardCharsets.UTF_8).length > MAX_OPERATOR_BYTES) {
            deny(res, path, operatorHeader, clientIp, 400, "INVALID_REQUEST",
                    "X-Operator-Id is too long (max " + MAX_OPERATOR_BYTES + " bytes in UTF-8)");
            return;
        }
        // the id reaches logs, alerts and DB rows: refuse anything SafeText would strip (CR/LF, ESC, U+2028, bidi...)
        if (!SafeText.of(operator, MAX_OPERATOR_BYTES).equals(operator)) {
            deny(res, path, operatorHeader, clientIp, 400, "INVALID_REQUEST",
                    "X-Operator-Id must not contain control characters");
            return;
        }
        if (!activation.isActive()) {
            respond(res, 503, "DETECTION_INACTIVE",
                    "detection is inactive: its database tables are missing (create them and restart)");
            return;
        }
        req.setAttribute(ATTR_OPERATOR, operator);
        req.setAttribute(ATTR_CLIENT_IP, clientIp);
        chain.doFilter(req, res);
    }

    /**
     * Servlet containers (Tomcat, JEUS) decode header bytes as ISO-8859-1, so a UTF-8 operator id such as a Korean
     * name arrives as Latin-1 text whose continuation bytes look like C1 control characters. Re-decode it as UTF-8
     * when every char is a single byte and the bytes are valid UTF-8; otherwise (already decoded, e.g. in tests, or
     * genuinely Latin-1) keep it as is. ASCII is unchanged either way.
     */
    static String utf8FromLatin1(String raw) {
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) > 0xFF) {
                return raw;
            }
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(raw.getBytes(StandardCharsets.ISO_8859_1)))
                    .toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            return raw;
        }
    }

    private void deny(HttpServletResponse res, String path, String operatorHeader, String clientIp, int status,
            String code, String message) throws IOException {
        if (activation.isActive()) { // inactive: the audit table may not exist, write nothing
            audit.recordDenied(operatorHeader, path, code, clientIp);
        }
        respond(res, status, code, message);
    }

    private static void respond(HttpServletResponse res, int status, String code, String message) throws IOException {
        res.setStatus(status);
        res.setContentType("application/json");
        res.setCharacterEncoding("UTF-8");
        res.getWriter().write("{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}");
    }
}
