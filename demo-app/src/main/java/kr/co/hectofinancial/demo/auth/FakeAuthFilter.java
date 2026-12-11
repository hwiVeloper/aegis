package kr.co.hectofinancial.demo.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Stand-in for the real service's authentication (REMOVE in the real service). It shows the request-attribute style of
 * integration: after verifying the token, the service's own authentication sets the {@code detection.encryptedCi}
 * request attribute (or, instead, the service defines one {@code EncryptedCiResolver} bean; see README). Runs after
 * the detection filter. Header
 * {@code X-Test-Encrypted-Ci} becomes the attribute; {@code Authorization: Bearer invalid} answers 401, to reproduce a
 * failed-authentication request that never reaches a controller.
 */
@Component
public class FakeAuthFilter extends OncePerRequestFilter implements Ordered {

    public static final String CI_ATTRIBUTE = "detection.encryptedCi";

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 50;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if ("Bearer invalid".equals(req.getHeader("Authorization"))) {
            res.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            res.setContentType("application/json;charset=UTF-8");
            res.getOutputStream().write("{\"error\":\"unauthorized\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return;
        }
        String ci = req.getHeader("X-Test-Encrypted-Ci");
        if (ci != null && !ci.isBlank()) {
            req.setAttribute(CI_ATTRIBUTE, ci);
        }
        chain.doFilter(req, res);
    }
}
