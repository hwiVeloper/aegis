package kr.co.hectofinancial.common.detection.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

@org.junit.jupiter.api.extension.ExtendWith(org.springframework.boot.test.system.OutputCaptureExtension.class)
class AdminAccessFilterTest {

    private final AdminAuditRepository audit = mock(AdminAuditRepository.class);
    private final ClientIpResolver ips = new ClientIpResolver(List.of());

    private MockHttpServletResponse run(AdminAccessFilter f, String path, String key, String ip) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", path);
        req.setRemoteAddr(ip);
        req.addHeader("X-Admin-Api-Key", key);
        req.addHeader("X-Operator-Id", "op");
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        f.doFilter(req, res, chain);
        return res;
    }

    @Test
    void invalidAllowedIps_refuseEveryone_notAllowEveryone() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of("10.0.0.0/33", "not-an-ip"), ips, audit, active());
        assertThat(run(f, "/admin/rules", "k", "10.0.0.1").getStatus()).isEqualTo(403);
    }

    @Test
    void ipv6AndMappedAddresses_matchCanonicalAllowList() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of("2001:0DB8:0:0:0:0:0:1", "::ffff:10.0.0.9"),
                ips, audit, active());
        assertThat(run(f, "/admin/rules", "k", "2001:db8::1").getStatus()).isEqualTo(200);
        assertThat(run(f, "/admin/rules", "k", "10.0.0.9").getStatus()).isEqualTo(200);
        assertThat(run(f, "/admin/rules", "k", "10.0.0.10").getStatus()).isEqualTo(403);
    }

    @Test
    void pathsOutsideBase_untouched_includingLookalikePrefix() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin/", "k", List.of(), ips, audit, active());
        assertThat(run(f, "/administrator", "bad", "1.1.1.1").getStatus()).isEqualTo(200);
        assertThat(run(f, "/admin", "bad", "1.1.1.1").getStatus()).isEqualTo(401);
        assertThat(run(f, "/admin/x", "bad", "1.1.1.1").getStatus()).isEqualTo(401);
        verify(audit, never()).record(any(), any(), any(), any(), any(), any());
    }

    @Test
    void shortKey_warnsAtStartup_longKeyDoesNot(org.springframework.boot.test.system.CapturedOutput out) {
        new AdminAccessFilter("/admin", "x".repeat(31), List.of(), ips, audit, active());
        assertThat(out.getAll()).contains("shorter than 32");
        String before = out.getAll();
        new AdminAccessFilter("/admin", "x".repeat(32), List.of(), ips, audit, active());
        assertThat(out.getAll().length()).isEqualTo(before.length());
    }

    @Test
    void keyOfDifferentLength_orNonAscii_isRejected() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of(), ips, audit, active());
        assertThat(run(f, "/admin/x", "kk", "1.1.1.1").getStatus()).isEqualTo(401);
        assertThat(run(f, "/admin/x", "k", "1.1.1.1").getStatus()).isEqualTo(200);
    }

    // ---- aegis inactive (tables missing): access control still first, 503 only for authorised callers, no audit --

    private static kr.co.hectofinancial.common.detection.ops.DetectionActivation active() {
        return new kr.co.hectofinancial.common.detection.ops.DetectionActivation();
    }

    private static kr.co.hectofinancial.common.detection.ops.DetectionActivation inactive() {
        var a = new kr.co.hectofinancial.common.detection.ops.DetectionActivation();
        a.deactivate("table X_EVENT does not exist");
        return a;
    }

    @Test
    void inactive_unauthenticated_getsNormal401_withoutRevealingState() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of(), ips, audit, inactive());
        MockHttpServletResponse res = run(f, "/admin/rules", "wrong", "1.1.1.1");
        assertThat(res.getStatus()).isEqualTo(401);
        assertThat(res.getContentAsString()).contains("\"UNAUTHORIZED\"").doesNotContain("INACTIVE")
                .doesNotContain("tables");
        verify(audit, never()).recordDenied(any(), any(), any(), any());
        verify(audit, never()).record(any(), any(), any(), any(), any(), any());
    }

    @Test
    void inactive_disallowedAddress_getsNormal403() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of("10.0.0.0/8"), ips, audit, inactive());
        MockHttpServletResponse res = run(f, "/admin/rules", "k", "192.168.1.1");
        assertThat(res.getStatus()).isEqualTo(403);
        assertThat(res.getContentAsString()).contains("\"FORBIDDEN\"").doesNotContain("INACTIVE");
        verify(audit, never()).recordDenied(any(), any(), any(), any());
        verify(audit, never()).record(any(), any(), any(), any(), any(), any());
    }

    @Test
    void inactive_keyNotConfigured_getsNormal401() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", null, List.of(), ips, audit, inactive());
        MockHttpServletResponse res = run(f, "/admin/rules", "k", "1.1.1.1");
        assertThat(res.getStatus()).isEqualTo(401);
        assertThat(res.getContentAsString()).contains("ADMIN_KEY_NOT_CONFIGURED").doesNotContain("INACTIVE");
        verify(audit, never()).recordDenied(any(), any(), any(), any());
    }

    @Test
    void operatorIdWithControlCharacters_isRejected_andNeverReachesTheController() throws Exception {
        for (String op : List.of("ops\u001b[31m", "ops\u2028x", "o\u202Eps")) {
            AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of(), ips, audit, active());
            MockHttpServletRequest req = new MockHttpServletRequest("GET", "/admin/rules");
            req.setRemoteAddr("10.1.2.3");
            req.addHeader("X-Admin-Api-Key", "k");
            req.addHeader("X-Operator-Id", op);
            MockHttpServletResponse res = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();
            f.doFilter(req, res, chain);
            assertThat(res.getStatus()).as(op).isEqualTo(400);
            assertThat(res.getContentAsString()).contains("\"code\":\"INVALID_REQUEST\"")
                    .contains("X-Operator-Id must not contain control characters");
            assertThat(chain.getRequest()).isNull();
        }
        verify(audit, org.mockito.Mockito.times(3)).recordDenied(any(), any(),
                org.mockito.ArgumentMatchers.eq("INVALID_REQUEST"), any());
    }

    @Test
    void operatorIdWithSurroundingSpaces_isTrimmedAndAccepted() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of(), ips, audit, active());
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/admin/rules");
        req.setRemoteAddr("10.1.2.3");
        req.addHeader("X-Admin-Api-Key", "k");
        req.addHeader("X-Operator-Id", "  hong 길동 ");
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        f.doFilter(req, res, chain);
        assertThat(chain.getRequest()).isNotNull();
        assertThat(chain.getRequest().getAttribute(AdminAccessFilter.ATTR_OPERATOR)).isEqualTo("hong 길동");
    }

    @Test
    void operatorId_utf8BytesDecodedAsLatin1ByTheContainer_areRestoredAndAccepted() throws Exception {
        // Tomcat/JEUS decode header bytes as ISO-8859-1: UTF-8 Hangul arrives as Latin-1 text with C1 characters
        String asTheContainerDeliversIt = new String("홍길동".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                java.nio.charset.StandardCharsets.ISO_8859_1);
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of(), ips, audit, active());
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/admin/rules");
        req.setRemoteAddr("10.1.2.3");
        req.addHeader("X-Admin-Api-Key", "k");
        req.addHeader("X-Operator-Id", asTheContainerDeliversIt);
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        f.doFilter(req, res, chain);
        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(chain.getRequest()).isNotNull();
        assertThat(chain.getRequest().getAttribute(AdminAccessFilter.ATTR_OPERATOR)).isEqualTo("홍길동");
    }

    @Test
    void inactive_authorisedCaller_gets503_andNeverReachesTheController() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of("10.0.0.0/8"), ips, audit, inactive());
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/admin/rules");
        req.setRemoteAddr("10.1.2.3");
        req.addHeader("X-Admin-Api-Key", "k");
        req.addHeader("X-Operator-Id", "op");
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        f.doFilter(req, res, chain);
        assertThat(res.getStatus()).isEqualTo(503);
        assertThat(res.getContentAsString()).contains("\"code\":\"DETECTION_INACTIVE\"").contains("\"message\"");
        assertThat(chain.getRequest()).isNull();
        verify(audit, never()).recordDenied(any(), any(), any(), any());
        verify(audit, never()).record(any(), any(), any(), any(), any(), any());
    }
}
