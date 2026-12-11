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
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of("10.0.0.0/33", "not-an-ip"), ips, audit);
        assertThat(run(f, "/admin/rules", "k", "10.0.0.1").getStatus()).isEqualTo(403);
    }

    @Test
    void ipv6AndMappedAddresses_matchCanonicalAllowList() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of("2001:0DB8:0:0:0:0:0:1", "::ffff:10.0.0.9"),
                ips, audit);
        assertThat(run(f, "/admin/rules", "k", "2001:db8::1").getStatus()).isEqualTo(200);
        assertThat(run(f, "/admin/rules", "k", "10.0.0.9").getStatus()).isEqualTo(200);
        assertThat(run(f, "/admin/rules", "k", "10.0.0.10").getStatus()).isEqualTo(403);
    }

    @Test
    void pathsOutsideBase_untouched_includingLookalikePrefix() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin/", "k", List.of(), ips, audit);
        assertThat(run(f, "/administrator", "bad", "1.1.1.1").getStatus()).isEqualTo(200);
        assertThat(run(f, "/admin", "bad", "1.1.1.1").getStatus()).isEqualTo(401);
        assertThat(run(f, "/admin/x", "bad", "1.1.1.1").getStatus()).isEqualTo(401);
        verify(audit, never()).record(any(), any(), any(), any(), any(), any());
    }

    @Test
    void shortKey_warnsAtStartup_longKeyDoesNot(org.springframework.boot.test.system.CapturedOutput out) {
        new AdminAccessFilter("/admin", "x".repeat(31), List.of(), ips, audit);
        assertThat(out.getAll()).contains("shorter than 32");
        String before = out.getAll();
        new AdminAccessFilter("/admin", "x".repeat(32), List.of(), ips, audit);
        assertThat(out.getAll().length()).isEqualTo(before.length());
    }

    @Test
    void keyOfDifferentLength_orNonAscii_isRejected() throws Exception {
        AdminAccessFilter f = new AdminAccessFilter("/admin", "k", List.of(), ips, audit);
        assertThat(run(f, "/admin/x", "kk", "1.1.1.1").getStatus()).isEqualTo(401);
        assertThat(run(f, "/admin/x", "k", "1.1.1.1").getStatus()).isEqualTo(200);
    }
}
