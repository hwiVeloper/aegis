package kr.co.hectofinancial.common.detection.identity;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIpResolverTest {
    private final ClientIpResolver resolver = new ClientIpResolver(List.of("10.0.0.0/8"));

    private static MockHttpServletRequest req(String remote, String xff) {
        var r = new MockHttpServletRequest();
        r.setRemoteAddr(remote);
        if (xff != null) r.addHeader("X-Forwarded-For", xff);
        return r;
    }

    @Test void unparsableRemoteAddr_isStrippedOfControlCharactersAndCapped() {
        // a RemoteIpValve / ForwardedHeaderFilter can put unvalidated X-Forwarded-For text into remoteAddr
        String ip = resolver.resolve(req("1.2.3.4\u0085\u009b" + "x".repeat(100), null));
        assertThat(ip).doesNotContain("\u0085").doesNotContain("\u009b");
        assertThat(ip.getBytes(java.nio.charset.StandardCharsets.UTF_8).length).isLessThanOrEqualTo(45);
        assertThat(ip).startsWith("1.2.3.4x");
    }

    @Test void untrustedPeer_ignoresXff() {
        assertThat(resolver.resolve(req("203.0.113.9", "1.1.1.1"))).isEqualTo("203.0.113.9");
    }
    @Test void trustedPeer_takesRightmostUntrusted() {
        assertThat(resolver.resolve(req("10.0.0.5", "1.1.1.1, 198.51.100.7, 10.0.0.9"))).isEqualTo("198.51.100.7");
    }
    @Test void spoofedLeftmostEntry_ignored() {
        assertThat(resolver.resolve(req("10.0.0.5", "6.6.6.6, 198.51.100.7"))).isEqualTo("198.51.100.7");
    }
    @Test void allTrusted_returnsLeftmost() {
        assertThat(resolver.resolve(req("10.0.0.5", "10.1.1.1, 10.2.2.2"))).isEqualTo("10.1.1.1");
    }
    @Test void trustedPeer_noXff_returnsRemote() {
        assertThat(resolver.resolve(req("10.0.0.5", null))).isEqualTo("10.0.0.5");
    }
    @Test void noTrustedProxiesConfigured_usesRemoteAddr() {
        var r = new ClientIpResolver(List.of());
        assertThat(r.resolve(req("10.0.0.5", "1.1.1.1"))).isEqualTo("10.0.0.5");
    }
    @Test void ipv6Cidr_matches() {
        var r = new ClientIpResolver(List.of("fd00::/8"));
        assertThat(r.resolve(req("fd00::1", "2001:db8::1"))).isEqualTo("2001:db8::1");
    }
    @Test void singleHostWithoutPrefix_matchesExactly() {
        var r = new ClientIpResolver(List.of("192.168.1.1"));
        assertThat(r.resolve(req("192.168.1.1", "8.8.8.8"))).isEqualTo("8.8.8.8");
        assertThat(r.resolve(req("192.168.1.2", "8.8.8.8"))).isEqualTo("192.168.1.2");
    }
    @Test void nonByteAlignedPrefix() {
        var r = new ClientIpResolver(List.of("172.16.0.0/12"));
        assertThat(r.resolve(req("172.31.0.1", "8.8.8.8"))).isEqualTo("8.8.8.8");
        assertThat(r.resolve(req("172.32.0.1", "8.8.8.8"))).isEqualTo("172.32.0.1");
    }
    @Test void bogusNumericEntries_skipped() {
        for (String bad : new String[]{"999.1.1.1", "1.2.3.4.5", "1..2", "256.256.256.256", "1.2.3", "01234.1.1.1"}) {
            assertThat(resolver.resolve(req("10.0.0.5", "198.51.100.7, " + bad))).as(bad).isEqualTo("198.51.100.7");
        }
    }
    @Test void garbageEntries_neverBecomeClientIp() {
        for (String bad : new String[]{"unknown", "1.2.3.4:5678", "[::1]", "x".repeat(500), "fe80::1%eth0"}) {
            assertThat(resolver.resolve(req("10.0.0.5", "198.51.100.7, " + bad))).as(bad).isEqualTo("198.51.100.7");
        }
    }
    @Test void onlyGarbage_fallsBackToRemoteAddr() {
        assertThat(resolver.resolve(req("10.0.0.5", "unknown, 999.1.1.1"))).isEqualTo("10.0.0.5");
    }
    @Test void garbageMixedWithTrusted_returnsLeftmostValidTrusted() {
        assertThat(resolver.resolve(req("10.0.0.5", "10.1.1.1, unknown, 10.2.2.2"))).isEqualTo("10.1.1.1");
    }

    @Test void result_isCanonical() {
        assertThat(resolver.resolve(req("2001:0db8:0:0:0:0:0:1", null))).isEqualTo("2001:db8::1");
        assertThat(resolver.resolve(req("::ffff:203.0.113.9", null))).isEqualTo("203.0.113.9");
        assertThat(resolver.resolve(req("10.0.0.5", "2001:DB8:0:0:0:0:0:2"))).isEqualTo("2001:db8::2");
        assertThat(resolver.resolve(req("10.0.0.5", "010.1.1.1"))).isEqualTo("10.1.1.1");
    }
}
