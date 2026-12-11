package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

class DefaultClientIdentityResolverTest {
    private final SubjectHasher hasher = new SubjectHasher("secret");
    private final DetectionProperties.Identity props = new DetectionProperties.Identity();
    private final DefaultClientIdentityResolver resolver =
            new DefaultClientIdentityResolver(hasher, new ClientIpResolver(java.util.List.of()), props);

    private MockHttpServletRequest base() {
        var r = new MockHttpServletRequest();
        r.setRemoteAddr("203.0.113.9");
        return r;
    }

    @Test void resolvesHashedUserAndDevice() {
        var r = base();
        r.setAttribute(props.getEncryptedCiAttribute(), "enc-ci");
        r.addHeader("X-Device-Id", "dev1");
        r.addHeader("User-Agent", "ua");
        var id = resolver.resolve(r);
        assertThat(id.userHash()).isEqualTo(hasher.hash("enc-ci"));
        assertThat(id.deviceHash()).isEqualTo(hasher.hash("dev1"));
        assertThat(id.clientIp()).isEqualTo("203.0.113.9");
        assertThat(id.userAgent()).isEqualTo("ua");
        assertThat(id.toString()).doesNotContain("enc-ci").doesNotContain("dev1");
        assertThat(id.hasUser()).isTrue();
        assertThat(id.hasDevice()).isTrue();
    }
    @Test void preAuth_noAttribute_userHashNull() {
        var id = resolver.resolve(base());
        assertThat(id.userHash()).isNull();
        assertThat(id.hasUser()).isFalse();
        assertThat(id.deviceHash()).isNull();
        assertThat(id.hasDevice()).isFalse();
        assertThat(id.subjectKey(Dimension.USER)).isEmpty();
    }
    @Test void subjectKey_prefixes() {
        var r = base();
        r.setAttribute(props.getEncryptedCiAttribute(), "enc-ci");
        r.addHeader("X-Device-Id", "dev1");
        var id = resolver.resolve(r);
        assertThat(id.subjectKey(Dimension.USER)).contains("U:" + id.userHash());
        assertThat(id.subjectKey(Dimension.DEVICE)).contains("D:" + id.deviceHash());
        assertThat(id.subjectKey(Dimension.IP)).contains("I:203.0.113.9");
    }

    @Test void requiredHeaders_missingOnesListedInConfiguredOrder() {
        props.setRequiredHeaders(java.util.List.of("X-App-Version", "X-Channel", "X-Blank"));
        var r = base();
        r.addHeader("X-App-Version", "1.0");
        r.addHeader("X-Blank", "  ");
        assertThat(resolver.resolve(r).missingHeaders()).containsExactly("X-Channel", "X-Blank");
    }

    @Test void requiredHeaders_defaultEmptyMeansNothingMissing() {
        assertThat(resolver.resolve(base()).missingHeaders()).isEmpty();
    }

    @Test void evidenceHeaders_sanitizedValuesInConfiguredOrder_absentOnesOmitted() {
        props.setEvidenceHeaders(java.util.List.of("X-Os-Version", "X-App-Version", "X-Absent"));
        var r = base();
        r.addHeader("X-Device-Id", "dev-raw-1");
        r.addHeader("X-App-Version", "5.2.1\u0001");
        r.addHeader("X-Os-Version", "14");
        var id = resolver.resolve(r);
        assertThat(id.clientHeaders()).containsExactly(
                java.util.Map.entry("X-Os-Version", "14"), java.util.Map.entry("X-App-Version", "5.2.1"));
        assertThat(id.clientHeaders().values()).doesNotContain("dev-raw-1");
        assertThat(id.clientHeaders()).doesNotContainKey("X-Device-Id");
    }

    @Test void clientHeaders_isUnmodifiable() {
        props.setEvidenceHeaders(java.util.List.of("X-A"));
        var r = base();
        r.addHeader("X-A", "1");
        var m = resolver.resolve(r).clientHeaders();
        org.junit.jupiter.api.Assertions.assertThrows(UnsupportedOperationException.class, () -> m.put("k", "v"));
    }
}
