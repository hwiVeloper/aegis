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
        r.addHeader("X-App-Version", "1.2.3");
        r.addHeader("X-Device-Os", "ANDROID");
        r.addHeader("X-Os-Version", "14");
        r.addHeader("User-Agent", "ua");
        var id = resolver.resolve(r);
        assertThat(id.userHash()).isEqualTo(hasher.hash("enc-ci"));
        assertThat(id.deviceHash()).isEqualTo(hasher.hash("dev1"));
        assertThat(id.clientIp()).isEqualTo("203.0.113.9");
        assertThat(id.appVersion()).isEqualTo("1.2.3");
        assertThat(id.os()).isEqualTo("ANDROID");
        assertThat(id.osVersion()).isEqualTo("14");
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
}
