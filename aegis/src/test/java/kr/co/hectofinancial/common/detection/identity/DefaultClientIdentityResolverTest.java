package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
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
    @Test void deviceHeaders_firstOneWithAValueWins() {
        props.setDeviceIdHeader(java.util.List.of("HF-App-Device-Id", "X-Web-Device-Id"));
        var web = base();
        web.addHeader("X-Web-Device-Id", "web-1");
        assertThat(resolver.resolve(web).deviceHash()).isEqualTo(hasher.hash("web-1"));
        assertThat(resolver.rawSubject(web, Dimension.DEVICE)).isEqualTo("web-1");
        var both = base();
        both.addHeader("HF-App-Device-Id", "app-1");
        both.addHeader("X-Web-Device-Id", "web-1");
        assertThat(resolver.resolve(both).deviceHash()).isEqualTo(hasher.hash("app-1"));
        assertThat(resolver.rawSubject(both, Dimension.DEVICE)).isEqualTo("app-1");
        var blankFirst = base();
        blankFirst.addHeader("HF-App-Device-Id", " ");
        blankFirst.addHeader("X-Web-Device-Id", "web-2");
        assertThat(resolver.resolve(blankFirst).deviceHash()).isEqualTo(hasher.hash("web-2"));
        assertThat(resolver.rawSubject(blankFirst, Dimension.DEVICE)).isEqualTo("web-2");
        assertThat(resolver.resolve(base()).deviceHash()).isNull();
    }

    @Test void requireDeviceId_noneOfTheHeaders_isMissingUnderTheJoinedNames() {
        props.setDeviceIdHeader(java.util.List.of("HF-App-Device-Id", "X-Web-Device-Id"));
        props.setRequireDeviceId(true);
        assertThat(resolver.resolve(base()).missingHeaders()).containsExactly("HF-App-Device-Id|X-Web-Device-Id");
        var web = base();
        web.addHeader("X-Web-Device-Id", "w");
        assertThat(resolver.resolve(web).missingHeaders()).isEmpty();
        var blank = base();
        blank.addHeader("HF-App-Device-Id", " ");
        assertThat(resolver.resolve(blank).missingHeaders()).containsExactly("HF-App-Device-Id|X-Web-Device-Id");
    }

    @Test void requireDeviceId_listedAfterRequiredHeaders() {
        props.setRequiredHeaders(java.util.List.of("X-App-Version"));
        props.setRequireDeviceId(true);
        assertThat(resolver.resolve(base()).missingHeaders()).containsExactly("X-App-Version", "X-Device-Id");
    }

    @Test void requireDeviceId_offByDefault() {
        assertThat(props.isRequireDeviceId()).isFalse();
        assertThat(resolver.resolve(base()).missingHeaders()).isEmpty();
    }

    @Test void rawSubject_device_isHeaderValue() {
        var r = base();
        r.addHeader("X-Device-Id", "dev1");
        assertThat(resolver.rawSubject(r, Dimension.DEVICE)).isEqualTo("dev1");
    }

    @Test void rawSubject_user_isResolverValue() {
        var r = base();
        r.setAttribute(props.getEncryptedCiAttribute(), "enc-ci");
        assertThat(resolver.rawSubject(r, Dimension.USER)).isEqualTo("enc-ci");
    }

    @Test void rawSubject_userResolverThrows_isNull(CapturedOutput out) {
        var throwing = new DefaultClientIdentityResolver(hasher, new ClientIpResolver(java.util.List.of()), props,
                req -> { throw new IllegalStateException("leak-ci-123"); });
        assertThat(throwing.rawSubject(base(), Dimension.USER)).isNull();
        assertThat(out.getAll()).doesNotContain("leak-ci-123");
    }

    @Test void rawSubject_ip_isNull() {
        assertThat(resolver.rawSubject(base(), Dimension.IP)).isNull();
    }

    @Test void rawSubject_defaultOfTheInterface_isNull() {
        ClientIdentityResolver custom = req -> resolver.resolve(req);
        var r = base();
        r.addHeader("X-Device-Id", "dev1");
        assertThat(custom.rawSubject(r, Dimension.DEVICE)).isNull();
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

    // --- Task 5: EncryptedCiResolver extension point, never consulted before authentication ---

    private static final class CountingCi implements EncryptedCiResolver {
        final java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        private final java.util.function.Function<jakarta.servlet.http.HttpServletRequest, String> answer;

        CountingCi(java.util.function.Function<jakarta.servlet.http.HttpServletRequest, String> answer) {
            this.answer = answer;
        }

        @Override
        public String resolve(jakarta.servlet.http.HttpServletRequest request) {
            calls.incrementAndGet();
            return answer.apply(request);
        }
    }

    private DefaultClientIdentityResolver with(EncryptedCiResolver ci) {
        return new DefaultClientIdentityResolver(hasher, new ClientIpResolver(java.util.List.of()), props, ci);
    }

    @Test void preAuth_neverCallsTheEncryptedCiResolver_postAuthCallsItOnce() {
        var ci = new CountingCi(r -> "ci-1");
        var resolver = with(ci);
        var r = base();
        r.addHeader("X-Device-Id", "dev1");
        var pre = resolver.resolvePreAuth(r);
        assertThat(ci.calls).hasValue(0);
        assertThat(pre.userHash()).isNull();
        assertThat(pre.deviceHash()).isEqualTo(hasher.hash("dev1"));
        assertThat(pre.clientIp()).isEqualTo("203.0.113.9");
        resolver.resolve(r);
        assertThat(ci.calls).hasValue(1);
    }

    @Test void resolverException_skipsUserDimension_noPropagation_noValueInLog(CapturedOutput output) {
        var resolver = with(new CountingCi(r -> {
            throw new IllegalStateException("token ci-secret-value is broken");
        }));
        var id = resolver.resolve(base());
        assertThat(id.userHash()).isNull();
        assertThat(id.clientIp()).isEqualTo("203.0.113.9");
        assertThat(output.getAll()).contains("EncryptedCiResolver failed (java.lang.IllegalStateException)")
                .doesNotContain("ci-secret-value");
    }

    @Test void resolverValue_isHashed() {
        var id = with(new CountingCi(r -> "ci-1")).resolve(base());
        assertThat(id.userHash()).isEqualTo(hasher.hash("ci-1"));
    }

    @Test void resolverNullOrBlank_userHashNull() {
        assertThat(with(new CountingCi(r -> null)).resolve(base()).userHash()).isNull();
        assertThat(with(new CountingCi(r -> "  ")).resolve(base()).userHash()).isNull();
    }

    @Test void attributeResolver_readsConfiguredAttribute_onlyStrings() {
        var attr = new AttributeEncryptedCiResolver("my.ci");
        var r = base();
        assertThat(attr.resolve(r)).isNull();
        r.setAttribute("my.ci", 42);
        assertThat(attr.resolve(r)).isNull();
        r.setAttribute("my.ci", "enc");
        assertThat(attr.resolve(r)).isEqualTo("enc");
    }

    @Test void defaultInterfaceResolvePreAuth_clearsUserHashOfAHostOverride() {
        ClientIdentityResolver host = req -> new ClientIdentity("1.2.3.4", "u-hash", "d-hash",
                java.util.Map.of(), java.util.List.of(), "ua");
        var pre = host.resolvePreAuth(base());
        assertThat(pre.userHash()).isNull();
        assertThat(pre.deviceHash()).isEqualTo("d-hash");
        assertThat(pre.clientIp()).isEqualTo("1.2.3.4");
    }
}
