package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/** R07: missing required client headers or a blocked User-Agent. */
public final class ClientAnomalyRule {

    private final RequestPathMatcher matcher;

    public ClientAnomalyRule(RequestPathMatcher matcher) {
        this.matcher = matcher;
    }

    public Optional<String> check(ClientIdentity id, String path, RuleDefinition r07) {
        if (r07 == null || !r07.enabled()) {
            return Optional.empty();
        }
        RuleParams params = r07.params();
        List<String> exempt = params == null ? null : params.headerExemptPaths();
        if (!matcher.matches(exempt, path)) {
            if (blank(id.appVersion())) {
                return Optional.of("MISSING_HEADER:APP_VERSION");
            }
            if (blank(id.os())) {
                return Optional.of("MISSING_HEADER:OS");
            }
            if (!id.hasDevice()) {
                return Optional.of("MISSING_HEADER:DEVICE_ID");
            }
        }
        List<String> patterns = params == null ? null : params.userAgentPatterns();
        String ua = id.userAgent();
        if (patterns != null && ua != null) {
            String lower = ua.toLowerCase(Locale.ROOT);
            for (String p : patterns) {
                if (p != null && !p.isEmpty() && lower.contains(p.toLowerCase(Locale.ROOT))) {
                    return Optional.of("BAD_UA:" + p);
                }
            }
        }
        return Optional.empty();
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
