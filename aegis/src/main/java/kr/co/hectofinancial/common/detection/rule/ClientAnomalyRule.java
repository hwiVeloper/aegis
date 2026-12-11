package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.identity.ClientHeaders;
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
            List<String> missing = id.missingHeaders();
            if (!missing.isEmpty()) {
                return Optional.of("MISSING_HEADER:" + ClientHeaders.truncateUtf8(missing.get(0), 64));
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
}
