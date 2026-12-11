package kr.co.hectofinancial.common.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import java.util.List;
import org.junit.jupiter.api.Test;

class ClientAnomalyRuleTest {
    private static final String GOOD_UA = "okhttp/4.12.0";
    private final ClientAnomalyRule rule = new ClientAnomalyRule(new RequestPathMatcher());

    private static RuleDefinition def(boolean enabled) {
        RuleParams p = new RuleParams(null, null, null, null, null, null,
                List.of("curl", "python-requests", "HeadlessChrome"), List.of("/web/**"));
        return new RuleDefinition(RuleId.R07, enabled, RuleMode.MONITOR, 0, 60, p);
    }

    private static ClientIdentity id(String ver, String os, String dev, String ua) {
        return new ClientIdentity("1.1.1.1", "u", dev, ver, os, "17", ua);
    }

    @Test void missingAppVersion_flagged() {
        assertThat(rule.check(id(null, "iOS", "d", GOOD_UA), "/api/x", def(true)))
                .contains("MISSING_HEADER:APP_VERSION");
    }

    @Test void missingOs_flagged() {
        assertThat(rule.check(id("1.0", null, "d", GOOD_UA), "/api/x", def(true))).contains("MISSING_HEADER:OS");
    }

    @Test void missingDevice_flagged() {
        assertThat(rule.check(id("1.0", "iOS", null, GOOD_UA), "/api/x", def(true)))
                .contains("MISSING_HEADER:DEVICE_ID");
    }

    @Test void curlUa_flagged() {
        assertThat(rule.check(id("1.0", "iOS", "d", "curl/8.4.0"), "/api/x", def(true))).contains("BAD_UA:curl");
    }

    @Test void headlessChromeCaseInsensitive() {
        assertThat(rule.check(id("1.0", "iOS", "d", "Mozilla/5.0 X headlesschrome/120"), "/api/x", def(true)))
                .contains("BAD_UA:HeadlessChrome");
    }

    @Test void exemptPath_skipsHeaderCheck() {
        assertThat(rule.check(id(null, null, null, "Mozilla/5.0"), "/web/home", def(true))).isEmpty();
    }

    @Test void exemptPath_stillChecksUa() {
        assertThat(rule.check(id(null, null, null, "python-requests/2.31"), "/web/home", def(true)))
                .contains("BAD_UA:python-requests");
    }

    @Test void normalApp_passes() {
        assertThat(rule.check(id("1.0", "iOS", "d", GOOD_UA), "/api/x", def(true))).isEmpty();
    }

    @Test void disabled_passes() {
        assertThat(rule.check(id(null, null, null, "curl/8"), "/api/x", def(false))).isEmpty();
    }
}
