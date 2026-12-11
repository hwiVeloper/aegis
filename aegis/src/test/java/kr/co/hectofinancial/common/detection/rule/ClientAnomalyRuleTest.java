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

    private static ClientIdentity id(List<String> missing, String ua) {
        return new ClientIdentity("1.1.1.1", "u", "d", java.util.Map.of(), missing, ua);
    }

    @Test void missingHeader_flaggedByName() {
        assertThat(rule.check(id(List.of("X-Channel"), GOOD_UA), "/api/x", def(true)))
                .contains("MISSING_HEADER:X-Channel");
    }

    @Test void firstMissingHeaderInConfiguredOrderIsReported() {
        assertThat(rule.check(id(List.of("X-A", "X-B"), GOOD_UA), "/api/x", def(true)))
                .contains("MISSING_HEADER:X-A");
    }

    @Test void noMissingHeaders_onlyUaIsChecked() {
        assertThat(rule.check(id(List.of(), GOOD_UA), "/api/x", def(true))).isEmpty();
        assertThat(rule.check(id(List.of(), "curl/8"), "/api/x", def(true))).contains("BAD_UA:curl");
    }

    @Test void longHeaderName_truncatedToSixtyFourBytesInReason() {
        String name = "X-" + "a".repeat(100);
        assertThat(rule.check(id(List.of(name), GOOD_UA), "/api/x", def(true)))
                .contains("MISSING_HEADER:" + name.substring(0, 64));
    }

    @Test void curlUa_flagged() {
        assertThat(rule.check(id(List.of(), "curl/8.4.0"), "/api/x", def(true))).contains("BAD_UA:curl");
    }

    @Test void headlessChromeCaseInsensitive() {
        assertThat(rule.check(id(List.of(), "Mozilla/5.0 X headlesschrome/120"), "/api/x", def(true)))
                .contains("BAD_UA:HeadlessChrome");
    }

    @Test void exemptPath_skipsHeaderCheck() {
        assertThat(rule.check(id(List.of("X-A"), "Mozilla/5.0"), "/web/home", def(true))).isEmpty();
    }

    @Test void exemptPath_stillChecksUa() {
        assertThat(rule.check(id(List.of("X-A"), "python-requests/2.31"), "/web/home", def(true)))
                .contains("BAD_UA:python-requests");
    }

    @Test void normalApp_passes() {
        assertThat(rule.check(id(List.of(), GOOD_UA), "/api/x", def(true))).isEmpty();
    }

    @Test void disabled_passes() {
        assertThat(rule.check(id(List.of("X-A"), "curl/8"), "/api/x", def(false))).isEmpty();
    }
}
