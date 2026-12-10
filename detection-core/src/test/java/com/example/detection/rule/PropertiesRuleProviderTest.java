package com.example.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.config.DetectionProperties;
import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import org.junit.jupiter.api.Test;

class PropertiesRuleProviderTest {
    private final PropertiesRuleProvider provider = new PropertiesRuleProvider(new DetectionProperties());

    @Test void allSevenRulesPresent() {
        assertThat(provider.all()).extracting(RuleDefinition::id).containsExactlyInAnyOrder(RuleId.values());
        assertThat(provider.get(RuleId.R01).threshold()).isEqualTo(10);
        assertThat(provider.get(RuleId.R07).params().userAgentPatterns()).contains("curl");
    }

    @Test void enforce_falseWhenForceMonitor() {
        RuleDefinition d = new RuleDefinition(RuleId.R01, true, RuleMode.ENFORCE, 10, 1, null);
        assertThat(d.enforce(false)).isTrue();
        assertThat(d.enforce(true)).isFalse();
        assertThat(provider.get(RuleId.R01).enforce(false)).isFalse(); // seeds are MONITOR
    }
}
