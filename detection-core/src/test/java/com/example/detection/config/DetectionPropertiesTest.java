package com.example.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.core.Stage;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

class DetectionPropertiesTest {

    @Configuration
    @EnableConfigurationProperties(DetectionProperties.class)
    static class EnableProps {
    }

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner().withUserConfiguration(EnableProps.class);
    }

    @Test
    void bindsDefaults() {
        runner().withPropertyValues("detection.hmac-secret=s").run(ctx -> {
            DetectionProperties p = ctx.getBean(DetectionProperties.class);
            assertThat(p.getRedis().getNodeTimeoutMs()).isEqualTo(50);
            assertThat(p.getEscalation().getTempBlockAt()).isEqualTo(4);
            assertThat(p.getRules().get(RuleId.R01).getThreshold()).isEqualTo(10);
            assertThat(p.getRules().get(RuleId.R01).getWindowSeconds()).isEqualTo(1);
            assertThat(p.getRules().get(RuleId.R03).getThreshold()).isEqualTo(600);
            assertThat(p.getRules()).containsKeys(RuleId.values());
            assertThat(p.getRules().values()).allMatch(r -> r.getMode() == RuleMode.MONITOR);
            assertThat(p.getRules().get(RuleId.R05).getParams().seqThreshold()).isEqualTo(20);
            assertThat(p.getRules().get(RuleId.R07).getParams().userAgentPatterns()).contains("curl", "Scrapy");
        });
    }

    @Test
    void overridesRuleThreshold() {
        runner().withPropertyValues("detection.hmac-secret=s", "detection.rules.R02.threshold=500").run(ctx -> {
            DetectionProperties.RuleSeed r02 = ctx.getBean(DetectionProperties.class).getRules().get(RuleId.R02);
            assertThat(r02.getThreshold()).isEqualTo(500);
            assertThat(r02.getWindowSeconds()).isEqualTo(60);
            assertThat(r02.getMode()).isEqualTo(RuleMode.MONITOR);
        });
    }

    @Test
    void overridesRuleParam() {
        runner().withPropertyValues("detection.hmac-secret=s", "detection.rules.R05.params.seq-threshold=7").run(ctx -> {
            DetectionProperties.RuleSeed r05 = ctx.getBean(DetectionProperties.class).getRules().get(RuleId.R05);
            assertThat(r05.getParams().seqThreshold()).isEqualTo(7);
            assertThat(r05.getThreshold()).isEqualTo(100);
            assertThat(r05.getParams().idVariable()).isEqualTo("id");
        });
    }

    @Test
    void failsWithoutHmacSecret() {
        runner().run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void stageOfLevelRoundTrips() {
        for (Stage s : Stage.values()) {
            assertThat(Stage.ofLevel(s.level())).isEqualTo(s);
        }
        assertThat(Stage.MANUAL_BLOCK.isBlock()).isTrue();
        assertThat(Stage.THROTTLE.isBlock()).isFalse();
    }
}
