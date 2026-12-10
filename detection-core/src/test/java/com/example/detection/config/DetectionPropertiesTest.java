package com.example.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.core.Stage;
import com.example.detection.rule.RuleParams;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.validation.BindValidationException;
import org.springframework.core.NestedExceptionUtils;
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
        runner().run(ctx -> {
            assertThat(ctx).hasFailed();
            Throwable root = NestedExceptionUtils.getMostSpecificCause(ctx.getStartupFailure());
            assertThat(root).isInstanceOf(BindValidationException.class);
            assertThat(root.getMessage()).contains("hmacSecret");
        });
    }

    @Test
    void stageOfLevelRoundTrips() {
        for (Stage s : Stage.values()) {
            assertThat(Stage.ofLevel(s.level())).isEqualTo(s);
        }
        assertThat(Stage.MANUAL_BLOCK.isBlock()).isTrue();
        assertThat(Stage.THROTTLE.isBlock()).isFalse();
    }

    @Test
    void overridesEnabledModeAndZeroThreshold() {
        runner().withPropertyValues("detection.hmac-secret=s",
                "detection.rules.R01.enabled=false",
                "detection.rules.R01.mode=ENFORCE",
                "detection.rules.R01.threshold=0").run(ctx -> {
            DetectionProperties.RuleSeed r01 = ctx.getBean(DetectionProperties.class).getRules().get(RuleId.R01);
            assertThat(r01.isEnabled()).isFalse();
            assertThat(r01.getMode()).isEqualTo(RuleMode.ENFORCE);
            assertThat(r01.getThreshold()).isZero();
            assertThat(r01.getWindowSeconds()).isEqualTo(1);
        });
    }

    @Test
    void unsetEnabledAndModeKeepDefaults() {
        runner().withPropertyValues("detection.hmac-secret=s", "detection.rules.R03.threshold=5").run(ctx -> {
            DetectionProperties.RuleSeed r03 = ctx.getBean(DetectionProperties.class).getRules().get(RuleId.R03);
            assertThat(r03.isEnabled()).isTrue();
            assertThat(r03.getMode()).isEqualTo(RuleMode.MONITOR);
        });
    }

    @Test
    void overridesUserAgentPatterns() {
        runner().withPropertyValues("detection.hmac-secret=s",
                "detection.rules.R07.params.user-agent-patterns=foo,bar").run(ctx -> {
            RuleParams p = ctx.getBean(DetectionProperties.class).getRules().get(RuleId.R07).getParams();
            assertThat(p.userAgentPatterns()).containsExactly("foo", "bar");
            assertThat(p.headerExemptPaths()).isEmpty();
        });
    }

    @Test
    void adminBasePath_invalidValuesFailStartup_whenAdminEnabled() {
        for (String bad : new String[] {"/", "internal", "/x/", "//x", ""}) {
            runner().withPropertyValues("detection.hmac-secret=s", "detection.admin.base-path=" + bad).run(ctx -> {
                assertThat(ctx).as("base-path '" + bad + "'").hasFailed();
                assertThat(NestedExceptionUtils.getMostSpecificCause(ctx.getStartupFailure()).getMessage())
                        .contains("detection.admin.base-path");
            });
        }
        runner().withPropertyValues("detection.hmac-secret=s", "detection.admin.base-path=/ops/detection")
                .run(ctx -> assertThat(ctx).hasNotFailed());
        runner().withPropertyValues("detection.hmac-secret=s", "detection.admin.enabled=false",
                "detection.admin.base-path=/").run(ctx -> assertThat(ctx).hasNotFailed());
    }
}
