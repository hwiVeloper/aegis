package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.rule.JdbcRuleProvider;
import kr.co.hectofinancial.common.detection.rule.PropertiesRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class DetectionRuleAutoConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    static class Ds {
        @Bean
        DataSource dataSource() {
            return DbTestSupport.dataSource();
        }
    }

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class,
                        DetectionRuleAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
                .withPropertyValues("detection.hmac-secret=s3cret");
    }

    @Test
    void withDataSource_providerIsJdbc() {
        DbTestSupport.truncateAll();
        runner().withUserConfiguration(Ds.class).run(ctx -> {
            assertThat(ctx).hasSingleBean(RuleProvider.class);
            assertThat(ctx.getBean(RuleProvider.class)).isInstanceOf(JdbcRuleProvider.class);
            assertThat(ctx).hasSingleBean(RuleAdminService.class);
        });
    }

    @Test
    void withoutDataSource_providerIsProperties() {
        runner().run(ctx -> {
            assertThat(ctx).hasSingleBean(RuleProvider.class);
            assertThat(ctx.getBean(RuleProvider.class)).isInstanceOf(PropertiesRuleProvider.class);
            assertThat(ctx).doesNotHaveBean(RuleAdminService.class);
        });
    }

    @Test
    void hostRuleProvider_withDataSource_startsWithoutAdminService() {
        runner().withUserConfiguration(Ds.class, Host.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(RuleProvider.class)).isSameAs(ctx.getBean("hostRules"));
            assertThat(ctx).doesNotHaveBean(RuleAdminService.class);
            assertThat(ctx).doesNotHaveBean(JdbcRuleProvider.class);
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class Host {
        @Bean
        RuleProvider hostRules() {
            return new RuleProvider() {
                public kr.co.hectofinancial.common.detection.rule.RuleDefinition get(kr.co.hectofinancial.common.detection.core.RuleId id) {
                    return null;
                }

                public java.util.List<kr.co.hectofinancial.common.detection.rule.RuleDefinition> all() {
                    return java.util.List.of();
                }
            };
        }
    }
}
