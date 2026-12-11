package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.rule.JdbcRuleProvider;
import kr.co.hectofinancial.common.detection.rule.PropertiesRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import javax.sql.DataSource;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * DB-managed rules. Runs before the log-only fallbacks (R15) so {@link JdbcRuleProvider} wins over the properties
 * provider whenever a {@link DataSource} exists; the properties provider then only supplies seed values.
 */
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class}, before = DetectionFallbackAutoConfiguration.class)
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
@ConditionalOnBean(DataSource.class)
public class DetectionRuleAutoConfiguration {

    /** Nested so it is registered before the admin bean below, whose condition depends on it. */
    @Configuration(proxyBeanMethods = false)
    static class Provider {

        @Bean
        @ConditionalOnMissingBean(kr.co.hectofinancial.common.detection.rule.RuleProvider.class)
        JdbcRuleProvider detectionJdbcRuleProvider(DataSource dataSource, DetectionProperties props,
                DetectionScheduler scheduler) {
            return new JdbcRuleProvider(dataSource, new PropertiesRuleProvider(props), scheduler,
                    props.getSchedule().getRuleRefreshMs());
        }
    }

    @Bean
    @ConditionalOnBean(JdbcRuleProvider.class)
    @ConditionalOnMissingBean
    RuleAdminService detectionRuleAdminService(DataSource dataSource, JdbcRuleProvider provider,
            DetectionAlertNotifier alert) {
        return new RuleAdminService(dataSource, provider, alert);
    }
}
