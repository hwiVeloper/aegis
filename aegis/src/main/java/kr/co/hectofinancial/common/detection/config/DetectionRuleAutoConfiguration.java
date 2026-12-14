package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.rule.JdbcRuleProvider;
import kr.co.hectofinancial.common.detection.rule.PropertiesRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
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
 * provider whenever a {@link DetectionDatabase} exists; the properties provider then only supplies seed values.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class, DetectionJdbcAutoConfiguration.class},
        before = DetectionFallbackAutoConfiguration.class)
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "aegis", name = "enabled", matchIfMissing = true)
@ConditionalOnBean(DetectionDatabase.class)
public class DetectionRuleAutoConfiguration {

    /** Nested so it is registered before the admin bean below, whose condition depends on it. */
    @Configuration(proxyBeanMethods = false)
    static class Provider {

        @Bean
        @ConditionalOnMissingBean(kr.co.hectofinancial.common.detection.rule.RuleProvider.class)
        JdbcRuleProvider detectionJdbcRuleProvider(DetectionDatabase db, DetectionProperties props,
                DetectionScheduler scheduler, DetectionActivation activation) {
            return new JdbcRuleProvider(db.dataSource(), db.tables(), new PropertiesRuleProvider(props), scheduler,
                    props.getSchedule().getRuleRefreshMs(), activation);
        }
    }

    @Bean
    @ConditionalOnBean(JdbcRuleProvider.class)
    @ConditionalOnMissingBean
    RuleAdminService detectionRuleAdminService(DetectionDatabase db, JdbcRuleProvider provider,
            CompositeAlertNotifier alert) {
        return new RuleAdminService(db.dataSource(), db.tables(), provider, alert, db.ids());
    }
}
