package com.example.detection.config;

import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.ops.DetectionScheduler;
import com.example.detection.rule.JdbcRuleProvider;
import com.example.detection.rule.PropertiesRuleProvider;
import com.example.detection.rule.RuleAdminService;
import com.fasterxml.jackson.databind.ObjectMapper;
import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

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

    @Bean
    @ConditionalOnMissingBean(com.example.detection.rule.RuleProvider.class)
    JdbcRuleProvider detectionJdbcRuleProvider(DataSource dataSource, DetectionProperties props,
            ObjectProvider<ObjectMapper> mapper, DetectionScheduler scheduler) {
        return new JdbcRuleProvider(dataSource, new PropertiesRuleProvider(props),
                mapper.getIfAvailable(ObjectMapper::new), scheduler, props.getSchedule().getRuleRefreshMs());
    }

    @Bean
    @ConditionalOnMissingBean
    RuleAdminService detectionRuleAdminService(DataSource dataSource, JdbcRuleProvider provider,
            ObjectProvider<ObjectMapper> mapper, DetectionAlertNotifier alert) {
        return new RuleAdminService(dataSource, provider, mapper.getIfAvailable(ObjectMapper::new), alert);
    }
}
