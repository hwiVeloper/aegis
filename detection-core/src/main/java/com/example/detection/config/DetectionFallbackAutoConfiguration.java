package com.example.detection.config;

import com.example.detection.engine.BlockRecorder;
import com.example.detection.engine.DetectionEventSink;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.ops.LoggingAlertNotifier;
import com.example.detection.rule.PropertiesRuleProvider;
import com.example.detection.rule.RuleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

/**
 * Log-only stand-ins. Runs after {@link DetectionAutoConfiguration}; real beans in other auto-configurations must be
 * declared {@code before = DetectionFallbackAutoConfiguration.class} so these never pre-empt them.
 */
@AutoConfiguration(after = DetectionAutoConfiguration.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
public class DetectionFallbackAutoConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionFallbackAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    RuleProvider detectionRuleProvider(DetectionProperties props) {
        return new PropertiesRuleProvider(props);
    }

    @Bean
    @ConditionalOnMissingBean
    DetectionEventSink detectionEventSink() {
        return e -> LOG.debug("detection event {}", e);
    }

    @Bean
    @ConditionalOnMissingBean
    BlockRecorder detectionBlockRecorder() {
        return (d, subject, stage, cause, ttlMs) ->
                LOG.info("system block dimension={} subject={} stage={} cause={} ttlMs={}", d, subject, stage,
                        cause, ttlMs);
    }

    @Bean
    @ConditionalOnMissingBean
    DetectionAlertNotifier detectionAlertNotifier() {
        return new LoggingAlertNotifier();
    }
}
