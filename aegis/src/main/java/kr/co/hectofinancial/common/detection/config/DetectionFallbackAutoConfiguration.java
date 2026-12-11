package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.rule.PropertiesRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

/**
 * Log-only stand-ins. Runs after {@link DetectionAutoConfiguration}; real beans in other auto-configurations must be
 * declared {@code before = DetectionFallbackAutoConfiguration.class} so these never pre-empt them.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = DetectionAutoConfiguration.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
public class DetectionFallbackAutoConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionFallbackAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    RuleProvider detectionRuleProvider(DetectionProperties props) {
        return new PropertiesRuleProvider(props);
    }

    /**
     * Without a {@code DetectionDatabase} the log is the only record of the evidence, so each event (one per rule
     * window, hashes only) is logged at INFO.
     */
    @Bean
    @ConditionalOnMissingBean
    DetectionEventSink detectionEventSink() {
        return e -> LOG.info("detection event (no evidence DB) {}", e);
    }

    /** One-time startup report: WARN when evidence has no database, failure for an unusable data-source name. */
    @Bean
    static DetectionDatabaseStartupReport detectionDatabaseStartupReport(ListableBeanFactory beans,
            ObjectProvider<DetectionProperties> props) {
        return new DetectionDatabaseStartupReport(beans, props);
    }

    @Bean
    @ConditionalOnMissingBean
    BlockRecorder detectionBlockRecorder() {
        return (d, subject, stage, cause, ttlMs) ->
                LOG.info("system block dimension={} subject={} stage={} cause={} ttlMs={}", d, subject, stage,
                        cause, ttlMs);
    }

    /** Without a DataSource there are no tables to check: detection is always active. */
    @Bean
    @ConditionalOnMissingBean
    DetectionActivation detectionActivation() {
        return new DetectionActivation();
    }
}
