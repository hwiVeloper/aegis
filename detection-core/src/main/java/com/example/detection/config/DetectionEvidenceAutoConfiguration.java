package com.example.detection.config;

import com.example.detection.evidence.AsyncEvidenceWriter;
import com.example.detection.evidence.EvidenceFallbackLog;
import com.example.detection.evidence.EvidenceJdbcRepository;
import com.example.detection.evidence.EvidenceReimporter;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.ops.DetectionMetrics;
import com.example.detection.ops.DetectionScheduler;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.file.Path;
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
 * Database-backed evidence. Runs before the log-only fallbacks (R15) so the real sink always wins when a
 * {@link DataSource} exists; without one the fallback sink stays in place.
 */
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class},
        before = DetectionFallbackAutoConfiguration.class)
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
@ConditionalOnBean(DataSource.class)
public class DetectionEvidenceAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    EvidenceJdbcRepository detectionEvidenceRepository(DataSource dataSource, DetectionProperties props) {
        return new EvidenceJdbcRepository(dataSource, props.getEvidence().getQueryTimeoutSeconds());
    }

    @Bean
    @ConditionalOnMissingBean
    EvidenceFallbackLog detectionEvidenceFallbackLog(DetectionProperties props) {
        String configured = props.getEvidence().getFallbackFile();
        String file = configured == null || configured.isBlank()
                ? "logs/detection-evidence-" + DetectionAutoConfiguration.serverId(props).replaceAll("[^A-Za-z0-9._-]", "_")
                        + ".log"
                : configured;
        return new EvidenceFallbackLog(Path.of(file), EvidenceFallbackLog.newObjectMapper());
    }

    /** Declared as AsyncEvidenceWriter so the SmartLifecycle is visible; also serves as the DetectionEventSink. */
    @Bean
    @ConditionalOnMissingBean(com.example.detection.engine.DetectionEventSink.class)
    AsyncEvidenceWriter detectionEvidenceWriter(EvidenceJdbcRepository repo, EvidenceFallbackLog log,
            DetectionAlertNotifier alert, DetectionProperties props, ObjectProvider<DetectionMetrics> metrics) {
        return new AsyncEvidenceWriter(repo, log, alert, props.getEvidence(),
                metrics.getIfAvailable(() -> new DetectionMetrics(new SimpleMeterRegistry())));
    }

    /**
     * R38: each server reimports its own fallback file (files are per server, so no lock) on the library scheduler;
     * the admin endpoint only reimports the server that receives the call.
     */
    @Bean
    @ConditionalOnMissingBean
    EvidenceReimporter detectionEvidenceReimporter(EvidenceFallbackLog log, EvidenceJdbcRepository repo,
            DetectionProperties props, ObjectProvider<DetectionScheduler> scheduler) {
        EvidenceReimporter reimporter = new EvidenceReimporter(log, repo, DetectionAutoConfiguration.serverId(props));
        long every = props.getEvidence().getReimportMs();
        DetectionScheduler s = scheduler.getIfAvailable();
        if (s != null && every > 0) {
            s.scheduleWithFixedDelay("evidence-reimport", reimporter::reimport, every);
        }
        return reimporter;
    }
}
