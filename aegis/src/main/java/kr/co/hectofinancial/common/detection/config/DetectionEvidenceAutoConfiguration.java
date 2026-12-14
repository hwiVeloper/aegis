package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.evidence.AsyncEvidenceWriter;
import kr.co.hectofinancial.common.detection.evidence.EvidenceFallbackLog;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.evidence.EvidenceReimporter;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.file.Path;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

/**
 * Database-backed evidence. Runs before the log-only fallbacks (R15) so the real sink always wins when a
 * {@link DetectionDatabase} exists (i.e. the host has a DataSource); without one the fallback sink stays in place.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionJdbcAutoConfiguration.class}, before = DetectionFallbackAutoConfiguration.class)
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "aegis", name = "enabled", matchIfMissing = true)
@ConditionalOnBean(DetectionDatabase.class)
public class DetectionEvidenceAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    EvidenceJdbcRepository detectionEvidenceRepository(DetectionDatabase db, DetectionProperties props) {
        return new EvidenceJdbcRepository(db.dataSource(), db.tables(), props.getEvidence().getQueryTimeoutSeconds(),
                java.time.Clock.systemUTC(), db.ids());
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
    @ConditionalOnMissingBean(kr.co.hectofinancial.common.detection.engine.DetectionEventSink.class)
    AsyncEvidenceWriter detectionEvidenceWriter(EvidenceJdbcRepository repo, EvidenceFallbackLog log,
            CompositeAlertNotifier alert, DetectionProperties props, ObjectProvider<DetectionMetrics> metrics,
            DetectionActivation activation) {
        return new AsyncEvidenceWriter(repo, log, alert, props.getEvidence(),
                metrics.getIfAvailable(() -> new DetectionMetrics(new SimpleMeterRegistry())), activation);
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
