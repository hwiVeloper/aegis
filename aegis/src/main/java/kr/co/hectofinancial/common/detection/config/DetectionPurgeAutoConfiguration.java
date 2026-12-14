package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.admin.AdminAuditRepository;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.ops.EvidencePurgeJob;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import java.time.Clock;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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
import org.springframework.context.annotation.Configuration;

/**
 * Retention purge of the EVENT table. Needs a {@link DetectionDatabase} and the cross-server {@link RedisJobLock}
 * (which in turn needs the detection Redis nodes); without the lock the job is not registered, because two servers
 * must never purge concurrently without coordination.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class, DetectionJdbcAutoConfiguration.class, DetectionBlockAutoConfiguration.class,
        DetectionAdminAutoConfiguration.class, DetectionFallbackAutoConfiguration.class})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "aegis", name = "enabled", matchIfMissing = true)
@ConditionalOnBean(DetectionDatabase.class)
public class DetectionPurgeAutoConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionPurgeAutoConfiguration.class);

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnBean(RedisJobLock.class)
    static class Purge {

        @Bean
        @ConditionalOnMissingBean
        EvidencePurgeJob detectionEvidencePurgeJob(DetectionDatabase db, RedisJobLock lock,
                ObjectProvider<AdminAuditRepository> auditBean, CompositeAlertNotifier alert,
                ObjectProvider<Clock> clockProvider, DetectionProperties props, DetectionScheduler scheduler) {
            Clock clock = clockProvider.getIfAvailable(Clock::systemUTC);
            // the admin API (and its audit repository) may be disabled or absent: audit through the same class
            AdminAuditRepository audit = auditBean.getIfAvailable(
                    () -> new AdminAuditRepository(db.dataSource(), db.tables(), alert, clock, db.ids()));
            return new EvidencePurgeJob(db.dataSource(), db.tables(), lock, audit, clock,
                    props.getEvidence().getRetentionDays(), props.getSchedule().getPurgeCron(), scheduler);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(RedisJobLock.class)
    static class NoLock {
        NoLock() {
            LOG.info("detection evidence purge not registered: no RedisJobLock bean (needs a DataSource and detection "
                    + "Redis nodes)");
        }
    }
}
