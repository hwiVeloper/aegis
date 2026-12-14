package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.block.BlockRedisWriter;
import kr.co.hectofinancial.common.detection.block.BlockRepository;
import kr.co.hectofinancial.common.detection.block.BlockService;
import kr.co.hectofinancial.common.detection.block.BlockSyncJob;
import kr.co.hectofinancial.common.detection.block.SystemBlockWriter;
import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.engine.DetectionKeyPrefix;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.evidence.EvidenceFallbackLog;
import kr.co.hectofinancial.common.detection.evidence.FallbackBlock;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import java.time.Clock;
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
 * Block history, manual block/release and Oracle-to-Redis sync (R26). Needs both a {@link DetectionDatabase} and the
 * detection Redis nodes; runs before the log-only fallbacks (R15) so {@link BlockService} is the
 * {@link BlockRecorder} whenever it can be.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class, DetectionJdbcAutoConfiguration.class,
        DetectionEvidenceAutoConfiguration.class}, before = DetectionFallbackAutoConfiguration.class)
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "aegis", name = "enabled", matchIfMissing = true)
@ConditionalOnBean({DetectionDatabase.class, DetectionRedisNodes.class})
public class DetectionBlockAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    BlockRepository detectionBlockRepository(DetectionDatabase db, ObjectProvider<Clock> clock) {
        return new BlockRepository(db.dataSource(), db.tables(), clock.getIfAvailable(Clock::systemUTC), db.ids());
    }

    @Bean
    @ConditionalOnMissingBean
    BlockRedisWriter detectionBlockRedisWriter(DetectionRedisNodes nodes, DetectionKeyPrefix prefix,
            DetectionProperties props) {
        return new BlockRedisWriter(nodes, prefix.value(), blockTimeoutMs(props));
    }

    @Bean
    @ConditionalOnMissingBean
    RedisJobLock detectionRedisJobLock(DetectionRedisNodes nodes, DetectionKeyPrefix prefix,
            DetectionProperties props) {
        return new RedisJobLock(nodes, prefix.value(),
                DetectionAutoConfiguration.serverId(props), blockTimeoutMs(props));
    }

    /**
     * R37: SYSTEM block rows are written off the request thread; overflow, failures and shutdown leftovers go to the
     * evidence fallback file as BLOCK lines (reimported by every server's reimport job, R38).
     */
    @Bean
    @ConditionalOnMissingBean
    SystemBlockWriter detectionSystemBlockWriter(DetectionProperties props,
            ObjectProvider<EvidenceFallbackLog> fallbackLog, CompositeAlertNotifier alert) {
        EvidenceFallbackLog log = fallbackLog.getIfAvailable();
        return new SystemBlockWriter(props.getEvidence().getBlockQueueCapacity(),
                SystemBlockWriter.DEFAULT_SHUTDOWN_WAIT_MS, block -> {
                    if (log == null) {
                        throw new IllegalStateException("no evidence fallback file configured");
                    }
                    log.writeBlock(FallbackBlock.of(block.dimension(), block.subjectHash(), block.blockType(),
                            block.causeRule(), block.startedAt(), block.expiresAt()));
                    try {
                        alert.evidenceFallback(1, "SYSTEM_BLOCK");
                    } catch (RuntimeException ignored) {
                        // the alert is best-effort; the line is already on disk
                    }
                });
    }

    @Bean
    @ConditionalOnMissingBean(BlockRecorder.class)
    BlockService detectionBlockService(BlockRepository repository, BlockRedisWriter writer,
            CompositeAlertNotifier alert, ObjectProvider<Clock> clock, DetectionProperties props,
            SystemBlockWriter systemBlocks) {
        return new BlockService(repository, writer, alert, clock.getIfAvailable(Clock::systemUTC),
                props.getEscalation().getLongBlockSeconds(), systemBlocks);
    }

    @Bean
    @ConditionalOnMissingBean
    BlockSyncJob detectionBlockSyncJob(BlockRepository repository, BlockRedisWriter writer, RedisJobLock lock,
            ObjectProvider<Clock> clock, DetectionProperties props, DetectionScheduler scheduler) {
        return new BlockSyncJob(repository, writer, lock, clock.getIfAvailable(Clock::systemUTC),
                props.getEscalation().getLongBlockSeconds(), props.getSchedule().getBlockSyncMs(), scheduler);
    }

    /** R28: reuse the node timeout setting, but never below 500 ms (block writes are not on the request path). */
    static long blockTimeoutMs(DetectionProperties props) {
        return Math.max(500, props.getRedis().getNodeTimeoutMs());
    }
}
