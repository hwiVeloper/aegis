package com.example.detection.config;

import com.example.detection.block.BlockRedisWriter;
import com.example.detection.block.BlockRepository;
import com.example.detection.block.BlockService;
import com.example.detection.block.BlockSyncJob;
import com.example.detection.block.SystemBlockWriter;
import com.example.detection.engine.BlockRecorder;
import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.evidence.EvidenceFallbackLog;
import com.example.detection.evidence.FallbackBlock;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.ops.DetectionScheduler;
import com.example.detection.ops.RedisJobLock;
import java.time.Clock;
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
 * Block history, manual block/release and Oracle-to-Redis sync (R26). Needs both a {@link DataSource} and the
 * detection Redis nodes; runs before the log-only fallbacks (R15) so {@link BlockService} is the
 * {@link BlockRecorder} whenever it can be.
 */
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class, DetectionEvidenceAutoConfiguration.class}, before = DetectionFallbackAutoConfiguration.class)
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
@ConditionalOnBean({DataSource.class, DetectionRedisNodes.class})
public class DetectionBlockAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    BlockRepository detectionBlockRepository(DataSource dataSource, ObjectProvider<Clock> clock) {
        return new BlockRepository(dataSource, clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean
    BlockRedisWriter detectionBlockRedisWriter(DetectionRedisNodes nodes, DetectionProperties props) {
        return new BlockRedisWriter(nodes, props.getRedis().getKeyPrefix(), blockTimeoutMs(props));
    }

    @Bean
    @ConditionalOnMissingBean
    RedisJobLock detectionRedisJobLock(DetectionRedisNodes nodes, DetectionProperties props) {
        return new RedisJobLock(nodes, props.getRedis().getKeyPrefix(),
                DetectionAutoConfiguration.serverId(props), blockTimeoutMs(props));
    }

    /**
     * R37: SYSTEM block rows are written off the request thread; overflow, failures and shutdown leftovers go to the
     * evidence fallback file as BLOCK lines (reimported by every server's reimport job, R38).
     */
    @Bean
    @ConditionalOnMissingBean
    SystemBlockWriter detectionSystemBlockWriter(DetectionProperties props,
            ObjectProvider<EvidenceFallbackLog> fallbackLog, DetectionAlertNotifier alert) {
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
            DetectionAlertNotifier alert, ObjectProvider<Clock> clock, DetectionProperties props,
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
