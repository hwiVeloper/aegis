package com.example.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.admin.AdminAuditRepository;
import com.example.detection.block.BlockTestSupport;
import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.ops.DetectionMetrics;
import com.example.detection.ops.EvidencePurgeJob;
import com.example.detection.support.DbTestSupport;
import com.example.detection.support.RedisTestSupport;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class DetectionPurgeAutoConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    static class Ds {
        @Bean
        DataSource dataSource() {
            return DbTestSupport.dataSource();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Nodes {
        @Bean
        DetectionRedisNodes detectionRedisNodes() {
            return BlockTestSupport.nodes(RedisTestSupport.nodeA(), RedisTestSupport.nodeB());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Registry {
        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }
    }

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionEvidenceAutoConfiguration.class, DetectionRuleAutoConfiguration.class,
                        DetectionBlockAutoConfiguration.class, DetectionFallbackAutoConfiguration.class,
                        DetectionPurgeAutoConfiguration.class))
                .withPropertyValues("detection.hmac-secret=s3cret",
                        "detection.evidence.fallback-file=build/tmp/purge-autoconfig-fallback.log");
    }

    @Test
    void withDataSourceAndLock_purgeJobIsRegisteredWithPrivateAuditWriter() {
        runner().withUserConfiguration(Ds.class, Nodes.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(EvidencePurgeJob.class);
            assertThat(ctx).doesNotHaveBean(AdminAuditRepository.class);
        });
    }

    @Test
    void withoutRedis_purgeJobIsNotRegistered() {
        runner().withUserConfiguration(Ds.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(EvidencePurgeJob.class);
        });
    }

    @Test
    void withoutDataSource_purgeJobIsNotRegistered() {
        runner().withUserConfiguration(Nodes.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(EvidencePurgeJob.class);
        });
    }

    @Test
    void invalidRetentionFailsStartup() {
        runner().withUserConfiguration(Ds.class, Nodes.class).withPropertyValues("detection.evidence.retention-days=0")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void invalidCronFailsStartup() {
        runner().withUserConfiguration(Ds.class, Nodes.class).withPropertyValues("detection.schedule.purge-cron=nope")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void metricsUseTheContextRegistryWhenPresent() {
        runner().withUserConfiguration(Ds.class, Nodes.class, Registry.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            MeterRegistry registry = ctx.getBean(MeterRegistry.class);
            assertThat(ctx).hasSingleBean(DetectionMetrics.class);
            ctx.getBean(DetectionMetrics.class).redisNodeError("A");
            assertThat(registry.get("detection.redis.node.errors").tag("node", "A").counter().count()).isEqualTo(1);
            // the evidence writer's queue gauge lands in the same registry
            assertThat(registry.get("detection.evidence.queue.size").gauge().value()).isZero();
            // evidence diverted to the fallback file is counted through the real writer bean
            com.example.detection.evidence.AsyncEvidenceWriter writer =
                    ctx.getBean(com.example.detection.evidence.AsyncEvidenceWriter.class);
            writer.stop();
            writer.publish(new com.example.detection.evidence.DetectionEvent("e1", java.time.Instant.now(), "srv",
                    com.example.detection.core.Dimension.USER, "h", "10.0.0.1", null, null, null, null, null, "GET",
                    "/x", com.example.detection.core.RuleId.R01, com.example.detection.core.RuleMode.ENFORCE, 1.0,
                    1.0, com.example.detection.core.Stage.NORMAL, com.example.detection.core.Stage.WARN,
                    com.example.detection.core.Action.WARN, null, "t", null));
            assertThat(registry.get("detection.evidence.fallback").counter().count()).isEqualTo(1);
        });
    }

    @Test
    void metricsFallBackToPrivateRegistry() {
        runner().withUserConfiguration(Ds.class, Nodes.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(DetectionMetrics.class);
        });
    }
}
