package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.block.BlockRedisWriter;
import kr.co.hectofinancial.common.detection.block.BlockService;
import kr.co.hectofinancial.common.detection.block.BlockSyncJob;
import kr.co.hectofinancial.common.detection.block.BlockTestSupport;
import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class DetectionBlockAutoConfigurationTest {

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
    static class HostRecorder {
        @Bean
        BlockRecorder hostRecorder() {
            return (d, s, st, c, t) -> { };
        }
    }

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class,
                        DetectionRuleAutoConfiguration.class, DetectionBlockAutoConfiguration.class,
                        DetectionFallbackAutoConfiguration.class))
                .withPropertyValues("detection.hmac-secret=s3cret");
    }

    @Test
    void withDataSourceAndNodes_recorderIsBlockService() {
        runner().withUserConfiguration(Ds.class, Nodes.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(BlockRecorder.class);
            assertThat(ctx.getBean(BlockRecorder.class)).isInstanceOf(BlockService.class);
            assertThat(ctx).hasSingleBean(BlockSyncJob.class);
            assertThat(ctx).hasSingleBean(BlockRedisWriter.class);
            assertThat(ctx).hasSingleBean(RedisJobLock.class);
            // R37: SYSTEM rows are written off the request thread
            assertThat(ctx.getBean(kr.co.hectofinancial.common.detection.block.SystemBlockWriter.class).isAsync()).isTrue();
        });
    }

    @Test
    void withoutDataSource_fallbackRecorder() {
        runner().withUserConfiguration(Nodes.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(BlockRecorder.class);
            assertThat(ctx.getBean(BlockRecorder.class)).isNotInstanceOf(BlockService.class);
            assertThat(ctx).doesNotHaveBean(BlockService.class);
            assertThat(ctx).doesNotHaveBean(BlockSyncJob.class);
        });
    }

    @Test
    void withoutNodes_fallbackRecorder() {
        runner().withUserConfiguration(Ds.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(BlockRecorder.class)).isNotInstanceOf(BlockService.class);
            assertThat(ctx).doesNotHaveBean(BlockService.class);
        });
    }

    @Test
    void hostRecorder_isRespected() {
        runner().withUserConfiguration(Ds.class, Nodes.class, HostRecorder.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(BlockRecorder.class)).isSameAs(ctx.getBean("hostRecorder"));
            assertThat(ctx).doesNotHaveBean(BlockService.class);
        });
    }

    @Test
    void disabled_noBlockBeans() {
        runner().withUserConfiguration(Ds.class, Nodes.class).withPropertyValues("detection.enabled=false")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(BlockService.class));
    }
}
