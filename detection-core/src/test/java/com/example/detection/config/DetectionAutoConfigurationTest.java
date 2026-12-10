package com.example.detection.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.example.detection.engine.BlockRecorder;
import com.example.detection.engine.DetectionEngine;
import com.example.detection.engine.DetectionEventSink;
import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.web.PostAuthDetectionInterceptor;
import com.example.detection.web.PreAuthDetectionFilter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

class DetectionAutoConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    static class NodesConfig {
        @Bean
        DetectionRedisNodes nodes() {
            return mock(DetectionRedisNodes.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class HostSink {
        static final DetectionEventSink SINK = e -> { };

        @Bean
        DetectionEventSink hostSink() {
            return SINK;
        }
    }

    private final ApplicationContextRunner base = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class))
            .withPropertyValues("detection.hmac-secret=s3cret");

    private final WebApplicationContextRunner web = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class))
            .withPropertyValues("detection.hmac-secret=s3cret");

    @Test
    void withNodes_createsEngine() {
        base.withUserConfiguration(NodesConfig.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
            assertThat(ctx).doesNotHaveBean(PreAuthDetectionFilter.class);
        });
    }

    @Test
    void withNodes_servlet_createsFilterAndInterceptor() {
        web.withUserConfiguration(NodesConfig.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
            assertThat(ctx).hasSingleBean(PostAuthDetectionInterceptor.class);
            assertThat(ctx).hasBean("detectionWebConfigurer");
            assertThat(ctx.getBean(WebMvcConfigurer.class)).isNotNull();
            @SuppressWarnings("unchecked")
            FilterRegistrationBean<PreAuthDetectionFilter> reg = ctx.getBean("detectionPreAuthFilter",
                    FilterRegistrationBean.class);
            assertThat(reg.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE + 10);
        });
    }

    @Test
    void filterOrder_isConfigurable() {
        web.withUserConfiguration(NodesConfig.class).withPropertyValues("detection.web.filter-order=-5")
                .run(ctx -> assertThat(ctx.getBean("detectionPreAuthFilter", FilterRegistrationBean.class)
                        .getOrder()).isEqualTo(-5));
    }

    @Test
    void withoutNodes_noEngineNoWebHooks() {
        web.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(DetectionEngine.class);
            assertThat(ctx).doesNotHaveBean("detectionPreAuthFilter");
            assertThat(ctx).doesNotHaveBean(PostAuthDetectionInterceptor.class);
        });
    }

    @Test
    void disabled_createsNothing() {
        web.withUserConfiguration(NodesConfig.class).withPropertyValues("detection.enabled=false").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(DetectionEngine.class);
            assertThat(ctx).doesNotHaveBean("detectionPreAuthFilter");
            assertThat(ctx).doesNotHaveBean(DetectionProperties.class);
        });
    }

    @Test
    void hostBeans_overrideFallbacks() {
        base.withUserConfiguration(NodesConfig.class, HostSink.class).run(ctx -> {
            assertThat(ctx.getBean(DetectionEventSink.class)).isSameAs(HostSink.SINK);
            assertThat(ctx).hasSingleBean(BlockRecorder.class);
        });
    }

    @Test
    void scriptExecutor_shutDownOnClose() {
        java.util.concurrent.ExecutorService[] holder = new java.util.concurrent.ExecutorService[1];
        base.withUserConfiguration(NodesConfig.class).run(ctx -> {
            holder[0] = ctx.getBean(DetectionAutoConfiguration.ScriptExecutorLifecycle.class).executor();
            assertThat(holder[0].isShutdown()).isFalse();
        });
        assertThat(holder[0].isShutdown()).isTrue();
    }
}
