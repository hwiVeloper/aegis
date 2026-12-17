package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.web.AegisUserCheck;
import kr.co.hectofinancial.common.detection.web.PostAuthDetectionInterceptor;
import kr.co.hectofinancial.common.detection.web.PreAuthDetectionFilter;
import jakarta.servlet.DispatcherType;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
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
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
            .withPropertyValues("aegis.hmac-secret=s3cret");

    private final WebApplicationContextRunner web = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
            .withPropertyValues("aegis.hmac-secret=s3cret");

    @Test
    void withNodes_createsEngine() {
        base.withUserConfiguration(NodesConfig.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
            assertThat(ctx).doesNotHaveBean(PreAuthDetectionFilter.class);
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class HostLabeler {
        static final kr.co.hectofinancial.common.detection.identity.SubjectLabeler LABELER = (d, v) -> "L:" + v;

        @Bean
        kr.co.hectofinancial.common.detection.identity.SubjectLabeler hostLabeler() {
            return LABELER;
        }
    }

    @Test
    void subjectLabelerBean_isUsedByTheEngine() {
        base.withUserConfiguration(NodesConfig.class, HostLabeler.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(org.springframework.test.util.ReflectionTestUtils.getField(ctx.getBean(DetectionEngine.class),
                    "labeler")).isSameAs(HostLabeler.LABELER);
        });
    }

    @Test
    void noSubjectLabelerBean_engineHasNoLabeler() {
        base.withUserConfiguration(NodesConfig.class).run(ctx -> assertThat(
                org.springframework.test.util.ReflectionTestUtils.getField(ctx.getBean(DetectionEngine.class),
                        "labeler")).isNull());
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
            assertThat(reg).extracting("dispatcherTypes").isEqualTo(java.util.EnumSet.of(DispatcherType.REQUEST));
        });
    }

    private final WebApplicationContextRunner webWithUserCheck = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                    DetectionFallbackAutoConfiguration.class, DetectionUserCheckAutoConfiguration.class))
            .withPropertyValues("aegis.hmac-secret=s3cret");

    @Test
    void userCheck_defaultsToInterceptor_andManualIsBound() {
        webWithUserCheck.withUserConfiguration(NodesConfig.class).run(ctx -> {
            assertThat(ctx).hasSingleBean(AegisUserCheck.class);
            assertThat(ctx.getBean(DetectionProperties.class).getWeb().getUserCheck())
                    .isEqualTo(DetectionProperties.UserCheck.INTERCEPTOR);
            assertThat(ctx.getBean(PostAuthDetectionInterceptor.class)).extracting("manualUserCheck").isEqualTo(false);
            assertThat(ctx.getBean(AegisUserCheck.class)).extracting("manual").isEqualTo(false);
        });
        webWithUserCheck.withUserConfiguration(NodesConfig.class).withPropertyValues("aegis.web.user-check=manual")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(PostAuthDetectionInterceptor.class)).extracting("manualUserCheck")
                            .isEqualTo(true);
                    assertThat(ctx.getBean(AegisUserCheck.class)).extracting("manual").isEqualTo(true);
                    assertThat(ctx.getBean(AegisUserCheck.class)).extracting("engine").isNotNull();
                });
    }

    /** A service that injects AegisUserCheck still starts when aegis has no engine or is switched off. */
    @Test
    void userCheck_isAnAllowingStandIn_withoutEngineOrWhenDisabled() {
        webWithUserCheck.run(ctx -> {
            assertThat(ctx).hasNotFailed().hasSingleBean(AegisUserCheck.class);
            assertThat(ctx.getBean(AegisUserCheck.class).check("ci").rejected()).isFalse();
            assertThat(ctx.getBean(AegisUserCheck.class)).extracting("engine").isNull();
        });
        webWithUserCheck.withUserConfiguration(NodesConfig.class).withPropertyValues("aegis.enabled=false")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed().hasSingleBean(AegisUserCheck.class);
                    assertThat(ctx).doesNotHaveBean(DetectionEngine.class);
                });
    }

    @Test
    void filterOrder_isConfigurable() {
        web.withUserConfiguration(NodesConfig.class).withPropertyValues("aegis.web.filter-order=-5")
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
        web.withUserConfiguration(NodesConfig.class).withPropertyValues("aegis.enabled=false").run(ctx -> {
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

    @AutoConfiguration(before = DetectionFallbackAutoConfiguration.class)
    static class RealSinkAutoConfig {
        static final DetectionEventSink SINK = e -> { };

        @Bean
        DetectionEventSink realSink() {
            return SINK;
        }
    }

    @Test
    void fallbacks_presentWhenNothingElseProvides() {
        base.withUserConfiguration(NodesConfig.class).run(ctx -> {
            assertThat(ctx).hasSingleBean(DetectionEventSink.class);
            assertThat(ctx).hasSingleBean(BlockRecorder.class);
            assertThat(ctx).hasSingleBean(kr.co.hectofinancial.common.detection.rule.RuleProvider.class);
            assertThat(ctx).hasSingleBean(kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier.class);
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
        });
    }

    @Test
    void realAutoConfigBeforeFallback_wins() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionFallbackAutoConfiguration.class, RealSinkAutoConfig.class))
                .withUserConfiguration(NodesConfig.class)
                .withPropertyValues("aegis.hmac-secret=s3cret")
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(DetectionEventSink.class);
                    assertThat(ctx.getBean(DetectionEventSink.class)).isSameAs(RealSinkAutoConfig.SINK);
                    assertThat(ctx).hasSingleBean(DetectionEngine.class);
                });
    }

    /**
     * R40: a host without Actuator, Bean Validation or an embedded Tomcat still gets every auto-configuration (the
     * library no longer brings those in; Actuator is referenced only by name for ordering).
     */
    @Test
    void loadsWithoutActuatorValidationOrTomcat() {
        new WebApplicationContextRunner()
                .withClassLoader(new org.springframework.boot.test.context.FilteredClassLoader(
                        "org.springframework.boot.actuate", "jakarta.validation", "org.hibernate.validator",
                        "org.apache.catalina", "org.apache.tomcat"))
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class,
                        DetectionEvidenceAutoConfiguration.class, DetectionRuleAutoConfiguration.class,
                        DetectionBlockAutoConfiguration.class, DetectionAdminAutoConfiguration.class,
                        DetectionPurgeAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
                .withUserConfiguration(NodesConfig.class)
                .withBean(javax.sql.DataSource.class, kr.co.hectofinancial.common.detection.support.DbTestSupport::dataSource)
                .withPropertyValues("aegis.hmac-secret=s3cret", "aegis.admin.api-key=k",
                        "aegis.evidence.fallback-file=build/tmp/r40/f.log", "aegis.evidence.reimport-ms=0")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(DetectionEngine.class);
                    assertThat(ctx).hasBean("detectionPreAuthFilter");
                    assertThat(ctx).hasSingleBean(kr.co.hectofinancial.common.detection.admin.DetectionAdminController.class);
                    assertThat(ctx).hasSingleBean(kr.co.hectofinancial.common.detection.block.BlockService.class);
                });
    }
}
