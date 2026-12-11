package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockito.Mockito.mock;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import kr.co.hectofinancial.common.detection.config.DetectionAutoConfiguration;
import kr.co.hectofinancial.common.detection.config.DetectionFallbackAutoConfiguration;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class AlertWiringTest {

    static final List<String> DETECTED_SEEN = new CopyOnWriteArrayList<>();
    static final List<String> BLOCK_SEEN = new CopyOnWriteArrayList<>();
    static final List<String> THREADS = new CopyOnWriteArrayList<>();

    @Configuration(proxyBeanMethods = false)
    static class NodesConfig {
        @Bean
        DetectionRedisNodes nodes() {
            return mock(DetectionRedisNodes.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class TwoHosts {
        @Bean
        DetectionAlertNotifier onlyDetected() {
            return new DetectionAlertNotifier() {
                @Override
                public void detected(DetectionEvent event) {
                    DETECTED_SEEN.add(event.eventId());
                    THREADS.add(Thread.currentThread().getName());
                }
            };
        }

        @Bean
        DetectionAlertNotifier onlyBlock() {
            return new DetectionAlertNotifier() {
                @Override
                public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
                    BLOCK_SEEN.add(d + ":" + subjectHash + ":" + stage);
                }
            };
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                    DetectionFallbackAutoConfiguration.class))
            .withPropertyValues("detection.hmac-secret=s3cret")
            .withUserConfiguration(NodesConfig.class);

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Logger logger;

    @BeforeEach
    void attach() {
        DETECTED_SEEN.clear();
        BLOCK_SEEN.clear();
        THREADS.clear();
        logger = (Logger) LoggerFactory.getLogger("detection.alert");
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.INFO);
    }

    @AfterEach
    void detach() {
        logger.detachAppender(appender);
    }

    private static DetectionEvent event() {
        return new DetectionEvent("e1", java.time.Instant.parse("2026-12-11T00:00:00Z"), "srv", Dimension.USER,
                "a".repeat(64), "1.2.3.4", "b".repeat(64), null, "ua", "GET", "/p", RuleId.R01,
                kr.co.hectofinancial.common.detection.core.RuleMode.MONITOR, 11.0, 10.0, Stage.NORMAL,
                Stage.NORMAL, kr.co.hectofinancial.common.detection.core.Action.MONITOR_ONLY, null, "t", null);
    }

    private List<String> logs() {
        return appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    @Test
    void noServiceBean_logsOnly_noError() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasBean("detectionAlertNotifier");
            assertThat(ctx).hasSingleBean(DetectionAlertNotifier.class);
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
            ctx.getBean(CompositeAlertNotifier.class).blockStarted(Dimension.USER, "h1", Stage.TEMP_BLOCK, RuleId.R01);
            assertThat(logs()).anySatisfy(m -> assertThat(m).contains("block started").contains("h1"));
        });
    }

    @Test
    void twoServiceBeans_eachGetsOnlyItsOwn_logStillWritten_libraryBeanKept() {
        runner.withUserConfiguration(TwoHosts.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            // the library's own bean is still there and the engine (which injects it) was built without ambiguity
            assertThat(ctx).hasBean("detectionAlertNotifier");
            assertThat(ctx.getBean("detectionAlertNotifier")).isInstanceOf(CompositeAlertNotifier.class);
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
            assertThat(ctx.getBeansOfType(DetectionAlertNotifier.class)).hasSize(3);

            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.detected(event());
            alert.blockStarted(Dimension.IP, "9.9.9.9", Stage.LONG_BLOCK, RuleId.R02);

            await().atMost(10, TimeUnit.SECONDS).until(() -> DETECTED_SEEN.size() == 1 && BLOCK_SEEN.size() == 1);
            assertThat(DETECTED_SEEN).containsExactly("e1");
            assertThat(BLOCK_SEEN).containsExactly("IP:9.9.9.9:LONG_BLOCK");
            assertThat(THREADS).containsExactly("aegis-alert");
            assertThat(logs()).anySatisfy(m -> assertThat(m).contains("block started").contains("9.9.9.9"));
            assertThat(logs()).anySatisfy(m -> assertThat(m).contains("detected rule=R01"));
        });
    }

    @Test
    void closingTheContext_drainsQueuedServiceAlerts() {
        runner.withUserConfiguration(TwoHosts.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            for (int i = 0; i < 20; i++) {
                alert.blockStarted(Dimension.USER, "h" + i, Stage.TEMP_BLOCK, RuleId.R01);
            }
            ctx.close();
            assertThat(BLOCK_SEEN).hasSize(20);
        });
    }

    @Test
    void properties_defaults_andOverride() {
        runner.run(ctx -> {
            var cfg = ctx.getBean(kr.co.hectofinancial.common.detection.config.DetectionProperties.class).getAlert();
            assertThat(cfg.getQueueCapacity()).isEqualTo(1000);
            assertThat(cfg.getShutdownWaitMs()).isEqualTo(5000);
        });
        runner.withPropertyValues("detection.alert.queue-capacity=7", "detection.alert.shutdown-wait-ms=11")
                .run(ctx -> {
                    var cfg = ctx.getBean(kr.co.hectofinancial.common.detection.config.DetectionProperties.class)
                            .getAlert();
                    assertThat(cfg.getQueueCapacity()).isEqualTo(7);
                    assertThat(cfg.getShutdownWaitMs()).isEqualTo(11);
                });
    }
}
