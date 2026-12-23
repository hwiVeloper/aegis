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
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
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

    static final List<String> LABELS_SEEN = new CopyOnWriteArrayList<>();

    /** A service notifier that overrides only the labelled methods. */
    @Configuration(proxyBeanMethods = false)
    static class LabelHost {
        @Bean
        DetectionAlertNotifier labelHost() {
            return new DetectionAlertNotifier() {
                @Override
                public void detected(DetectionEvent event, String subjectLabel) {
                    LABELS_SEEN.add("detected:" + event.eventId() + ":" + subjectLabel);
                }

                @Override
                public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause,
                        String subjectLabel) {
                    LABELS_SEEN.add("block:" + subjectHash + ":" + subjectLabel);
                }
            };
        }
    }

    static final List<String> RULES_SEEN = new CopyOnWriteArrayList<>();

    /** One service notifier per ruleChanged variant. */
    @Configuration(proxyBeanMethods = false)
    static class RuleHosts {
        @Bean
        DetectionAlertNotifier detailedRuleHost() {
            return new DetectionAlertNotifier() {
                @Override
                public void ruleChanged(RuleDefinition before, RuleDefinition after, String operator, String reason) {
                    RULES_SEEN.add("detailed:" + after.id() + ":" + before.threshold() + "->" + after.threshold()
                            + ":" + operator + ":" + reason);
                }
            };
        }

        @Bean
        DetectionAlertNotifier legacyRuleHost() {
            return new DetectionAlertNotifier() {
                @Override
                public void ruleChanged(RuleId id, String operator) {
                    RULES_SEEN.add("legacy:" + id + ":" + operator);
                }
            };
        }
    }

    static final List<String> HOST_CREATED_ON = new CopyOnWriteArrayList<>();
    static final List<String> INACTIVE_SEEN = new CopyOnWriteArrayList<>();
    static final List<String> AFTER_DESTROY = new CopyOnWriteArrayList<>();

    /**
     * Raises an alert while the context is still starting (like the startup table check) and gives the alert thread
     * time to act before the host notifier below is created. Being registered first, it also makes the alert beans
     * exist before the host notifier.
     */
    @Configuration(proxyBeanMethods = false)
    static class EarlyAlertThenHost {
        @Bean
        Object earlyRaiser(CompositeAlertNotifier alert) throws InterruptedException {
            alert.detectionInactive("early");
            Thread.sleep(500);
            return new Object();
        }

        @Bean
        DetectionAlertNotifier lateHost() {
            HOST_CREATED_ON.add(Thread.currentThread().getName());
            return new DetectionAlertNotifier() {
                @Override
                public void detectionInactive(String reason) {
                    INACTIVE_SEEN.add(reason);
                }
            };
        }
    }

    static final List<String> PARENT_INACTIVE_SEEN = new CopyOnWriteArrayList<>();

    /** A service notifier that lives only in the parent context. */
    @Configuration(proxyBeanMethods = false)
    static class ParentHost {
        @Bean
        DetectionAlertNotifier parentHost() {
            return new DetectionAlertNotifier() {
                @Override
                public void detectionInactive(String reason) {
                    PARENT_INACTIVE_SEEN.add(reason);
                }
            };
        }
    }

    /** Raises an alert while the child context is still starting; the child defines no notifier of its own. */
    @Configuration(proxyBeanMethods = false)
    static class EarlyAlertOnly {
        @Bean
        Object earlyRaiser(CompositeAlertNotifier alert) {
            alert.detectionInactive("early-child");
            return new Object();
        }
    }

    /** Created after the alert beans, so it would be destroyed before them without a registered dependency. */
    static class SlowDisposableHost implements DetectionAlertNotifier, org.springframework.beans.factory.DisposableBean {
        private volatile boolean destroyed;

        @Override
        public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
            if (destroyed) {
                AFTER_DESTROY.add(subjectHash);
            }
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            BLOCK_SEEN.add(subjectHash);
        }

        @Override
        public void destroy() {
            destroyed = true;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class AlertBeansFirstThenDisposableHost {
        @Bean
        Object alertUser(CompositeAlertNotifier alert) {
            return new Object();
        }

        @Bean
        SlowDisposableHost disposableHost() {
            return new SlowDisposableHost();
        }
    }

    /** A service notifier that extends the library's logging one: still a service notifier. */
    static class LoggingSubclassHost extends LoggingAlertNotifier {
        @Override
        public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
            BLOCK_SEEN.add("sub:" + subjectHash);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class LoggingSubclass {
        @Bean
        LoggingSubclassHost loggingSubclassHost() {
            return new LoggingSubclassHost();
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                    DetectionFallbackAutoConfiguration.class))
            .withPropertyValues("aegis.hmac-secret=s3cret")
            .withUserConfiguration(NodesConfig.class);

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Logger logger;

    @BeforeEach
    void attach() {
        DETECTED_SEEN.clear();
        BLOCK_SEEN.clear();
        THREADS.clear();
        HOST_CREATED_ON.clear();
        INACTIVE_SEEN.clear();
        AFTER_DESTROY.clear();
        PARENT_INACTIVE_SEEN.clear();
        LABELS_SEEN.clear();
        RULES_SEEN.clear();
        logger =(Logger) LoggerFactory.getLogger("aegis.alert");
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
            // detected is DEBUG on the logging notifier (the evidence itself is persisted), so not on INFO
            assertThat(logs()).noneSatisfy(m -> assertThat(m).contains("detected rule=R01"));
        });
    }

    @Test
    void labelledAlerts_reachHostsThatOverrideTheNewMethods() {
        runner.withUserConfiguration(LabelHost.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.detected(event(), "cust-1");
            alert.blockStarted(Dimension.USER, "h1", Stage.TEMP_BLOCK, RuleId.R01, "cust-1");
            await().atMost(10, TimeUnit.SECONDS).until(() -> LABELS_SEEN.size() == 2);
            assertThat(LABELS_SEEN).containsExactly("detected:e1:cust-1", "block:h1:cust-1");
        });
    }

    @Test
    void unlabelledAlerts_reachLabelHostsWithNullLabel() {
        runner.withUserConfiguration(LabelHost.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.detected(event());
            alert.blockStarted(Dimension.USER, "h1", Stage.TEMP_BLOCK, RuleId.R01);
            await().atMost(10, TimeUnit.SECONDS).until(() -> LABELS_SEEN.size() == 2);
            assertThat(LABELS_SEEN).containsExactly("detected:e1:null", "block:h1:null");
        });
    }

    @Test
    void labelledAlerts_stillReachLegacyHosts() {
        runner.withUserConfiguration(TwoHosts.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.detected(event(), "cust-1");
            alert.blockStarted(Dimension.IP, "9.9.9.9", Stage.LONG_BLOCK, RuleId.R02, "cust-1");
            await().atMost(10, TimeUnit.SECONDS).until(() -> DETECTED_SEEN.size() == 1 && BLOCK_SEEN.size() == 1);
            assertThat(DETECTED_SEEN).containsExactly("e1");
            assertThat(BLOCK_SEEN).containsExactly("IP:9.9.9.9:LONG_BLOCK");
        });
    }

    @Test
    void labelledAlerts_neverReachTheAlertLog() {
        logger.setLevel(Level.DEBUG);
        runner.withUserConfiguration(LabelHost.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.detected(event(), "cust-secret-1");
            alert.blockStarted(Dimension.USER, "h1", Stage.TEMP_BLOCK, RuleId.R01, "cust-secret-1");
            await().atMost(10, TimeUnit.SECONDS).until(() -> LABELS_SEEN.size() == 2);
            assertThat(logs()).anySatisfy(m -> assertThat(m).contains("block started").contains("h1"));
            assertThat(logs()).noneSatisfy(m -> assertThat(m).contains("cust-secret-1"));
        });
    }

    @Test
    void ruleChange_reachesDetailedAndLegacyHosts_andIsLoggedOnce() {
        runner.withUserConfiguration(RuleHosts.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.ruleChanged(new RuleDefinition(RuleId.R01, true, RuleMode.MONITOR, 10, 1, null),
                    new RuleDefinition(RuleId.R01, true, RuleMode.MONITOR, 20, 1, null), "op1", "tune");
            await().atMost(10, TimeUnit.SECONDS).until(() -> RULES_SEEN.size() == 2);
            assertThat(RULES_SEEN).containsExactlyInAnyOrder("detailed:R01:10->20:op1:tune", "legacy:R01:op1");
            assertThat(logs()).filteredOn(m -> m.contains("rule changed")).hasSize(1).first().asString()
                    .contains("rule=R01").contains("operator=op1");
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
    void alertRaisedDuringStartup_waitsForStartup_hostNotCreatedOnAlertThread() {
        runner.withUserConfiguration(EarlyAlertThenHost.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            await().atMost(10, TimeUnit.SECONDS).until(() -> INACTIVE_SEEN.size() == 1);
            assertThat(INACTIVE_SEEN).containsExactly("early");
            assertThat(HOST_CREATED_ON).hasSize(1).doesNotContain("aegis-alert");
        });
    }

    @Test
    void alertRaisedDuringStartup_reachesNotifierDefinedOnlyInParentContext() {
        try (org.springframework.context.annotation.AnnotationConfigApplicationContext parent =
                new org.springframework.context.annotation.AnnotationConfigApplicationContext(ParentHost.class)) {
            runner.withParent(parent).withUserConfiguration(EarlyAlertOnly.class).run(ctx -> {
                assertThat(ctx).hasNotFailed();
                await().atMost(10, TimeUnit.SECONDS).until(() -> PARENT_INACTIVE_SEEN.size() == 1);
                assertThat(PARENT_INACTIVE_SEEN).containsExactly("early-child");
            });
        }
    }

    @Test
    void closingTheContext_drainsBeforeServiceNotifiersAreDestroyed() {
        runner.withUserConfiguration(AlertBeansFirstThenDisposableHost.class).run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            for (int i = 0; i < 20; i++) {
                alert.blockStarted(Dimension.USER, "h" + i, Stage.TEMP_BLOCK, RuleId.R01);
            }
            ctx.close();
            assertThat(BLOCK_SEEN).hasSize(20);
            assertThat(AFTER_DESTROY).isEmpty();
        });
    }

    @Test
    void noServiceNotifier_noAlertTask_noAlertThread() {
        runner.run(ctx -> {
            CompositeAlertNotifier alert = ctx.getBean(CompositeAlertNotifier.class);
            alert.blockStarted(Dimension.USER, "h1", Stage.TEMP_BLOCK, RuleId.R01);
            alert.detected(event());
            assertThat(ctx.getBean(AsyncAlertDispatcher.class).taskCount()).isZero();
        });
    }

    @Test
    void serviceNotifierExtendingLoggingNotifier_isCalled() {
        runner.withUserConfiguration(LoggingSubclass.class).run(ctx -> {
            ctx.getBean(CompositeAlertNotifier.class).blockStarted(Dimension.USER, "h1", Stage.TEMP_BLOCK,
                    RuleId.R01);
            await().atMost(10, TimeUnit.SECONDS).until(() -> BLOCK_SEEN.contains("sub:h1"));
        });
    }

    @Test
    void properties_defaults_andOverride() {
        runner.run(ctx -> {
            var cfg = ctx.getBean(kr.co.hectofinancial.common.detection.config.DetectionProperties.class).getAlert();
            assertThat(cfg.getQueueCapacity()).isEqualTo(1000);
            assertThat(cfg.getShutdownWaitMs()).isEqualTo(5000);
        });
        runner.withPropertyValues("aegis.alert.queue-capacity=7", "aegis.alert.shutdown-wait-ms=11")
                .run(ctx -> {
                    var cfg = ctx.getBean(kr.co.hectofinancial.common.detection.config.DetectionProperties.class)
                            .getAlert();
                    assertThat(cfg.getQueueCapacity()).isEqualTo(7);
                    assertThat(cfg.getShutdownWaitMs()).isEqualTo(11);
                });
    }
}
