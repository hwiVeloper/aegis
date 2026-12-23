package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.BeanNameAware;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;

/**
 * The one alert bean the library itself uses ({@code detectionAlertNotifier}); library classes inject this concrete
 * type, so host beans of {@link DetectionAlertNotifier} can neither make injection ambiguous nor replace it.
 *
 * <p>Every alert is logged synchronously (the logging notifier is cheap and throttled) and then handed to the
 * {@link AsyncAlertDispatcher}, whose thread calls every service-defined {@link DetectionAlertNotifier} bean. Those
 * beans are resolved once on the starting thread when every singleton exists ({@link #afterSingletonsInstantiated});
 * an alert raised before that (the startup table check) waits on the alert thread, at most
 * {@value #STARTUP_WAIT_MS} ms, for that list, so no service bean is ever created on the alert thread or a request
 * thread. When the context has no service notifier, nothing is queued and the alert thread is never started. Each
 * service notifier is registered as depending on the dispatcher, so the dispatcher drains its queue on shutdown
 * before any service notifier is destroyed.
 */
public class CompositeAlertNotifier implements DetectionAlertNotifier, SmartInitializingSingleton, BeanFactoryAware,
        BeanNameAware {

    /** How long an alert raised during startup waits for the service notifiers to be resolved. */
    static final long STARTUP_WAIT_MS = 30_000;

    private static final Logger LOG = LoggerFactory.getLogger(CompositeAlertNotifier.class);

    private final LoggingAlertNotifier logging;
    private final AsyncAlertDispatcher dispatcher;
    private final ObjectProvider<DetectionAlertNotifier> beans;
    /** Released once {@link #hosts} is final; alert tasks wait on it. */
    private final CountDownLatch resolved = new CountDownLatch(1);
    /** Set once on the starting thread after all singletons exist; the alert thread reads it after {@link #resolved}. */
    private volatile List<DetectionAlertNotifier> hosts = List.of();
    /** Before {@link #resolved}: whether any other bean definition of the notifier type exists (unknown: true). */
    private volatile boolean hostDefinitions = true;
    private ConfigurableListableBeanFactory factory;
    private String beanName;

    public CompositeAlertNotifier(LoggingAlertNotifier logging, AsyncAlertDispatcher dispatcher,
            ObjectProvider<DetectionAlertNotifier> beans) {
        this.logging = logging;
        this.dispatcher = dispatcher;
        this.beans = beans;
    }

    @Override
    public void setBeanName(String name) {
        this.beanName = name;
    }

    /**
     * Bean definitions are complete here, so "no service notifier at all" is known before any alert. Ancestor contexts
     * count too: {@link #lookup()} also finds notifiers defined only in a parent context.
     */
    @Override
    public void setBeanFactory(BeanFactory beanFactory) {
        if (beanFactory instanceof ConfigurableListableBeanFactory f) {
            factory = f;
            hostDefinitions = Arrays.stream(BeanFactoryUtils.beanNamesForTypeIncludingAncestors(f,
                            DetectionAlertNotifier.class, true, false))
                    .anyMatch(n -> !n.equals(beanName));
        }
    }

    /**
     * Resolves the service notifiers on the starting thread (never a request thread, never racing context close), so
     * their construction stays off the alert thread, then releases the alerts waiting for them.
     */
    @Override
    public void afterSingletonsInstantiated() {
        try {
            List<DetectionAlertNotifier> list = lookup();
            hosts = list;
            outliveDispatcher(list);
        } catch (RuntimeException e) {
            LOG.warn("service alert notifiers could not be resolved at startup: {}", e.toString());
        } finally {
            resolved.countDown();
        }
    }

    /** Service notifiers only: neither this bean nor a plain {@link LoggingAlertNotifier} (subclasses are kept). */
    private List<DetectionAlertNotifier> lookup() {
        return beans.orderedStream()
                .filter(n -> !(n instanceof CompositeAlertNotifier) && n.getClass() != LoggingAlertNotifier.class)
                .toList();
    }

    /**
     * Makes every service notifier bean of this context depend on the dispatcher, so it is destroyed only after the
     * drain. Notifiers of a parent context are not registered (only local beans are looked at): a parent outlives its
     * children, so they are still alive while this context's dispatcher drains.
     */
    private void outliveDispatcher(List<DetectionAlertNotifier> list) {
        if (factory == null || list.isEmpty()) {
            return;
        }
        Map<String, AsyncAlertDispatcher> dispatchers = factory.getBeansOfType(AsyncAlertDispatcher.class, false,
                false);
        Map<String, DetectionAlertNotifier> notifiers = factory.getBeansOfType(DetectionAlertNotifier.class, false,
                false);
        dispatchers.forEach((dispatcherName, d) -> {
            if (d != dispatcher) {
                return;
            }
            notifiers.forEach((hostName, n) -> {
                if (list.stream().anyMatch(h -> h == n)) {
                    factory.registerDependentBean(hostName, dispatcherName);
                }
            });
        });
    }

    @Override
    public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
        blockStarted(d, subjectHash, stage, cause, null);
    }

    /** The label goes to service notifiers only; the logging notifier gets the unlabelled call. */
    @Override
    public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause, String subjectLabel) {
        fan("blockStarted", n -> n.blockStarted(d, subjectHash, stage, cause),
                n -> n.blockStarted(d, subjectHash, stage, cause, subjectLabel));
    }

    @Override
    public void redisUnavailable(String detail) {
        fan("redisUnavailable", n -> n.redisUnavailable(detail));
    }

    @Override
    public void evidenceFallback(int count, String reason) {
        fan("evidenceFallback", n -> n.evidenceFallback(count, reason));
    }

    @Override
    public void ruleChanged(RuleId id, String operator) {
        fan("ruleChanged", n -> n.ruleChanged(id, operator));
    }

    /** The values and the reason go to service notifiers only; the logging notifier gets the short call. */
    @Override
    public void ruleChanged(RuleDefinition before, RuleDefinition after, String operator, String reason) {
        fan("ruleChanged", n -> n.ruleChanged(after.id(), operator),
                n -> n.ruleChanged(before, after, operator, reason));
    }

    @Override
    public void adminAuditFailed(String detail) {
        fan("adminAuditFailed", n -> n.adminAuditFailed(detail));
    }

    @Override
    public void detectionInactive(String reason) {
        fan("detectionInactive", n -> n.detectionInactive(reason));
    }

    @Override
    public void detected(DetectionEvent event) {
        detected(event, null);
    }

    /** The label goes to service notifiers only; the logging notifier gets the unlabelled call. */
    @Override
    public void detected(DetectionEvent event, String subjectLabel) {
        fan("detected", n -> n.detected(event), n -> n.detected(event, subjectLabel));
    }

    @Override
    public void manualBlockChanged(BlockRecord record, boolean released, String operator) {
        fan("manualBlockChanged", n -> n.manualBlockChanged(record, released, operator));
    }

    private void fan(String type, Consumer<DetectionAlertNotifier> call) {
        fan(type, call, call);
    }

    /** {@code logCall} on the logging notifier (synchronously), {@code hostCall} on every service notifier. */
    private void fan(String type, Consumer<DetectionAlertNotifier> logCall, Consumer<DetectionAlertNotifier> hostCall) {
        try {
            logCall.accept(logging);
        } catch (RuntimeException e) {
            LOG.warn("alert {} logging failed: {}", type, e.toString());
        }
        if (!mayHaveHosts()) {
            return;
        }
        try {
            dispatcher.submit(type, () -> {
                for (DetectionAlertNotifier host : hosts(type)) {
                    try {
                        hostCall.accept(host);
                    } catch (Throwable t) {
                        dispatcher.failed(type, host, t);
                    }
                }
            });
        } catch (RuntimeException e) {
            LOG.warn("alert {} not queued: {}", type, e.toString());
        }
    }

    private boolean mayHaveHosts() {
        return resolved.getCount() == 0 ? !hosts.isEmpty() : hostDefinitions;
    }

    /** On the alert thread: waits (bounded) until startup has resolved the service notifiers. */
    private List<DetectionAlertNotifier> hosts(String type) {
        try {
            if (!resolved.await(STARTUP_WAIT_MS, TimeUnit.MILLISECONDS)) {
                LOG.warn("alert {} not sent to service notifiers: context not started within {} ms", type,
                        STARTUP_WAIT_MS);
                return List.of();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return List.of();
        }
        return hosts;
    }
}
