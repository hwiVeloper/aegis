package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import java.util.List;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;

/**
 * The one alert bean the library itself uses ({@code detectionAlertNotifier}); library classes inject this concrete
 * type, so host beans of {@link DetectionAlertNotifier} can neither make injection ambiguous nor replace it.
 *
 * <p>Every alert is logged synchronously (the logging notifier is cheap and throttled) and then handed to the
 * {@link AsyncAlertDispatcher}, whose thread calls every service-defined {@link DetectionAlertNotifier} bean. Those
 * beans are looked up lazily on that thread at the first alert: nothing of the service runs on a request thread or
 * while this bean is created (the startup table check raises its alert before most beans exist).
 */
public class CompositeAlertNotifier implements DetectionAlertNotifier, SmartInitializingSingleton {

    private static final Logger LOG = LoggerFactory.getLogger(CompositeAlertNotifier.class);

    private final LoggingAlertNotifier logging;
    private final AsyncAlertDispatcher dispatcher;
    private final ObjectProvider<DetectionAlertNotifier> beans;
    /** Set once on the main thread after all singletons exist; the alert thread only reads it. */
    private volatile List<DetectionAlertNotifier> hosts;

    public CompositeAlertNotifier(LoggingAlertNotifier logging, AsyncAlertDispatcher dispatcher,
            ObjectProvider<DetectionAlertNotifier> beans) {
        this.logging = logging;
        this.dispatcher = dispatcher;
        this.beans = beans;
    }

    /**
     * Resolves the service notifiers on the starting thread (never a request thread, never racing context close), so
     * their construction stays off the alert thread. Alerts raised earlier (the startup table check) fall back to a
     * lazy lookup on the alert thread.
     */
    @Override
    public void afterSingletonsInstantiated() {
        try {
            hosts = lookup();
        } catch (RuntimeException e) {
            LOG.warn("service alert notifiers could not be resolved at startup: {}", e.toString());
        }
    }

    private List<DetectionAlertNotifier> lookup() {
        return beans.orderedStream()
                .filter(n -> !(n instanceof CompositeAlertNotifier) && !(n instanceof LoggingAlertNotifier))
                .toList();
    }

    @Override
    public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
        fan("blockStarted", n -> n.blockStarted(d, subjectHash, stage, cause));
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
        fan("detected", n -> n.detected(event));
    }

    @Override
    public void manualBlockChanged(BlockRecord record, boolean released, String operator) {
        fan("manualBlockChanged", n -> n.manualBlockChanged(record, released, operator));
    }

    private void fan(String type, Consumer<DetectionAlertNotifier> call) {
        try {
            call.accept(logging);
        } catch (RuntimeException e) {
            LOG.warn("alert {} logging failed: {}", type, e.toString());
        }
        try {
            dispatcher.submit(type, () -> {
                for (DetectionAlertNotifier host : hosts(type)) {
                    try {
                        call.accept(host);
                    } catch (Throwable t) {
                        dispatcher.failed(type, host, t);
                    }
                }
            });
        } catch (RuntimeException e) {
            LOG.warn("alert {} not queued: {}", type, e.toString());
        }
    }

    private List<DetectionAlertNotifier> hosts(String type) {
        List<DetectionAlertNotifier> h = hosts;
        if (h == null) {
            try {
                h = lookup();
                hosts = h;
            } catch (RuntimeException e) {
                dispatcher.failed(type, null, e);
                return List.of();
            }
        }
        return h;
    }
}
