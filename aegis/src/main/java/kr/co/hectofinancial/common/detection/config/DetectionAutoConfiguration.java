package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.engine.BlockRecorder;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.engine.DetectionKeyPrefix;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.DetectionScriptRunner;
import kr.co.hectofinancial.common.detection.engine.DualNodeEvaluator;
import kr.co.hectofinancial.common.detection.engine.EscalationPolicy;
import kr.co.hectofinancial.common.detection.identity.AttributeEncryptedCiResolver;
import kr.co.hectofinancial.common.detection.identity.ClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.EncryptedCiResolver;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.identity.DefaultClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.identity.SubjectLabeler;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.AsyncAlertDispatcher;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionMetrics;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.ops.LoggingAlertNotifier;
import kr.co.hectofinancial.common.detection.rule.ClientAnomalyRule;
import kr.co.hectofinancial.common.detection.rule.PropertiesRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import kr.co.hectofinancial.common.detection.web.DetectionResponseWriter;
import kr.co.hectofinancial.common.detection.web.DetectionWebConfigurer;
import kr.co.hectofinancial.common.detection.web.AegisUserCheck;
import kr.co.hectofinancial.common.detection.web.PostAuthDetectionInterceptor;
import kr.co.hectofinancial.common.detection.web.PreAuthDetectionFilter;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.DispatcherType;
import java.net.InetAddress;
import java.time.Clock;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Wiring. Nested classes are ordered explicitly with {@code @Order} (declaration order is not guaranteed), so the real
 * beans come first. Log-only fallbacks live in {@link DetectionFallbackAutoConfiguration} (runs after this one).
 * Engine beans only need the sink/recorder/rule provider at injection time, never at condition time.
 *
 * <p>Every aegis auto-configuration carries {@link #ORDER}, so it is processed after the auto-configurations with the
 * default order (Spring Boot's and, typically, a company common module's): the {@code @ConditionalOnBean} checks on
 * {@code DataSource} and the Redis beans then see those beans whatever the class names. A bean registered even later
 * is reported at startup ({@link DetectionDatabaseStartupReport}).
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, RedisAutoConfiguration.class,
        JdbcTemplateAutoConfiguration.class}, afterName = {
        "org.springframework.boot.actuate.autoconfigure.metrics.MetricsAutoConfiguration",
        "org.springframework.boot.actuate.autoconfigure.metrics.CompositeMeterRegistryAutoConfiguration"})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "aegis", name = "enabled", matchIfMissing = true)
public class DetectionAutoConfiguration {

    /** {@code @AutoConfigureOrder} of every aegis auto-configuration: after the default-order ones (0). */
    static final int ORDER = Ordered.LOWEST_PRECEDENCE - 100;

    private static final Logger LOG = LoggerFactory.getLogger(DetectionAutoConfiguration.class);

    /** Identity, rules matching and the Redis script runner: nothing here needs a Redis node bean. */
    @Configuration(proxyBeanMethods = false)
    @Order(1)
    static class Core {

        /** Runs service alert code on the {@code aegis-alert} thread; closed (drained) with the context. */
        @Bean
        AsyncAlertDispatcher detectionAlertDispatcher(DetectionProperties props) {
            return new AsyncAlertDispatcher(props.getAlert().getQueueCapacity(),
                    props.getAlert().getShutdownWaitMs());
        }

        /**
         * The only alert bean library classes inject (by this concrete type, so service beans of
         * {@link DetectionAlertNotifier} are neither ambiguous nor able to replace it): logs always, then calls every
         * service-defined notifier asynchronously. Not conditional, so it exists for every consumer whatever the
         * auto-configuration order.
         */
        @Bean
        CompositeAlertNotifier detectionAlertNotifier(AsyncAlertDispatcher dispatcher,
                ObjectProvider<DetectionAlertNotifier> serviceNotifiers) {
            return new CompositeAlertNotifier(new LoggingAlertNotifier(), dispatcher, serviceNotifiers);
        }

        @Bean
        @ConditionalOnMissingBean
        DetectionScheduler detectionScheduler() {
            return new DetectionScheduler();
        }

        /** Uses the application's MeterRegistry when there is one, else a private in-memory registry. */
        @Bean
        @ConditionalOnMissingBean
        DetectionMetrics detectionMetrics(ObjectProvider<MeterRegistry> registry) {
            return new DetectionMetrics(registry.getIfAvailable(SimpleMeterRegistry::new));
        }

        @Bean
        @ConditionalOnMissingBean
        SubjectHasher detectionSubjectHasher(DetectionProperties props) {
            return new SubjectHasher(props.getHmacSecret());
        }

        @Bean
        @ConditionalOnMissingBean
        ClientIpResolver detectionClientIpResolver(DetectionProperties props) {
            return new ClientIpResolver(props.getIdentity().getTrustedProxies());
        }

        @Bean
        @ConditionalOnMissingBean(EncryptedCiResolver.class)
        EncryptedCiResolver detectionEncryptedCiResolver(DetectionProperties props) {
            return new AttributeEncryptedCiResolver(props.getIdentity().getEncryptedCiAttribute());
        }

        @Bean
        @ConditionalOnMissingBean(ClientIdentityResolver.class)
        ClientIdentityResolver detectionClientIdentityResolver(SubjectHasher hasher, ClientIpResolver ipResolver,
                DetectionProperties props, EncryptedCiResolver ciResolver) {
            return new DefaultClientIdentityResolver(hasher, ipResolver, props.getIdentity(), ciResolver);
        }

        @Bean
        @ConditionalOnMissingBean
        RequestPathMatcher detectionRequestPathMatcher() {
            return new RequestPathMatcher();
        }

        @Bean
        @ConditionalOnMissingBean
        ClientAnomalyRule detectionClientAnomalyRule(RequestPathMatcher matcher) {
            return new ClientAnomalyRule(matcher);
        }

        @Bean
        @ConditionalOnMissingBean
        EscalationPolicy detectionEscalationPolicy(DetectionProperties props) {
            return EscalationPolicy.from(props.getEscalation());
        }

        /** Not an Executor bean, so Boot's applicationTaskExecutor is unaffected. */
        @Bean
        @ConditionalOnMissingBean
        ScriptExecutorLifecycle detectionScriptExecutor() {
            return new ScriptExecutorLifecycle(DetectionScriptRunner.newDefaultExecutor());
        }

        /** Resolved once at startup, so every server of one service (same WAR, same name) agrees. */
        @Bean
        @ConditionalOnMissingBean
        DetectionKeyPrefix detectionKeyPrefix(DetectionProperties props, Environment env) {
            return DetectionKeyPrefix.resolve(props.getRedis().getKeyPrefix(),
                    env.getProperty("spring.application.name"));
        }

        @Bean
        @ConditionalOnMissingBean
        DetectionScriptRunner detectionScriptRunner(ObjectProvider<ObjectMapper> mapper, DetectionKeyPrefix prefix,
                ScriptExecutorLifecycle executor) {
            return new DetectionScriptRunner(mapper.getIfAvailable(ObjectMapper::new), prefix.value(),
                    executor.executor());
        }
    }

    /** Engine and web hooks; only when the Redis nodes exist. Evaluated after host and Core beans. */
    @Configuration(proxyBeanMethods = false)
    @Order(2)
    @ConditionalOnBean(DetectionRedisNodes.class)
    static class Engine {

        @Bean
        @ConditionalOnMissingBean
        DualNodeEvaluator detectionDualNodeEvaluator(DetectionRedisNodes nodes, DetectionScriptRunner runner,
                DetectionProperties props, CompositeAlertNotifier alert, DetectionMetrics metrics) {
            return new DualNodeEvaluator(nodes, runner, props.getRedis().getNodeTimeoutMs(), alert, metrics);
        }

        @Bean
        @ConditionalOnMissingBean
        DetectionEngine detectionEngine(RuleProvider rules, RequestPathMatcher matcher, ClientAnomalyRule anomaly,
                DualNodeEvaluator evaluator, EscalationPolicy policy, DetectionEventSink sink,
                BlockRecorder blockRecorder, CompositeAlertNotifier alert, ObjectProvider<Clock> clock,
                DetectionProperties props, DetectionMetrics metrics, ObjectProvider<SubjectLabeler> labeler) {
            return new DetectionEngine(rules, matcher, anomaly, evaluator, policy, sink, blockRecorder, alert,
                    clock.getIfAvailable(Clock::systemUTC), serverId(props), props.isForceMonitor(),
                    Set.copyOf(props.getExclusions().getSubjectHashes()), metrics, labeler.getIfAvailable());
        }

        @Bean
        @ConditionalOnMissingBean
        DetectionResponseWriter detectionResponseWriter() {
            return new DetectionResponseWriter();
        }
    }

    /** Servlet hooks; also a WAR-friendly registration (no embedded server assumed). */
    @Configuration(proxyBeanMethods = false)
    @Order(3)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnBean(DetectionEngine.class)
    static class Web {

        @Bean
        FilterRegistrationBean<PreAuthDetectionFilter> detectionPreAuthFilter(DetectionEngine engine,
                ClientIdentityResolver resolver, RequestPathMatcher matcher, DetectionProperties props,
                DetectionResponseWriter writer, DetectionActivation activation) {
            FilterRegistrationBean<PreAuthDetectionFilter> reg = new FilterRegistrationBean<>(
                    new PreAuthDetectionFilter(engine, resolver, matcher, props.getExclusions(), writer,
                            props.getAdmin().isEnabled() ? props.getAdmin().getBasePath() : null,
                            props.getWeb().isDeferDeviceThrottle(),
                            activation));
            reg.setName("detectionPreAuthFilter");
            reg.addUrlPatterns("/*");
            reg.setDispatcherTypes(DispatcherType.REQUEST);
            reg.setOrder(props.getWeb().getFilterOrder());
            return reg;
        }

        @Bean
        @ConditionalOnMissingBean
        PostAuthDetectionInterceptor detectionPostAuthInterceptor(DetectionEngine engine,
                ClientIdentityResolver resolver, DetectionResponseWriter writer,
                DetectionActivation activation, DetectionProperties props) {
            return new PostAuthDetectionInterceptor(engine, resolver, writer, activation,
                    props.getWeb().getUserCheck() == DetectionProperties.UserCheck.MANUAL);
        }

        /** Customer check the controller calls itself ({@code aegis.web.user-check=manual}); a no-op otherwise. */
        @Bean
        @ConditionalOnMissingBean
        AegisUserCheck aegisUserCheck(DetectionEngine engine, ClientIdentityResolver resolver, SubjectHasher hasher,
                DetectionActivation activation, DetectionProperties props) {
            return new AegisUserCheck(engine, resolver, hasher, activation,
                    props.getWeb().getUserCheck() == DetectionProperties.UserCheck.MANUAL);
        }

        @Bean
        WebMvcConfigurer detectionWebConfigurer(PostAuthDetectionInterceptor interceptor,
                DetectionProperties props) {
            return new DetectionWebConfigurer(interceptor, props);
        }
    }

    public static String serverId(DetectionProperties props) {
        String configured = props.getServerId();
        if (configured != null && !configured.isBlank()) {
            return configured;
        }
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "unknown";
        }
    }

    /** Owns the default script executor so it is shut down with the context. */
    static final class ScriptExecutorLifecycle implements DisposableBean {
        private final ExecutorService executor;

        ScriptExecutorLifecycle(ExecutorService executor) {
            this.executor = executor;
        }

        ExecutorService executor() {
            return executor;
        }

        @Override
        public void destroy() {
            executor.shutdown();
        }
    }
}
