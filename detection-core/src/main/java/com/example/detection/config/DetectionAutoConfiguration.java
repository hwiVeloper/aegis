package com.example.detection.config;

import com.example.detection.engine.BlockRecorder;
import com.example.detection.engine.DetectionEngine;
import com.example.detection.engine.DetectionEventSink;
import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.engine.DetectionScriptRunner;
import com.example.detection.engine.DualNodeEvaluator;
import com.example.detection.engine.EscalationPolicy;
import com.example.detection.identity.ClientIdentityResolver;
import com.example.detection.identity.ClientIpResolver;
import com.example.detection.identity.DefaultClientIdentityResolver;
import com.example.detection.identity.SubjectHasher;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.ops.DetectionMetrics;
import com.example.detection.ops.DetectionScheduler;
import com.example.detection.ops.LoggingAlertNotifier;
import com.example.detection.rule.ClientAnomalyRule;
import com.example.detection.rule.PropertiesRuleProvider;
import com.example.detection.rule.RequestPathMatcher;
import com.example.detection.rule.RuleProvider;
import com.example.detection.web.DetectionResponseWriter;
import com.example.detection.web.DetectionWebConfigurer;
import com.example.detection.web.PostAuthDetectionInterceptor;
import com.example.detection.web.PreAuthDetectionFilter;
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
import org.springframework.core.annotation.Order;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Wiring. Nested classes are ordered explicitly with {@code @Order} (declaration order is not guaranteed), so the real
 * beans come first. Log-only fallbacks live in {@link DetectionFallbackAutoConfiguration} (runs after this one).
 * Engine beans only need the sink/recorder/rule provider at injection time, never at condition time.
 */
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, RedisAutoConfiguration.class,
        JdbcTemplateAutoConfiguration.class}, afterName = {
        "org.springframework.boot.actuate.autoconfigure.metrics.MetricsAutoConfiguration",
        "org.springframework.boot.actuate.autoconfigure.metrics.CompositeMeterRegistryAutoConfiguration"})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
public class DetectionAutoConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionAutoConfiguration.class);

    /** Identity, rules matching and the Redis script runner: nothing here needs a Redis node bean. */
    @Configuration(proxyBeanMethods = false)
    @Order(1)
    static class Core {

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
        @ConditionalOnMissingBean(ClientIdentityResolver.class)
        ClientIdentityResolver detectionClientIdentityResolver(SubjectHasher hasher, ClientIpResolver ipResolver,
                DetectionProperties props) {
            return new DefaultClientIdentityResolver(hasher, ipResolver, props.getIdentity());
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

        @Bean
        @ConditionalOnMissingBean
        DetectionScriptRunner detectionScriptRunner(ObjectProvider<ObjectMapper> mapper, DetectionProperties props,
                ScriptExecutorLifecycle executor) {
            return new DetectionScriptRunner(mapper.getIfAvailable(ObjectMapper::new),
                    props.getRedis().getKeyPrefix(), executor.executor());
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
                DetectionProperties props, DetectionAlertNotifier alert, DetectionMetrics metrics) {
            return new DualNodeEvaluator(nodes, runner, props.getRedis().getNodeTimeoutMs(), alert, metrics);
        }

        @Bean
        @ConditionalOnMissingBean
        DetectionEngine detectionEngine(RuleProvider rules, RequestPathMatcher matcher, ClientAnomalyRule anomaly,
                DualNodeEvaluator evaluator, EscalationPolicy policy, DetectionEventSink sink,
                BlockRecorder blockRecorder, DetectionAlertNotifier alert, ObjectProvider<Clock> clock,
                DetectionProperties props, DetectionMetrics metrics) {
            return new DetectionEngine(rules, matcher, anomaly, evaluator, policy, sink, blockRecorder, alert,
                    clock.getIfAvailable(Clock::systemUTC), serverId(props), props.isForceMonitor(),
                    Set.copyOf(props.getExclusions().getSubjectHashes()), metrics);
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
                DetectionResponseWriter writer) {
            FilterRegistrationBean<PreAuthDetectionFilter> reg = new FilterRegistrationBean<>(
                    new PreAuthDetectionFilter(engine, resolver, matcher, props.getExclusions(), writer,
                            props.getAdmin().isEnabled() ? props.getAdmin().getBasePath() : null,
                            props.getWeb().isDeferDeviceThrottle()));
            reg.setName("detectionPreAuthFilter");
            reg.addUrlPatterns("/*");
            reg.setDispatcherTypes(DispatcherType.REQUEST);
            reg.setOrder(props.getWeb().getFilterOrder());
            return reg;
        }

        @Bean
        @ConditionalOnMissingBean
        PostAuthDetectionInterceptor detectionPostAuthInterceptor(DetectionEngine engine,
                ClientIdentityResolver resolver, DetectionResponseWriter writer) {
            return new PostAuthDetectionInterceptor(engine, resolver, writer);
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
