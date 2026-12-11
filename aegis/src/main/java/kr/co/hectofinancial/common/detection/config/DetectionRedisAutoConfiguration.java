package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedBeanRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
import io.lettuce.core.ClientOptions;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

/**
 * Builds {@link DetectionRedisNodes} from the host's existing Lettuce connection factory beans, selected by name in
 * {@code detection.redis.write-connection-factories}. Only the named write nodes are used, never the VIP/read
 * factory. A host-defined {@link DetectionRedisNodes} bean takes precedence. Without either, no nodes exist and the
 * detection engine is not created (fail-open).
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = RedisAutoConfiguration.class, before = {DetectionAutoConfiguration.class,
        DetectionBlockAutoConfiguration.class, DetectionPurgeAutoConfiguration.class})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
public class DetectionRedisAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(DetectionRedisNodes.class)
    @Conditional(OnWriteFactoriesConfigured.class)
    DetectionRedisNodes detectionRedisNodes(BeanFactory beans, DetectionProperties props) {
        return NamedBeanRedisNodes.resolve(props.getRedis().getWriteConnectionFactories(), beans);
    }

    /** One-time startup log about the Redis wiring. */
    @Bean
    static DetectionRedisStartupReport detectionRedisStartupReport(ObjectProvider<DetectionRedisNodes> nodes,
            ObjectProvider<DetectionProperties> props) {
        return new DetectionRedisStartupReport(nodes, props);
    }

    /** {@code @ConditionalOnProperty} cannot see indexed lists, so the list is bound here. */
    static final class OnWriteFactoriesConfigured implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            List<String> names = Binder.get(context.getEnvironment())
                    .bind(NamedBeanRedisNodes.PROPERTY, Bindable.listOf(String.class)).orElse(List.of());
            return !names.isEmpty();
        }
    }

    static final class DetectionRedisStartupReport implements SmartInitializingSingleton {

        private static final Logger LOG = LoggerFactory.getLogger(DetectionRedisStartupReport.class);

        private final ObjectProvider<DetectionRedisNodes> nodes;
        private final ObjectProvider<DetectionProperties> props;

        DetectionRedisStartupReport(ObjectProvider<DetectionRedisNodes> nodes,
                ObjectProvider<DetectionProperties> props) {
            this.nodes = nodes;
            this.props = props;
        }

        @Override
        public void afterSingletonsInstantiated() {
            DetectionRedisNodes n = nodes.getIfUnique();
            if (n == null) {
                if (nodes.stream().findAny().isPresent()) {
                    return; // several host beans: the host decides
                }
                LOG.warn("Redis 노드 미설정으로 탐지 비활성: {} 를 지정하거나 DetectionRedisNodes 빈을 정의하세요",
                        NamedBeanRedisNodes.PROPERTY);
                return;
            }
            if (!(n instanceof NamedBeanRedisNodes)) {
                DetectionProperties p = props.getIfAvailable();
                boolean listed = p != null && !p.getRedis().getWriteConnectionFactories().isEmpty();
                if (listed) {
                    LOG.info("호스트 DetectionRedisNodes 사용, {} 설정은 무시", NamedBeanRedisNodes.PROPERTY);
                } else {
                    LOG.info("호스트 DetectionRedisNodes 사용");
                }
                return;
            }
            List<NamedNode> list = n.writeNodes();
            if (list.size() == 1) {
                LOG.warn("탐지 쓰기 노드가 1대뿐이라 이중 쓰기 아님: {} (노드 장애 시 해당 구간은 탐지 불가)",
                        list.get(0).name());
            }
            for (NamedNode node : list) {
                if (isBuffering(node)) {
                    LOG.warn("연결 팩토리 '{}' 의 Lettuce ClientOptions.disconnectedBehavior 가 REJECT_COMMANDS 가 아니어서 "
                            + "노드 장애 시 명령이 버퍼에 쌓일 수 있음", node.name());
                }
            }
        }

        private static boolean isBuffering(NamedNode node) {
            LettuceConnectionFactory f = (LettuceConnectionFactory) node.factory();
            return f.getClientConfiguration().getClientOptions()
                    .map(o -> o.getDisconnectedBehavior() != ClientOptions.DisconnectedBehavior.REJECT_COMMANDS)
                    .orElse(true);
        }
    }
}
