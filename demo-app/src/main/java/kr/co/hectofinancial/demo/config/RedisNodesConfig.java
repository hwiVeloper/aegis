package kr.co.hectofinancial.demo.config;

import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
import io.lettuce.core.ClientOptions;
import io.lettuce.core.SocketOptions;
import java.time.Duration;
import java.util.List;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

/**
 * Imitates the existing common module's three Redis connections: one read connection (the VIP) and two write
 * connections (redis-1 and redis-2, unsynchronised). When porting to the real service, replace these beans with the
 * common module's three connections and keep only the {@link DetectionRedisNodes} bean.
 */
@Configuration(proxyBeanMethods = false)
public class RedisNodesConfig {

    /** Fail fast when a node is dead: commands are rejected instead of queued, connecting gives up after 1s. */
    private static LettuceConnectionFactory factory(String host, int port) {
        ClientOptions options = ClientOptions.builder()
                .disconnectedBehavior(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS)
                .socketOptions(SocketOptions.builder().connectTimeout(Duration.ofSeconds(1)).build())
                .build();
        LettuceClientConfiguration client = LettuceClientConfiguration.builder()
                .clientOptions(options)
                .commandTimeout(Duration.ofSeconds(1))
                .build();
        return new LettuceConnectionFactory(new RedisStandaloneConfiguration(host, port), client);
    }

    @Bean
    @Qualifier("redisRead")
    LettuceConnectionFactory redisRead(@Value("${demo.redis.read.host}") String host,
            @Value("${demo.redis.read.port}") int port) {
        return factory(host, port);
    }

    @Bean
    @Qualifier("redisWrite1")
    LettuceConnectionFactory redisWrite1(@Value("${demo.redis.write1.host}") String host,
            @Value("${demo.redis.write1.port}") int port) {
        return factory(host, port);
    }

    @Bean
    @Qualifier("redisWrite2")
    LettuceConnectionFactory redisWrite2(@Value("${demo.redis.write2.host}") String host,
            @Value("${demo.redis.write2.port}") int port) {
        return factory(host, port);
    }

    @Bean
    DetectionRedisNodes detectionRedisNodes(@Qualifier("redisRead") LettuceConnectionFactory read,
            @Qualifier("redisWrite1") LettuceConnectionFactory write1,
            @Qualifier("redisWrite2") LettuceConnectionFactory write2) {
        List<NamedNode> writes = List.of(new NamedNode("write1", write1), new NamedNode("write2", write2));
        return new DetectionRedisNodes() {
            @Override
            public List<NamedNode> writeNodes() {
                return writes;
            }

            @Override
            public org.springframework.data.redis.connection.RedisConnectionFactory readNode() {
                return read;
            }
        };
    }
}
