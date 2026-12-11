package kr.co.hectofinancial.demo.config;

import io.lettuce.core.ClientOptions;
import io.lettuce.core.SocketOptions;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

/**
 * Reproduces the common module's Redis connections as a real service has them: {@code redisConnectionFactory} (the
 * VIP, used by the service's own code) and {@code redisConnectionFactory1} / {@code redisConnectionFactory2} (the real
 * IPs of the two unsynchronised Redis servers). The demo defines no {@code DetectionRedisNodes} bean: aegis picks the
 * two write factories by bean name ({@code detection.redis.write-connection-factories} in application.yml) and never
 * touches the VIP factory. In a real service these three beans already exist in the common module; only the yml line
 * is added.
 */
@Configuration(proxyBeanMethods = false)
public class RedisNodesConfig {

    /** VIP role: the service's own Redis access. Lettuce defaults, as a common module would typically have them. */
    @Bean
    LettuceConnectionFactory redisConnectionFactory(@Value("${demo.redis.read.host}") String host,
            @Value("${demo.redis.read.port}") int port, @Value("${demo.redis.read.database:0}") int database) {
        RedisStandaloneConfiguration server = new RedisStandaloneConfiguration(host, port);
        server.setDatabase(database);
        return new LettuceConnectionFactory(server);
    }

    @Bean
    LettuceConnectionFactory redisConnectionFactory1(@Value("${demo.redis.write1.host}") String host,
            @Value("${demo.redis.write1.port}") int port) {
        return writeFactory(host, port);
    }

    @Bean
    LettuceConnectionFactory redisConnectionFactory2(@Value("${demo.redis.write2.host}") String host,
            @Value("${demo.redis.write2.port}") int port) {
        return writeFactory(host, port);
    }

    /**
     * Real-IP write connection. {@code REJECT_COMMANDS}: while a node is down its commands fail at once instead of
     * being buffered until reconnect, so the per-node timeout and fail-open of aegis behave as designed (aegis logs a
     * WARN at startup for a write factory without it). Connecting gives up after 1s.
     */
    private static LettuceConnectionFactory writeFactory(String host, int port) {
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
}
