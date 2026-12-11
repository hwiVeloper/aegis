package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DetectionKeyPrefix;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import io.lettuce.core.ClientOptions;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.assertj.AssertableApplicationContext;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

@ExtendWith(OutputCaptureExtension.class)
class DetectionRedisAutoConfigurationTest {

    private static final String KEY = "detection.redis.write-connection-factories";

    private static final LettuceConnectionFactory VIP = factory(RedisTestSupport.portA(), true);
    private static final LettuceConnectionFactory WRITE1 = factory(RedisTestSupport.portA(), true);
    private static final LettuceConnectionFactory WRITE2 = factory(RedisTestSupport.portB(), true);
    private static final LettuceConnectionFactory UNOPTIONED = factory(RedisTestSupport.portB(), false);

    @AfterAll
    static void destroy() {
        for (LettuceConnectionFactory f : List.of(VIP, WRITE1, WRITE2, UNOPTIONED)) {
            f.destroy();
        }
    }

    private static LettuceConnectionFactory factory(int port, boolean rejectCommands) {
        LettuceClientConfiguration.LettuceClientConfigurationBuilder b = LettuceClientConfiguration.builder();
        if (rejectCommands) {
            b.clientOptions(ClientOptions.builder()
                    .disconnectedBehavior(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS).build());
        }
        LettuceConnectionFactory f = new LettuceConnectionFactory(
                new RedisStandaloneConfiguration(RedisTestSupport.HOST, port), b.build());
        f.afterPropertiesSet();
        return f;
    }

    @Configuration(proxyBeanMethods = false)
    static class ThreeFactories {
        @Bean
        LettuceConnectionFactory redisConnectionFactory() {
            return VIP;
        }

        @Bean
        LettuceConnectionFactory redisConnectionFactory1() {
            return WRITE1;
        }

        @Bean
        LettuceConnectionFactory redisConnectionFactory2() {
            return WRITE2;
        }

        @Bean
        LettuceConnectionFactory unoptioned() {
            return UNOPTIONED;
        }

        @Bean
        RedisConnectionFactory plain() {
            return mock(RedisConnectionFactory.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class HostNodes {
        static final DetectionRedisNodes NODES = () -> List.of(new NamedNode("host", WRITE1));

        @Bean
        DetectionRedisNodes hostNodes() {
            return NODES;
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectionRedisAutoConfiguration.class,
                    DetectionAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
            .withUserConfiguration(ThreeFactories.class)
            .withPropertyValues("detection.hmac-secret=s3cret");

    private static Throwable rootMessage(AssertableApplicationContext ctx) {
        return ctx.getStartupFailure();
    }

    private static String allMessages(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable c = t; c != null; c = c.getCause()) {
            sb.append(c.getMessage()).append('\n');
        }
        return sb.toString();
    }

    @Test
    void namesSelectWriteNodes() {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,redisConnectionFactory2").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            List<NamedNode> nodes = ctx.getBean(DetectionRedisNodes.class).writeNodes();
            assertThat(nodes).extracting(NamedNode::name)
                    .containsExactly("redisConnectionFactory1", "redisConnectionFactory2");
            assertThat(nodes.get(0).factory()).isSameAs(ctx.getBean("redisConnectionFactory1"));
            assertThat(nodes.get(1).factory()).isSameAs(ctx.getBean("redisConnectionFactory2"));
            assertThat(ctx).hasSingleBean(DetectionEngine.class);
        });
    }

    @Test
    void indexedListFormIsRecognised() {
        runner.withPropertyValues(KEY + "[0]=redisConnectionFactory1", KEY + "[1]=redisConnectionFactory2")
                .run(ctx -> assertThat(ctx.getBean(DetectionRedisNodes.class).writeNodes()).hasSize(2));
    }

    @Test
    void vipNeverUsed() {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,redisConnectionFactory2").run(ctx -> {
            Object vip = ctx.getBean("redisConnectionFactory");
            assertThat(ctx.getBean(DetectionRedisNodes.class).writeNodes())
                    .extracting(NamedNode::factory).doesNotContain((RedisConnectionFactory) vip);
        });
    }

    @Test
    void missingBeanFailsStartup() {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,nope").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(allMessages(rootMessage(ctx))).contains("nope").contains(KEY);
        });
    }

    @Test
    void nonLettuceFailsStartup() {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,plain").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(allMessages(rootMessage(ctx))).contains("plain").contains("LettuceConnectionFactory");
        });
    }

    @Test
    void duplicateFailsStartup() {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,redisConnectionFactory1").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(allMessages(rootMessage(ctx))).contains("redisConnectionFactory1").contains(KEY);
        });
    }

    @Test
    void unsetMeansDisabled(CapturedOutput output) {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(DetectionRedisNodes.class).doesNotHaveBean(DetectionEngine.class);
        });
        assertThat(output.getAll()).contains("Redis 노드 미설정");
    }

    @Test
    void emptyMeansDisabled(CapturedOutput output) {
        runner.withPropertyValues(KEY + "=").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(DetectionRedisNodes.class).doesNotHaveBean(DetectionEngine.class);
        });
        assertThat(output.getAll()).contains("Redis 노드 미설정");
    }

    @Test
    void hostBeanWins(CapturedOutput output) {
        runner.withUserConfiguration(HostNodes.class).withPropertyValues(KEY + "=redisConnectionFactory2")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(DetectionRedisNodes.class)).isSameAs(HostNodes.NODES);
                    assertThat(ctx).hasSingleBean(DetectionRedisNodes.class);
                });
        assertThat(output.getAll()).contains("호스트 DetectionRedisNodes 사용");
    }

    @Test
    void hostBeanWinsEvenWhenListNamesNothingValid() {
        runner.withUserConfiguration(HostNodes.class).withPropertyValues(KEY + "=nope").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(DetectionRedisNodes.class)).isSameAs(HostNodes.NODES);
        });
    }

    @Test
    void singleNodeWarns(CapturedOutput output) {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1").run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).contains("이중 쓰기 아님");
    }

    @Test
    void twoNodesDoNotWarnSingle(CapturedOutput output) {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,redisConnectionFactory2")
                .run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).doesNotContain("이중 쓰기 아님");
    }

    @Test
    void bufferingWarns(CapturedOutput output) {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,unoptioned")
                .run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).contains("unoptioned").contains("REJECT_COMMANDS");
    }

    @Test
    void rejectCommandsFactoriesDoNotWarn(CapturedOutput output) {
        runner.withPropertyValues(KEY + "=redisConnectionFactory1,redisConnectionFactory2")
                .run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).doesNotContain("REJECT_COMMANDS");
    }

    @Test
    void keyPrefixFromAppName() {
        runner.withPropertyValues("spring.application.name=pay api").run(ctx ->
                assertThat(ctx.getBean(DetectionKeyPrefix.class).value()).isEqualTo("det:pay_api:"));
        runner.run(ctx -> assertThat(ctx.getBean(DetectionKeyPrefix.class).value()).isEqualTo("det:"));
        runner.withPropertyValues("spring.application.name=pay", "detection.redis.key-prefix=x:").run(ctx ->
                assertThat(ctx.getBean(DetectionKeyPrefix.class).value()).isEqualTo("x:"));
    }
}
