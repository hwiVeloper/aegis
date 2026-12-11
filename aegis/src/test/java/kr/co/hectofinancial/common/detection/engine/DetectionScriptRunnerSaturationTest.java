package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.mock;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisConnectionFactory;

class DetectionScriptRunnerSaturationTest {

    @Test
    void saturatedExecutor_yieldsFailedFuture_notException() throws Exception {
        ExecutorService executor = DetectionScriptRunner.newDaemonExecutor(1, 1);
        CountDownLatch release = new CountDownLatch(1);
        try {
            Runnable blocker = () -> {
                try {
                    release.await();
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            };
            executor.execute(blocker); // occupies the only thread
            executor.execute(blocker); // fills the only queue slot

            DetectionScriptRunner runner = new DetectionScriptRunner(new ObjectMapper(), "aegis:", executor);
            NamedNode node = new NamedNode("X", mock(RedisConnectionFactory.class));
            EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());

            CompletableFuture<NodeResult>[] holder = new CompletableFuture[1];
            assertThatCode(() -> holder[0] = runner.run(node, 1L, List.of(), policy)).doesNotThrowAnyException();
            assertThat(holder[0]).isCompletedExceptionally();
            assertThat(holder[0].handle((v, e) -> e).get()).isInstanceOf(RejectedExecutionException.class);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }

    @Test
    void defaultExecutor_hasBoundedQueueOfOneThousand() {
        ExecutorService executor = DetectionScriptRunner.newDefaultExecutor();
        try {
            java.util.concurrent.ThreadPoolExecutor tpe = (java.util.concurrent.ThreadPoolExecutor) executor;
            assertThat(tpe.getQueue().remainingCapacity()).isEqualTo(1000);
            assertThat(tpe.getRejectedExecutionHandler()).isInstanceOf(java.util.concurrent.ThreadPoolExecutor.AbortPolicy.class);
        } finally {
            executor.shutdownNow();
        }
    }
}
