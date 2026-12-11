package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.engine.NamedNode;
import java.util.List;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;

class BoundedCallsTest {

    private static final NamedNode SLOW = new NamedNode("slow", null);
    private static final NamedNode FAST = new NamedNode("fast", null);

    @Test
    void timedOutNode_countsAsFailed_andDoesNotDelayOthers() {
        long start = System.nanoTime();
        List<BoundedCalls.Result<String>> res = BoundedCalls.fanOut(List.of(SLOW, FAST), 200, n -> {
            if (n == SLOW) {
                sleep(3000);
            }
            return n.name();
        });
        long ms = (System.nanoTime() - start) / 1_000_000;
        assertThat(ms).isLessThan(1500);
        assertThat(res).hasSize(2);
        assertThat(res.get(0).ok()).isFalse();
        assertThat(res.get(0).error()).isInstanceOf(TimeoutException.class);
        assertThat(res.get(1).ok()).isTrue();
        assertThat(res.get(1).value()).isEqualTo("fast");
    }

    @Test
    void failingNode_isReportedWithItsError() {
        List<BoundedCalls.Result<String>> res = BoundedCalls.fanOut(List.of(SLOW, FAST), 500, n -> {
            if (n == SLOW) {
                throw new IllegalStateException("boom");
            }
            return "ok";
        });
        assertThat(res.get(0).error()).isInstanceOf(IllegalStateException.class);
        assertThat(res.get(1).ok()).isTrue();
    }

    @Test
    void call_timesOut() {
        assertThatThrownBy(() -> BoundedCalls.call(100, () -> {
            sleep(3000);
            return 1;
        })).isInstanceOf(TimeoutException.class);
        assertThat(callOk()).isEqualTo(7);
    }

    private static int callOk() {
        try {
            return BoundedCalls.call(500, () -> 7);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
