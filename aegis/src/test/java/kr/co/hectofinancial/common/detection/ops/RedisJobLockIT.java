package kr.co.hectofinancial.common.detection.ops;

import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.deadNode;
import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.exists;
import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.get;
import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.nodes;
import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.set;
import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RedisJobLockIT {

    @BeforeEach
    void flush() {
        RedisTestSupport.flushAll();
    }

    private RedisJobLock both(String serverId) {
        return new RedisJobLock(nodes(RedisTestSupport.nodeA(), RedisTestSupport.nodeB()), "aegis:", serverId);
    }

    @Test
    void oneNodeDown_lockAcquiredWithTheOther() {
        RedisJobLock lock = new RedisJobLock(nodes(deadNode("A"), RedisTestSupport.nodeB()), "aegis:", "srv1");
        assertThat(lock.tryLock("j", Duration.ofSeconds(30))).isTrue();
        assertThat(get(RedisTestSupport.nodeB(), "aegis:lock:j")).isEqualTo("srv1");
    }

    @Test
    void bothNodesDown_notAcquired() {
        RedisJobLock lock = new RedisJobLock(nodes(deadNode("A"), deadNode("B")), "aegis:", "srv1");
        assertThat(lock.tryLock("j", Duration.ofSeconds(30))).isFalse();
    }

    @Test
    void secondCaller_failsWhenFirstHoldsBothNodes() {
        assertThat(both("srv1").tryLock("j", Duration.ofSeconds(30))).isTrue();
        assertThat(both("srv2").tryLock("j", Duration.ofSeconds(30))).isFalse();
        assertThat(get(RedisTestSupport.nodeA(), "aegis:lock:j")).isEqualTo("srv1");
        assertThat(get(RedisTestSupport.nodeB(), "aegis:lock:j")).isEqualTo("srv1");
    }

    @Test
    void oneNodeLockedByOtherServer_failsAndOurKeyIsRemoved() {
        // another server holds the lock on B only (it could not reach A)
        set(RedisTestSupport.nodeB(), "aegis:lock:j", "other");
        assertThat(both("srv1").tryLock("j", Duration.ofSeconds(30))).isFalse();
        assertThat(exists(RedisTestSupport.nodeA(), "aegis:lock:j")).isFalse();
        assertThat(get(RedisTestSupport.nodeB(), "aegis:lock:j")).isEqualTo("other");
    }

    @Test
    void lockExpires() throws Exception {
        assertThat(both("srv1").tryLock("j", Duration.ofMillis(200))).isTrue();
        Thread.sleep(400);
        assertThat(both("srv2").tryLock("j", Duration.ofSeconds(30))).isTrue();
    }

    @Test
    void blackHoledNode_countsAsNoAnswer_andDoesNotStall() {
        org.springframework.data.redis.connection.RedisConnectionFactory slow =
                org.mockito.Mockito.mock(org.springframework.data.redis.connection.RedisConnectionFactory.class);
        org.mockito.Mockito.when(slow.getConnection()).thenAnswer(inv -> {
            Thread.sleep(3000);
            throw new IllegalStateException("black hole");
        });
        RedisJobLock lock = new RedisJobLock(
                nodes(new kr.co.hectofinancial.common.detection.engine.NamedNode("slow", slow), RedisTestSupport.nodeB()), "aegis:",
                "srv1", 200);
        long start = System.nanoTime();
        assertThat(lock.tryLock("j", Duration.ofSeconds(30))).isTrue();
        assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(1500);
        assertThat(get(RedisTestSupport.nodeB(), "aegis:lock:j")).isEqualTo("srv1");
    }

    @Test
    void release_removesOwnLockOnly() {
        RedisJobLock mine = both("srv1");
        assertThat(mine.tryLock("j", Duration.ofSeconds(30))).isTrue();
        mine.release("j");
        assertThat(exists(RedisTestSupport.nodeA(), "aegis:lock:j")).isFalse();
        assertThat(exists(RedisTestSupport.nodeB(), "aegis:lock:j")).isFalse();

        assertThat(both("srv2").tryLock("j", Duration.ofSeconds(30))).isTrue();
        mine.release("j"); // not ours any more
        assertThat(get(RedisTestSupport.nodeA(), "aegis:lock:j")).isEqualTo("srv2");
    }
}
