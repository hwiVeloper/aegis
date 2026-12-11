package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import kr.co.hectofinancial.common.detection.support.TestClock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class AsyncAlertDispatcherTest {

    private final TestClock clock = new TestClock(Instant.parse("2026-12-11T00:00:00Z"));
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Logger logger;
    private AsyncAlertDispatcher dispatcher;

    @BeforeEach
    void attach() {
        logger = (Logger) LoggerFactory.getLogger("detection.alert");
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.WARN);
    }

    @AfterEach
    void detach() {
        logger.detachAppender(appender);
        if (dispatcher != null) {
            dispatcher.destroy();
        }
    }

    private List<String> warns() {
        return appender.list.stream().filter(e -> e.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage)
                .toList();
    }

    @Test
    void taskRunsOnDaemonAegisAlertThread_notOnTheCaller() throws Exception {
        dispatcher = new AsyncAlertDispatcher(10, 1000, clock);
        AtomicReference<Thread> ran = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        assertThat(dispatcher.submit("t", () -> {
            ran.set(Thread.currentThread());
            done.countDown();
        })).isTrue();
        assertThat(done.await(10, TimeUnit.SECONDS)).isTrue();
        assertThat(ran.get()).isNotSameAs(Thread.currentThread());
        assertThat(ran.get().getName()).isEqualTo("aegis-alert");
        assertThat(ran.get().isDaemon()).isTrue();
    }

    @Test
    void taskException_neverReachesCaller_andWarnsOncePerTypePerMinute() throws Exception {
        dispatcher = new AsyncAlertDispatcher(10, 1000, clock);
        CountDownLatch done = new CountDownLatch(3);
        for (int i = 0; i < 3; i++) {
            dispatcher.submit("blockStarted", () -> {
                done.countDown();
                throw new IllegalStateException("secret-value-in-message");
            });
        }
        assertThat(done.await(10, TimeUnit.SECONDS)).isTrue();
        // a marker task: when it has run, the three failing ones are fully handled
        CountDownLatch marker = new CountDownLatch(1);
        dispatcher.submit("other", marker::countDown);
        assertThat(marker.await(10, TimeUnit.SECONDS)).isTrue();
        await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> assertThat(warns()).hasSize(1));
        assertThat(warns().get(0)).contains("blockStarted").contains("IllegalStateException")
                .doesNotContain("secret-value-in-message");

        clock.advance(Duration.ofSeconds(61));
        CountDownLatch again = new CountDownLatch(1);
        dispatcher.submit("blockStarted", () -> {
            again.countDown();
            throw new IllegalStateException("x");
        });
        assertThat(again.await(10, TimeUnit.SECONDS)).isTrue();
        await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> assertThat(warns()).hasSize(2));
        assertThat(warns().get(1)).contains("suppressed");
    }

    @Test
    void fullQueue_dropsAndCounts_reportedInNextWarn() throws Exception {
        dispatcher = new AsyncAlertDispatcher(2, 1000, clock);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        List<Integer> ran = new CopyOnWriteArrayList<>();
        assertThat(dispatcher.submit("t", () -> {
            started.countDown();
            block(release);
            ran.add(0);
        })).isTrue();
        assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
        int accepted = 1;
        int rejected = 0;
        for (int i = 1; i < 5; i++) {
            final int n = i;
            if (dispatcher.submit("t", () -> ran.add(n))) {
                accepted++;
            } else {
                rejected++;
            }
        }
        // capacity 2 = the running one + one waiting; the other three are dropped
        assertThat(accepted).isEqualTo(2);
        assertThat(rejected).isEqualTo(3);
        assertThat(warns()).isEmpty();

        release.countDown();
        await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> assertThat(warns()).hasSize(1));
        assertThat(warns().get(0)).contains("버린 알림 3건");
        assertThat(ran).hasSize(2);
    }

    @Test
    void slowTask_doesNotDelayTheCaller() throws Exception {
        dispatcher = new AsyncAlertDispatcher(10, 100, clock);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(1);
        dispatcher.submit("t", () -> {
            started.countDown();
            block(release);
        });
        assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
        long t0 = System.nanoTime();
        dispatcher.submit("t", () -> { });
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000;
        release.countDown();
        assertThat(elapsedMs).isLessThan(10);
    }

    @Test
    void shutdown_drainsPendingAlerts() {
        dispatcher = new AsyncAlertDispatcher(10, 5000, clock);
        List<Integer> ran = new CopyOnWriteArrayList<>();
        CountDownLatch gate = new CountDownLatch(1);
        dispatcher.submit("t", () -> block(gate));
        for (int i = 0; i < 3; i++) {
            final int n = i;
            dispatcher.submit("t", () -> ran.add(n));
        }
        gate.countDown();
        dispatcher.destroy();
        assertThat(ran).containsExactly(0, 1, 2);
        assertThat(dispatcher.submit("t", () -> ran.add(9))).isFalse();
    }

    @Test
    void shutdown_waitsAtMostShutdownWait_thenDropsTheRest() throws Exception {
        dispatcher = new AsyncAlertDispatcher(10, 200, clock);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch never = new CountDownLatch(1);
        List<Integer> ran = new CopyOnWriteArrayList<>();
        dispatcher.submit("t", () -> {
            started.countDown();
            block(never);
        });
        assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
        dispatcher.submit("t", () -> ran.add(1));
        long t0 = System.nanoTime();
        dispatcher.destroy();
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000;
        assertThat(elapsedMs).isGreaterThanOrEqualTo(150).isLessThan(5000);
        assertThat(ran).isEmpty();
        assertThat(warns()).anySatisfy(m -> assertThat(m).contains("버린 알림 1건"));
    }

    private static void block(CountDownLatch latch) {
        try {
            latch.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
