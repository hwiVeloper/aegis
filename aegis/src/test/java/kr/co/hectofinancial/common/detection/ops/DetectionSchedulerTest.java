package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.support.TestClock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.List;
import org.springframework.scheduling.support.CronExpression;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class DetectionSchedulerTest {

    static void await(java.util.function.BooleanSupplier c) throws InterruptedException {
        long end = System.currentTimeMillis() + 5000;
        while (!c.getAsBoolean() && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
    }

    private static DetectionScheduler started() {
        DetectionScheduler s = new DetectionScheduler();
        s.start();
        return s;
    }

    @Test
    void taskException_doesNotCancelSchedule() throws Exception {
        DetectionScheduler s = started();
        try {
            AtomicInteger runs = new AtomicInteger();
            s.scheduleWithFixedDelay("boom", () -> {
                runs.incrementAndGet();
                throw new IllegalStateException("x");
            }, 10);
            await(() -> runs.get() >= 3);
            assertThat(runs.get()).isGreaterThanOrEqualTo(3);
        } finally {
            s.stop();
        }
    }

    @Test
    void errorThrown_doesNotCancelSchedule() throws Exception {
        DetectionScheduler s = started();
        try {
            AtomicInteger runs = new AtomicInteger();
            s.scheduleWithFixedDelay("err", () -> {
                runs.incrementAndGet();
                throw new AssertionError("x");
            }, 10);
            await(() -> runs.get() >= 3);
            assertThat(runs.get()).isGreaterThanOrEqualTo(3);
        } finally {
            s.stop();
        }
    }

    @Test
    void stop_shutsDownAndStopsRunning() throws Exception {
        DetectionScheduler s = started();
        AtomicInteger runs = new AtomicInteger();
        s.scheduleWithFixedDelay("t", runs::incrementAndGet, 10);
        await(() -> runs.get() >= 1);
        assertThat(s.isRunning()).isTrue();
        s.stop();
        assertThat(s.isRunning()).isFalse();
        Thread.sleep(50);
        int after = runs.get();
        Thread.sleep(100);
        assertThat(runs.get()).isEqualTo(after);
    }

    @Test
    void restart_resumesRegisteredTasks() throws Exception {
        DetectionScheduler s = started();
        try {
            AtomicInteger runs = new AtomicInteger();
            s.scheduleWithFixedDelay("t", runs::incrementAndGet, 10);
            await(() -> runs.get() >= 1);
            s.stop();
            Thread.sleep(50);
            int stopped = runs.get();
            s.start();
            assertThat(s.isRunning()).isTrue();
            await(() -> runs.get() > stopped + 1);
            assertThat(runs.get()).isGreaterThan(stopped + 1);
        } finally {
            s.stop();
        }
    }

    @Test
    void registrationBeforeStart_runsAfterStart() throws Exception {
        DetectionScheduler s = new DetectionScheduler();
        try {
            AtomicInteger runs = new AtomicInteger();
            s.scheduleWithFixedDelay("early", runs::incrementAndGet, 10);
            Thread.sleep(80);
            assertThat(runs.get()).isZero();
            s.start();
            await(() -> runs.get() >= 2);
            assertThat(runs.get()).isGreaterThanOrEqualTo(2);
        } finally {
            s.stop();
        }
    }

    @Test
    void destroy_stops() {
        DetectionScheduler s = started();
        s.destroy();
        assertThat(s.isRunning()).isFalse();
    }

    @Test
    void nonPositiveDelay_rejectedWithClearMessage() {
        DetectionScheduler s = new DetectionScheduler();
        assertThatThrownBy(() -> s.scheduleWithFixedDelay("x", () -> { }, 0))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("x").hasMessageContaining("0");
        assertThatThrownBy(() -> s.scheduleWithFixedDelay("x", () -> { }, -5))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("-5");
    }

    @Test
    void cron_runsAtMostOncePerFireTimeAndSurvivesFailure() throws Exception {
        DetectionScheduler s = started();
        try {
            List<Long> seconds = new CopyOnWriteArrayList<>();
            s.scheduleCron("c", () -> {
                seconds.add(java.time.Instant.now().getEpochSecond());
                throw new RuntimeException("x");
            }, "* * * * * *");
            await(() -> seconds.size() >= 3);
            assertThat(seconds.size()).isGreaterThanOrEqualTo(3);
            assertThat(seconds).doesNotHaveDuplicates();
        } finally {
            s.stop();
        }
    }

    // ---- cron fire-time computation (deterministic; the real-clock test above can only observe, not prove)

    @Test
    void delayIsRoundedUpSoTheTaskNeverRunsBeforeItsFireTime() {
        Instant next = Instant.parse("2026-12-10T00:00:01Z");
        assertThat(DetectionScheduler.delayMillis(next.minusNanos(1_500_000), next)).isEqualTo(2);
        assertThat(DetectionScheduler.delayMillis(next.minusNanos(1_000_001), next)).isEqualTo(2);
        assertThat(DetectionScheduler.delayMillis(next.minusNanos(1_000_000), next)).isEqualTo(1);
        assertThat(DetectionScheduler.delayMillis(next.minusNanos(10), next)).isEqualTo(1);
        assertThat(DetectionScheduler.delayMillis(next.plusMillis(5), next)).isEqualTo(1);
    }

    @Test
    void nextFireIsStrictlyAfterPreviousScheduledTime_evenIfClockIsBehindIt() {
        CronExpression everySecond = CronExpression.parse("* * * * * *");
        ZonedDateTime prev = ZonedDateTime.of(2026, 12, 10, 0, 0, 1, 0, ZoneOffset.UTC);
        ZonedDateTime earlyNow = prev.minusNanos(400_000);
        ZonedDateTime lateNow = prev.plusNanos(1_300_000_000L);
        assertThat(DetectionScheduler.nextFire(everySecond, prev, earlyNow)).isEqualTo(prev.plusSeconds(1));
        assertThat(DetectionScheduler.nextFire(everySecond, prev, prev)).isEqualTo(prev.plusSeconds(1));
        assertThat(DetectionScheduler.nextFire(everySecond, prev, lateNow)).isEqualTo(prev.plusSeconds(2));
    }

    @Test
    void cron_neverRunsBeforeTheWallClockReachesTheFireTime() throws Exception {
        // frozen clock at 00:00:00.500: the fire time is 00:00:01.000 and must not run until the clock gets there
        TestClock clock = new TestClock(Instant.parse("2026-12-10T00:00:00.500Z"));
        DetectionScheduler s = new DetectionScheduler(clock);
        s.start();
        try {
            AtomicInteger runs = new AtomicInteger();
            s.scheduleCron("c", runs::incrementAndGet, "* * * * * *");
            Thread.sleep(900); // real time well past the 500 ms initial delay
            assertThat(runs.get()).isZero();
            clock.set(Instant.parse("2026-12-10T00:00:01.000Z"));
            await(() -> runs.get() >= 1);
            assertThat(runs.get()).isEqualTo(1);
        } finally {
            s.stop();
        }
    }

    @Test
    void invalidCron_isRejected() {
        DetectionScheduler s = new DetectionScheduler();
        assertThatThrownBy(() -> s.scheduleCron("c", () -> { }, "nonsense"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void taskNames_listsRegistrations_andCancelStopsOneTask() throws Exception {
        DetectionScheduler s = started();
        try {
            AtomicInteger a = new AtomicInteger();
            AtomicInteger b = new AtomicInteger();
            s.scheduleWithFixedDelay("a", a::incrementAndGet, 10);
            s.scheduleWithFixedDelay("b", b::incrementAndGet, 10);
            s.scheduleCron("c", () -> { }, "0 0 3 * * *");
            assertThat(s.taskNames()).containsExactly("a", "b", "c");
            await(() -> a.get() >= 1);

            s.cancel("a");
            assertThat(s.taskNames()).containsExactly("b", "c");
            Thread.sleep(50); // a run that was already executing may finish
            int frozen = a.get();
            int bBefore = b.get();
            await(() -> b.get() >= bBefore + 3);
            assertThat(a.get()).isEqualTo(frozen);
        } finally {
            s.stop();
        }
    }

    @Test
    void cancel_beforeStart_taskNeverRuns() throws Exception {
        DetectionScheduler s = new DetectionScheduler();
        AtomicInteger runs = new AtomicInteger();
        s.scheduleWithFixedDelay("x", runs::incrementAndGet, 5);
        s.cancel("x");
        s.start();
        try {
            Thread.sleep(60);
            assertThat(runs.get()).isZero();
            assertThat(s.taskNames()).isEmpty();
        } finally {
            s.stop();
        }
    }

    @Test
    void disable_stopsEverything_andRefusesLaterWork() throws Exception {
        DetectionScheduler s = started();
        AtomicInteger runs = new AtomicInteger();
        s.scheduleWithFixedDelay("t", runs::incrementAndGet, 5);
        await(() -> runs.get() >= 1);

        s.disable();
        assertThat(s.isRunning()).isFalse();
        assertThat(s.taskNames()).isEmpty();
        s.scheduleWithFixedDelay("late", runs::incrementAndGet, 5);
        s.scheduleCron("late-cron", runs::incrementAndGet, "* * * * * *");
        assertThat(s.scheduleOnce("once", runs::incrementAndGet, 0)).isFalse();
        s.start();
        assertThat(s.isRunning()).isFalse();
        assertThat(s.taskNames()).isEmpty();
        int frozen = runs.get();
        Thread.sleep(60);
        assertThat(runs.get()).isEqualTo(frozen);
    }

    @Test
    void disable_fromInsideATask_stopsTheScheduler() throws Exception {
        DetectionScheduler s = started();
        AtomicInteger runs = new AtomicInteger();
        s.scheduleWithFixedDelay("other", runs::incrementAndGet, 5);
        s.scheduleOnce("decider", s::disable, 20);
        await(() -> !s.isRunning());
        assertThat(s.isRunning()).isFalse();
        assertThat(s.taskNames()).isEmpty();
        int frozen = runs.get();
        Thread.sleep(60);
        assertThat(runs.get()).isEqualTo(frozen);
    }
}
