package com.example.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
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
                seconds.add(System.currentTimeMillis() / 1000);
                throw new RuntimeException("x");
            }, "* * * * * *");
            await(() -> seconds.size() >= 3);
            assertThat(seconds.size()).isGreaterThanOrEqualTo(3);
            assertThat(seconds).doesNotHaveDuplicates();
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
}
