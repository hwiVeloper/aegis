package com.example.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class DetectionSchedulerTest {

    static void await(java.util.function.BooleanSupplier c) throws InterruptedException {
        long end = System.currentTimeMillis() + 5000;
        while (!c.getAsBoolean() && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
    }

    @Test
    void taskException_doesNotCancelSchedule() throws Exception {
        DetectionScheduler s = new DetectionScheduler();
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
        DetectionScheduler s = new DetectionScheduler();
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
        DetectionScheduler s = new DetectionScheduler();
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
        s.scheduleWithFixedDelay("late", runs::incrementAndGet, 10); // ignored, no exception
    }

    @Test
    void cron_runsAndSurvivesFailure() throws Exception {
        DetectionScheduler s = new DetectionScheduler();
        try {
            AtomicInteger runs = new AtomicInteger();
            s.scheduleCron("c", () -> {
                runs.incrementAndGet();
                throw new RuntimeException("x");
            }, "* * * * * *");
            await(() -> runs.get() >= 2);
            assertThat(runs.get()).isGreaterThanOrEqualTo(2);
        } finally {
            s.stop();
        }
    }

    @Test
    void invalidCron_isRejected() {
        DetectionScheduler s = new DetectionScheduler();
        try {
            assertThatThrownBy(() -> s.scheduleCron("c", () -> { }, "nonsense"))
                    .isInstanceOf(IllegalArgumentException.class);
        } finally {
            s.stop();
        }
    }
}
