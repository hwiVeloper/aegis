package kr.co.hectofinancial.common.detection.evidence;

import static kr.co.hectofinancial.common.detection.evidence.EvidenceTestData.event;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

class AsyncEvidenceWriterIT {

    @TempDir
    Path dir;

    private final DetectionAlertNotifier alert = mock(DetectionAlertNotifier.class);
    private AsyncEvidenceWriter writer;
    private EvidenceFallbackLog fallback;

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
        fallback = new EvidenceFallbackLog(dir.resolve("fallback.log"), EvidenceFallbackLog.newObjectMapper());
    }

    @AfterEach
    void stop() {
        if (writer != null) {
            writer.stop();
        }
    }

    private AsyncEvidenceWriter writer(DataSource ds, int capacity, int batch, long flushMs) {
        DetectionProperties.Evidence cfg = new DetectionProperties.Evidence();
        cfg.setQueueCapacity(capacity);
        cfg.setBatchSize(batch);
        cfg.setFlushIntervalMs(flushMs);
        return new AsyncEvidenceWriter(new EvidenceJdbcRepository(ds, DbTestSupport.tables()), fallback, alert, cfg,
                metrics(), new DetectionActivation());
    }

    @Test
    void batchesWithinFlushInterval() throws Exception {
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables());
        writer = writer(DbTestSupport.dataSource(), 100, 500, 1000);
        writer.start();
        for (int i = 0; i < 3; i++) {
            writer.publish(event());
        }
        for (int i = 0; i < 5 && repo.countAll() < 3; i++) {
            Thread.sleep(1000);
        }
        assertThat(repo.countAll()).isEqualTo(3);
        assertThat(fallback.readAll()).isEmpty();
    }

    @Test
    void inactive_writesNothingAnywhere_andStartsNoThread() throws Exception {
        DetectionProperties.Evidence cfg = new DetectionProperties.Evidence();
        cfg.setFlushIntervalMs(10);
        DetectionActivation activation = new DetectionActivation();
        activation.deactivate("tables missing");
        writer = new AsyncEvidenceWriter(new EvidenceJdbcRepository(DbTestSupport.dataSource(),
                DbTestSupport.tables()), fallback, alert, cfg,
                new kr.co.hectofinancial.common.detection.ops.DetectionMetrics(
                        new io.micrometer.core.instrument.simple.SimpleMeterRegistry()), activation);
        long workersBefore = writerThreads();
        writer.start();
        assertThat(writerThreads()).isEqualTo(workersBefore);
        writer.publish(event());
        writer.stop();
        Thread.sleep(50);
        assertThat(new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables()).countAll()).isZero();
        assertThat(fallback.readAll()).isEmpty();
        verify(alert, never()).evidenceFallback(anyInt(), anyString());
    }

    private static long writerThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().equals("detection-evidence-writer") && t.isAlive()).count();
    }

    @Test
    void workerThread_isNamedDaemon() throws Exception {
        writer = writer(DbTestSupport.dataSource(), 100, 500, 1000);
        writer.start();
        Thread t = Thread.getAllStackTraces().keySet().stream()
                .filter(x -> x.getName().equals("detection-evidence-writer")).findFirst().orElseThrow();
        assertThat(t.isDaemon()).isTrue();
        writer.stop();
        assertThat(writer.isRunning()).isFalse();
    }

    @Test
    void dbDown_fallsBackToFile() throws Exception {
        DataSource broken = new DriverManagerDataSource("jdbc:h2:mem:nonexistent-broken;IFEXISTS=TRUE", "sa", "");
        writer = writer(broken, 100, 500, 100);
        writer.start();
        for (int i = 0; i < 3; i++) {
            writer.publish(event());
        }
        for (int i = 0; i < 50 && fallback.readAll().size() < 3; i++) {
            Thread.sleep(100);
        }
        assertThat(Files.readAllLines(dir.resolve("fallback.log"))).hasSize(3);
        verify(alert).evidenceFallback(3, "DB_ERROR");
    }

    @Test
    void tableMissing_fallsBackToFile() throws Exception {
        DataSource noSchema = new DriverManagerDataSource("jdbc:h2:mem:noschema;MODE=Oracle;DB_CLOSE_DELAY=-1", "sa", "");
        writer = writer(noSchema, 100, 500, 100);
        writer.publish(event());
        writer.publish(event());
        writer.stop(); // never started: stop() still drains to DB, fails, goes to file
        assertThat(fallback.readAll()).hasSize(2);
    }

    @Test
    void queueFull_fallsBackImmediately() throws Exception {
        writer = writer(DbTestSupport.dataSource(), 1, 500, 1000); // worker not started
        writer.publish(event());
        writer.publish(event());
        assertThat(Files.readAllLines(dir.resolve("fallback.log"))).hasSize(1);
        verify(alert).evidenceFallback(1, "QUEUE_FULL");
    }

    @Test
    void stop_drainsQueue() throws Exception {
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables());
        writer = writer(DbTestSupport.dataSource(), 1000, 7, 60_000);
        writer.start();
        for (int i = 0; i < 25; i++) {
            writer.publish(event());
        }
        writer.stop();
        assertThat(repo.countAll()).isEqualTo(25);
        verify(alert, never()).evidenceFallback(anyInt(), anyString());
    }

    @Test
    void publishAfterStop_goesToFile() throws Exception {
        writer = writer(DbTestSupport.dataSource(), 100, 500, 1000);
        writer.start();
        writer.stop();
        writer.publish(event());
        assertThat(fallback.readAll()).hasSize(1);
        assertThat(new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables()).countAll()).isZero();
    }

    @Test
    void publish_neverThrows_evenIfFallbackUnwritable() throws Exception {
        Path blocker = dir.resolve("blocker");
        Files.writeString(blocker, "x");
        EvidenceFallbackLog bad = new EvidenceFallbackLog(blocker.resolve("child.log"),
                EvidenceFallbackLog.newObjectMapper());
        DetectionProperties.Evidence cfg = new DetectionProperties.Evidence();
        cfg.setQueueCapacity(1);
        writer = new AsyncEvidenceWriter(new EvidenceJdbcRepository(DbTestSupport.dataSource(),
                DbTestSupport.tables()), bad, alert, cfg, metrics(), new DetectionActivation());
        writer.publish(event());
        writer.publish(event());
    }

    private static kr.co.hectofinancial.common.detection.ops.DetectionMetrics metrics() {
        return new kr.co.hectofinancial.common.detection.ops.DetectionMetrics(
                new io.micrometer.core.instrument.simple.SimpleMeterRegistry());
    }

    private AsyncEvidenceWriter writerWith(EvidenceJdbcRepository repo, int capacity, int batch, long flushMs) {
        DetectionProperties.Evidence cfg = new DetectionProperties.Evidence();
        cfg.setQueueCapacity(capacity);
        cfg.setBatchSize(batch);
        cfg.setFlushIntervalMs(flushMs);
        return new AsyncEvidenceWriter(repo, fallback, alert, cfg, metrics(), new DetectionActivation());
    }

    @Test
    void publishRacingWithStop_eventReachesFile() throws Exception {
        writer = writer(DbTestSupport.dataSource(), 100, 500, 1000);
        writer.start();
        // stop() completes between publish()'s stopped-check and its offer
        writer.setPublishHook(() -> {
            writer.setPublishHook(null);
            writer.stop();
        });
        writer.publish(event("raced"));
        assertThat(fallback.readAll()).extracting(DetectionEvent::eventId).containsExactly("raced");
        assertThat(new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables()).countAll()).isZero();
    }

    @Test
    void interrupt_withBatchInHand_goesToFile() throws Exception {
        writer = writer(DbTestSupport.dataSource(), 100, 500, 60_000);
        writer.start();
        writer.publish(event("i1"));
        writer.publish(event("i2"));
        Thread.sleep(400); // worker has polled both into its local batch and waits for the flush interval
        Thread t = Thread.getAllStackTraces().keySet().stream()
                .filter(x -> x.getName().equals("detection-evidence-writer")).findFirst().orElseThrow();
        t.interrupt();
        for (int i = 0; i < 50 && fallback.readAll().size() < 2; i++) {
            Thread.sleep(100);
        }
        assertThat(fallback.readAll()).extracting(DetectionEvent::eventId).containsExactlyInAnyOrder("i1", "i2");
        assertThat(writer.isRunning()).isFalse();
        writer.publish(event("after"));
        assertThat(fallback.readAll()).hasSize(3);
    }

    @Test
    void errorInRepository_batchGoesToFile_workerSurvives() throws Exception {
        EvidenceJdbcRepository repo = mock(EvidenceJdbcRepository.class);
        org.mockito.Mockito.doThrow(new Error("boom")).when(repo).insertBatch(org.mockito.ArgumentMatchers.anyList());
        writer = writerWith(repo, 100, 500, 50);
        writer.start();
        writer.publish(event("e1"));
        for (int i = 0; i < 50 && fallback.readAll().size() < 1; i++) {
            Thread.sleep(100);
        }
        writer.publish(event("e2"));
        for (int i = 0; i < 50 && fallback.readAll().size() < 2; i++) {
            Thread.sleep(100);
        }
        assertThat(fallback.readAll()).hasSize(2);
        assertThat(writer.isRunning()).isTrue();
        verify(alert, org.mockito.Mockito.atLeast(2)).evidenceFallback(1, "DB_ERROR");
    }

    @Test
    void hungDb_stopDoesNotBlock_queuedEventsGoToFile() throws Exception {
        java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        EvidenceJdbcRepository repo = mock(EvidenceJdbcRepository.class);
        org.mockito.Mockito.doAnswer(inv -> {
            entered.countDown();
            release.await();
            return null;
        }).when(repo).insertBatch(org.mockito.ArgumentMatchers.anyList());
        writer = writerWith(repo, 100, 1, 50);
        writer.setJoinTimeoutMs(300);
        writer.start();
        writer.publish(event("inflight"));
        assertThat(entered.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
        writer.publish(event("q1"));
        writer.publish(event("q2"));
        long t0 = System.nanoTime();
        writer.stop();
        assertThat((System.nanoTime() - t0) / 1_000_000).isLessThan(5000);
        assertThat(fallback.readAll()).extracting(DetectionEvent::eventId).containsExactlyInAnyOrder("q1", "q2");
        release.countDown();
    }
}
