package com.example.detection.evidence;

import static com.example.detection.evidence.EvidenceTestData.event;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.example.detection.config.DetectionProperties;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.support.DbTestSupport;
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
        return new AsyncEvidenceWriter(new EvidenceJdbcRepository(ds), fallback, alert, cfg);
    }

    @Test
    void batchesWithinFlushInterval() throws Exception {
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource());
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
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource());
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
        assertThat(new EvidenceJdbcRepository(DbTestSupport.dataSource()).countAll()).isZero();
    }

    @Test
    void publish_neverThrows_evenIfFallbackUnwritable() throws Exception {
        Path blocker = dir.resolve("blocker");
        Files.writeString(blocker, "x");
        EvidenceFallbackLog bad = new EvidenceFallbackLog(blocker.resolve("child.log"),
                EvidenceFallbackLog.newObjectMapper());
        DetectionProperties.Evidence cfg = new DetectionProperties.Evidence();
        cfg.setQueueCapacity(1);
        writer = new AsyncEvidenceWriter(new EvidenceJdbcRepository(DbTestSupport.dataSource()), bad, alert, cfg);
        writer.publish(event());
        writer.publish(event());
    }
}
