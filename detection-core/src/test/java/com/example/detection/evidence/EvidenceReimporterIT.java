package com.example.detection.evidence;

import static com.example.detection.evidence.EvidenceTestData.event;
import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.support.DbTestSupport;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EvidenceReimporterIT {

    @TempDir
    Path dir;

    private final EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource());

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    @Test
    void reimport_insertsAndRenamesFile() throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        repo.insertBatch(List.of(event("already")));
        log.write(List.of(event("already"), event("fresh")));

        EvidenceReimporter.Result r = new EvidenceReimporter(log, repo).reimport();

        assertThat(r).isEqualTo(new EvidenceReimporter.Result(2, 1, 1));
        assertThat(file).doesNotExist();
        try (Stream<Path> s = Files.list(dir)) {
            assertThat(s.map(p -> p.getFileName().toString()))
                    .anyMatch(n -> n.matches("evidence\\.log\\.\\d{14}\\.done"));
        }
        assertThat(repo.countAll()).isEqualTo(2);
    }

    @Test
    void reimport_noFile_isNoop() {
        EvidenceFallbackLog log = new EvidenceFallbackLog(dir.resolve("none.log"), EvidenceFallbackLog.newObjectMapper());
        assertThat(new EvidenceReimporter(log, repo).reimport()).isEqualTo(new EvidenceReimporter.Result(0, 0, 0));
    }

    @Test
    void reimport_dbFailure_keepsEvents_andRetryWorks() throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        log.write(List.of(event("x1"), event("x2")));
        EvidenceJdbcRepository broken = new EvidenceJdbcRepository(
                new org.springframework.jdbc.datasource.DriverManagerDataSource("jdbc:h2:mem:nosuch;IFEXISTS=TRUE", "sa", ""));
        try {
            new EvidenceReimporter(log, broken).reimport();
            org.junit.jupiter.api.Assertions.fail("expected failure");
        } catch (RuntimeException expected) {
            // events must still be on disk
        }
        EvidenceReimporter.Result r = new EvidenceReimporter(log, repo).reimport();
        assertThat(r).isEqualTo(new EvidenceReimporter.Result(2, 2, 0));
    }

    @Test
    void reimport_eventsWrittenAfterSnapshot_notLost() throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        log.write(List.of(event("a")));
        new EvidenceReimporter(log, repo).reimport();
        log.write(List.of(event("b")));
        assertThat(file).exists();
        assertThat(log.readAll()).hasSize(1);
    }
}
