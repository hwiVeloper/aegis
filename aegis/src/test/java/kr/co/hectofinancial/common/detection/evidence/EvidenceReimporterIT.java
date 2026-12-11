package kr.co.hectofinancial.common.detection.evidence;

import static kr.co.hectofinancial.common.detection.evidence.EvidenceTestData.event;
import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

@ExtendWith(OutputCaptureExtension.class)
class EvidenceReimporterIT {

    @TempDir
    Path dir;

    private final EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables());

    /** The reimporters in this class are built without a server id. */
    private static EvidenceReimporter.Result result(int read, int inserted, int duplicates) {
        return new EvidenceReimporter.Result(null, read, inserted, duplicates, 0, 0);
    }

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

        assertThat(r).isEqualTo(result(2, 1, 1));
        assertThat(file).doesNotExist();
        try (Stream<Path> s = Files.list(dir)) {
            assertThat(s.map(p -> p.getFileName().toString()))
                    .anyMatch(n -> n.matches("evidence\\.log\\.\\d{14}(-\\d+)?\\.done"));
        }
        assertThat(repo.countAll()).isEqualTo(2);
    }

    @Test
    void incompleteBlockLine_isLoggedSanitisedAndCapped(CapturedOutput out) throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        // a tampered line: no dimension (so it can never be inserted) and a forged, oversized subject
        log.writeBlock(FallbackBlock.of(null, "x\r\nFORGED\u2028" + "y".repeat(3000), null, null, null, null));

        new EvidenceReimporter(log, repo).reimport();

        String line = out.getAll().lines().filter(l -> l.contains("Skipping incomplete BLOCK line")).findFirst()
                .orElseThrow();
        assertThat(line).doesNotContain("\u2028");
        assertThat(out.getAll()).doesNotContain("\nFORGED");
        assertThat(line.getBytes(java.nio.charset.StandardCharsets.UTF_8).length).isLessThan(1000);
    }

    @Test
    void reimport_noFile_isNoop() {
        EvidenceFallbackLog log = new EvidenceFallbackLog(dir.resolve("none.log"), EvidenceFallbackLog.newObjectMapper());
        assertThat(new EvidenceReimporter(log, repo).reimport()).isEqualTo(result(0, 0, 0));
    }

    @Test
    void reimport_dbFailure_keepsEvents_andRetryWorks() throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        log.write(List.of(event("x1"), event("x2")));
        EvidenceJdbcRepository broken = new EvidenceJdbcRepository(
                new org.springframework.jdbc.datasource.DriverManagerDataSource("jdbc:h2:mem:nosuch;IFEXISTS=TRUE", "sa", ""), DbTestSupport.tables());
        try {
            new EvidenceReimporter(log, broken).reimport();
            org.junit.jupiter.api.Assertions.fail("expected failure");
        } catch (RuntimeException expected) {
            // events must still be on disk
        }
        EvidenceReimporter.Result r = new EvidenceReimporter(log, repo).reimport();
        assertThat(r).isEqualTo(result(2, 2, 0));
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

    @Test
    void failedThenRetry_sameSecond_neverOverwritesSnapshot() throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        EvidenceJdbcRepository broken = new EvidenceJdbcRepository(
                new org.springframework.jdbc.datasource.DriverManagerDataSource("jdbc:h2:mem:nosuch;IFEXISTS=TRUE", "sa", ""), DbTestSupport.tables());
        for (int round = 0; round < 3; round++) {
            log.write(List.of(event("f" + round)));
            try {
                new EvidenceReimporter(log, broken).reimport();
                org.junit.jupiter.api.Assertions.fail("expected failure");
            } catch (RuntimeException expected) {
                // snapshot stays
            }
        }
        EvidenceReimporter.Result r = new EvidenceReimporter(log, repo).reimport();
        assertThat(r).isEqualTo(result(3, 3, 0));
        assertThat(repo.countAll()).isEqualTo(3);
    }

    @Test
    void successThenSuccess_sameSecond_doesNotStall() throws Exception {
        Path file = dir.resolve("evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        EvidenceReimporter reimporter = new EvidenceReimporter(log, repo);
        for (int round = 0; round < 4; round++) {
            log.write(List.of(event("s" + round)));
            assertThat(reimporter.reimport()).isEqualTo(result(1, 1, 0));
        }
        try (Stream<Path> s = Files.list(dir)) {
            assertThat(s.filter(p -> p.getFileName().toString().endsWith(".done")).count()).isEqualTo(4);
        }
        assertThat(repo.countAll()).isEqualTo(4);
    }
}
