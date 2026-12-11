package kr.co.hectofinancial.common.detection.evidence;

import static kr.co.hectofinancial.common.detection.evidence.EvidenceTestData.event;
import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EvidenceFallbackLogTest {

    @TempDir
    Path dir;

    @Test
    void writeAndReadAll_roundTripsAndAppends() throws Exception {
        Path file = dir.resolve("sub/evidence.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        DetectionEvent a = event("a");
        log.write(List.of(a));
        log.write(List.of(event("b"), event("c")));

        assertThat(Files.readAllLines(file)).hasSize(3);
        List<DetectionEvent> read = log.readAll();
        assertThat(read).extracting(DetectionEvent::eventId).containsExactly("a", "b", "c");
        assertThat(read.get(0)).isEqualTo(a);
    }

    @Test
    void clientHeaders_roundTripThroughFallbackFile_keepingOrder() {
        EvidenceFallbackLog log = new EvidenceFallbackLog(dir.resolve("h.log"), EvidenceFallbackLog.newObjectMapper());
        java.util.Map<String, String> h = new java.util.LinkedHashMap<>();
        h.put("X-Os-Version", "14");
        h.put("X-App-Version", "5.2.1");
        h.put("A-Last", "한글");
        DetectionEvent e = EvidenceTestData.withHeaders("h1", h);
        log.write(List.of(e));
        DetectionEvent back = log.readAll().get(0);
        assertThat(back).isEqualTo(e);
        assertThat(List.copyOf(back.clientHeaders().keySet())).containsExactly("X-Os-Version", "X-App-Version", "A-Last");
    }

    @Test
    void readAll_missingFile_isEmpty_and_malformedLineSkipped() throws Exception {
        Path file = dir.resolve("e.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        assertThat(log.readAll()).isEmpty();
        log.write(List.of(event("a")));
        Files.writeString(file, "{broken\n", java.nio.file.StandardOpenOption.APPEND);
        assertThat(log.readAll()).hasSize(1);
    }

    @Test
    void unparseableLine_isLoggedSanitisedAndCapped() throws Exception {
        Path file = dir.resolve("u.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        String garbage = "{broken\u001b[31m\u2028" + "z".repeat(2000);
        Files.writeString(file, garbage + "\n", java.nio.charset.StandardCharsets.UTF_8);

        ch.qos.logback.classic.Logger logger =
                (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(EvidenceFallbackLog.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> appender =
                new ch.qos.logback.core.read.ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            assertThat(log.readAll()).isEmpty();
        } finally {
            logger.detachAppender(appender);
        }
        String msg = appender.list.stream().map(ch.qos.logback.classic.spi.ILoggingEvent::getFormattedMessage)
                .filter(m -> m.startsWith("Unparseable evidence line")).findFirst().orElseThrow();
        assertThat(msg).doesNotContain("\u001b").doesNotContain("\u2028").contains("{broken[31m");
        String logged = msg.substring(msg.indexOf("{broken"));
        int zs = (int) logged.chars().filter(c -> c == 'z').count();
        assertThat(logged.getBytes(java.nio.charset.StandardCharsets.UTF_8)).hasSizeLessThanOrEqualTo(512);
        assertThat(zs).isPositive().isLessThan(512);
    }

    @Test
    void write_withInterruptFlagSet_stillWritesAndKeepsFlag() throws Exception {
        Path file = dir.resolve("i.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        Thread.currentThread().interrupt();
        try {
            log.write(List.of(event("a")));
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
        assertThat(log.readAll()).hasSize(1);
    }

    @Test
    void blockLines_areTypedAndKeptApartFromEvents() throws Exception {
        Path file = dir.resolve("b.log");
        EvidenceFallbackLog log = new EvidenceFallbackLog(file, EvidenceFallbackLog.newObjectMapper());
        java.time.Instant t = java.time.Instant.parse("2026-12-10T01:02:03.456Z");
        FallbackBlock b = FallbackBlock.of(kr.co.hectofinancial.common.detection.core.Dimension.USER, "ab".repeat(32),
                kr.co.hectofinancial.common.detection.core.Stage.TEMP_BLOCK, kr.co.hectofinancial.common.detection.core.RuleId.R01, t,
                t.plusSeconds(600));
        log.write(List.of(event("a")));
        log.writeBlock(b);

        assertThat(Files.readAllLines(file).get(1)).startsWith("{\"type\":\"BLOCK\"");
        assertThat(log.readAll()).extracting(DetectionEvent::eventId).containsExactly("a");
        EvidenceFallbackLog.Entries entries = log.readEntries(file);
        assertThat(entries.events()).hasSize(1);
        assertThat(entries.blocks()).containsExactly(b);
    }
}
