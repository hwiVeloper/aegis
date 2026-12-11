package kr.co.hectofinancial.common.detection.evidence;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import kr.co.hectofinancial.common.detection.core.SafeText;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * JSON-lines append-only file used when evidence cannot reach the database. Besides evidence events it holds SYSTEM
 * blocks whose BLOCK-table row could not be written ({@link FallbackBlock}, {@code "type":"BLOCK"}, R37).
 */
public class EvidenceFallbackLog {

    private static final Logger LOG = LoggerFactory.getLogger(EvidenceFallbackLog.class);
    /** An unparseable line (torn, corrupted or tampered) is logged through {@link SafeText} and cut to this size. */
    static final int MAX_LOGGED_LINE_BYTES = 512;

    private final Path file;
    private final ObjectMapper om;

    public EvidenceFallbackLog(Path file, ObjectMapper om) {
        this.file = file;
        this.om = om;
    }

    /** Mapper with ISO-8601 instants and tolerance for unknown fields; independent of the host's mapper. */
    public static ObjectMapper newObjectMapper() {
        return new ObjectMapper().registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }

    public Path file() {
        return file;
    }

    /** Events and SYSTEM blocks read from one file. */
    public record Entries(List<DetectionEvent> events, List<FallbackBlock> blocks) {
    }

    /** Appends one line per event and flushes; throws {@link UncheckedIOException} if nothing could be persisted. */
    public synchronized void write(List<DetectionEvent> events) {
        if (events.isEmpty()) {
            return;
        }
        append(events);
    }

    /** Appends one {@code "type":"BLOCK"} line (R37); throws {@link UncheckedIOException} if it could not be written. */
    public synchronized void writeBlock(FallbackBlock block) {
        append(List.of(block));
    }

    private void append(List<?> records) {
        // Files.writeString is interruptible and fails on an interrupted thread: park the flag while writing
        boolean interrupted = Thread.interrupted();
        try {
            StringBuilder sb = new StringBuilder();
            for (Object r : records) {
                sb.append(om.writeValueAsString(r)).append('\n');
            }
            Path parent = file.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(file, sb, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND,
                    StandardOpenOption.WRITE);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public synchronized List<DetectionEvent> readAll() {
        return read(file);
    }

    /**
     * Atomically moves the current file to {@code target} so that events appended afterwards go to a fresh file and
     * cannot be lost between "read" and "rename". Returns false if there is no file.
     */
    synchronized boolean moveTo(Path target) {
        if (!Files.exists(file)) {
            return false;
        }
        try {
            Files.move(file, target); // plain rename: fails rather than replacing an existing target
            return true;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Evidence events only (BLOCK lines are skipped). */
    List<DetectionEvent> read(Path path) {
        return readEntries(path).events();
    }

    /**
     * Events and BLOCK lines of {@code path}. Unparseable lines (e.g. a torn last line after a crash) are logged
     * (sanitised, at most {@value #MAX_LOGGED_LINE_BYTES} bytes of the line) and skipped; they remain in the file.
     */
    public Entries readEntries(Path path) {
        if (!Files.exists(path)) {
            return new Entries(List.of(), List.of());
        }
        List<DetectionEvent> events = new ArrayList<>();
        List<FallbackBlock> blocks = new ArrayList<>();
        try {
            int n = 0;
            for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
                n++;
                if (line.isBlank()) {
                    continue;
                }
                try {
                    JsonNode node = om.readTree(line);
                    if (FallbackBlock.TYPE.equals(node.path("type").asText(null))) {
                        blocks.add(om.treeToValue(node, FallbackBlock.class));
                    } else {
                        events.add(om.treeToValue(node, DetectionEvent.class));
                    }
                } catch (IOException | IllegalArgumentException ex) {
                    LOG.error("Unparseable evidence line {} in {}: {}", n, path,
                            SafeText.of(line, MAX_LOGGED_LINE_BYTES));
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return new Entries(events, blocks);
    }
}
