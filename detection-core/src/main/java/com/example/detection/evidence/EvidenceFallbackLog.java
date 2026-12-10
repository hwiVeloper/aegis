package com.example.detection.evidence;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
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

/** JSON-lines append-only file used when evidence cannot reach the database. */
public class EvidenceFallbackLog {

    private static final Logger LOG = LoggerFactory.getLogger(EvidenceFallbackLog.class);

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

    /** Appends one line per event and flushes; throws {@link UncheckedIOException} if nothing could be persisted. */
    public synchronized void write(List<DetectionEvent> events) {
        if (events.isEmpty()) {
            return;
        }
        // Files.writeString is interruptible and fails on an interrupted thread: park the flag while writing
        boolean interrupted = Thread.interrupted();
        try {
            StringBuilder sb = new StringBuilder();
            for (DetectionEvent e : events) {
                sb.append(om.writeValueAsString(e)).append('\n');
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

    /** Unparseable lines (e.g. a torn last line after a crash) are logged and skipped; they remain in the file. */
    List<DetectionEvent> read(Path path) {
        if (!Files.exists(path)) {
            return List.of();
        }
        List<DetectionEvent> out = new ArrayList<>();
        try {
            int n = 0;
            for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
                n++;
                if (line.isBlank()) {
                    continue;
                }
                try {
                    out.add(om.readValue(line, DetectionEvent.class));
                } catch (IOException ex) {
                    LOG.error("Unparseable evidence line {} in {}: {}", n, path, line);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out;
    }
}
