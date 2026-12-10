package com.example.detection.evidence;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Loads fallback-file evidence into the database. The live file is first moved to an {@code .importing} snapshot so
 * events appended during the import land in a fresh file. A failed import leaves the snapshot in place and the next run
 * picks it up again; duplicates are skipped by EVENT_ID, so retries are safe.
 */
public class EvidenceReimporter {

    private static final Logger LOG = LoggerFactory.getLogger(EvidenceReimporter.class);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");
    private static final String IMPORTING = ".importing";

    public record Result(int read, int inserted, int duplicates) {
    }

    private final EvidenceFallbackLog log;
    private final EvidenceJdbcRepository repo;

    public EvidenceReimporter(EvidenceFallbackLog log, EvidenceJdbcRepository repo) {
        this.log = log;
        this.repo = repo;
    }

    public synchronized Result reimport() {
        Path file = log.file().toAbsolutePath();
        String base = file.getFileName().toString();
        log.moveTo(unique(file.resolveSibling(base + "." + LocalDateTime.now().format(TS)), IMPORTING));

        int read = 0;
        int inserted = 0;
        for (Path snap : snapshots(file)) {
            List<DetectionEvent> events = log.read(snap);
            int n = repo.insertIgnoringDuplicates(events);
            read += events.size();
            inserted += n;
            String name = snap.getFileName().toString();
            Path done = unique(snap.resolveSibling(name.substring(0, name.length() - IMPORTING.length())), ".done");
            try {
                Files.move(snap, done);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        Result r = new Result(read, inserted, read - inserted);
        if (read > 0) {
            LOG.info("Evidence reimport finished: {}", r);
        }
        return r;
    }

    /** First of {@code stem+suffix}, {@code stem-1+suffix}, ... that does not exist; never an existing file. */
    private static Path unique(Path stem, String suffix) {
        Path p = stem.resolveSibling(stem.getFileName() + suffix);
        for (int i = 1; Files.exists(p); i++) {
            p = stem.resolveSibling(stem.getFileName() + "-" + i + suffix);
        }
        return p;
    }

    private static List<Path> snapshots(Path file) {
        List<Path> out = new ArrayList<>();
        String prefix = file.getFileName().toString() + ".";
        Path dir = file.getParent();
        if (dir == null || !Files.isDirectory(dir)) {
            return out; // nothing was ever written to the fallback file
        }
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, p -> {
            String n = p.getFileName().toString();
            return n.startsWith(prefix) && n.endsWith(IMPORTING);
        })) {
            ds.forEach(out::add);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        out.sort(null);
        return out;
    }
}
