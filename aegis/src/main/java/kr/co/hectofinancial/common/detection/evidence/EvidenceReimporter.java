package kr.co.hectofinancial.common.detection.evidence;

import kr.co.hectofinancial.common.detection.core.SafeText;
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

    /**
     * @param serverId the server whose fallback file was imported (each server only sees its own file, R38)
     * @param blocksRead SYSTEM block lines read (R37)
     * @param blocksInserted BLOCK-table rows inserted from them (the rest already existed)
     */
    public record Result(String serverId, int read, int inserted, int duplicates, int blocksRead,
            int blocksInserted) {
    }

    private final EvidenceFallbackLog log;
    private final EvidenceJdbcRepository repo;
    private final String serverId;

    public EvidenceReimporter(EvidenceFallbackLog log, EvidenceJdbcRepository repo) {
        this(log, repo, null);
    }

    public EvidenceReimporter(EvidenceFallbackLog log, EvidenceJdbcRepository repo, String serverId) {
        this.log = log;
        this.repo = repo;
        this.serverId = serverId;
    }

    /**
     * Imports this server's fallback file. Runs on the library scheduler every {@code aegis.evidence.reimport-ms}
     * (R38) and on demand through the admin API; synchronized, so the two never overlap.
     */
    public synchronized Result reimport() {
        Path file = log.file().toAbsolutePath();
        String base = file.getFileName().toString();
        log.moveTo(unique(file.resolveSibling(base + "." + LocalDateTime.now().format(TS)), IMPORTING));

        int read = 0;
        int inserted = 0;
        int blocksRead = 0;
        int blocksInserted = 0;
        for (Path snap : snapshots(file)) {
            EvidenceFallbackLog.Entries entries = log.readEntries(snap);
            List<DetectionEvent> events = entries.events();
            int n = repo.insertIgnoringDuplicates(events);
            read += events.size();
            inserted += n;
            for (FallbackBlock b : entries.blocks()) {
                try {
                    if (repo.insertSystemBlockIfAbsent(b)) {
                        blocksInserted++;
                    }
                } catch (IllegalArgumentException incomplete) {
                    // a line that can never be inserted must not hold the whole snapshot back (DB errors still do)
                    LOG.error("Skipping incomplete BLOCK line in {}: {}", snap, SafeText.of(String.valueOf(b), 512));
                }
            }
            blocksRead += entries.blocks().size();
            String name = snap.getFileName().toString();
            Path done = unique(snap.resolveSibling(name.substring(0, name.length() - IMPORTING.length())), ".done");
            try {
                Files.move(snap, done);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        Result r = new Result(serverId, read, inserted, read - inserted, blocksRead, blocksInserted);
        if (read > 0 || blocksRead > 0) {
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
