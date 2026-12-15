package kr.co.hectofinancial.common.detection.evidence;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.PageResponse;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.identity.ClientHeaders;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;
import javax.sql.DataSource;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * JDBC access to the EVENT table ({@link DetectionTables#event()}). Timestamps are stored and read as UTC irrespective
 * of the JVM zone. Free-text columns are truncated to their width in <em>bytes</em> (Oracle VARCHAR2 defaults to byte
 * semantics) so one oversized value can never fail a whole batch.
 */
public class EvidenceJdbcRepository {

    /**
     * Every EVENT column the library reads or writes, in bind order. The startup table check selects exactly these,
     * so a change here is checked automatically.
     */
    public static final List<String> COLUMNS = List.of("EVENT_ID", "OCCURRED_AT", "SERVER_ID", "DIMENSION",
            "SUBJECT_HASH", "CLIENT_IP", "DEVICE_HASH", "CLIENT_HEADERS", "USER_AGENT", "HTTP_METHOD",
            "REQUEST_PATH", "RULE_ID", "RULE_MODE", "OBSERVED", "THRESHOLD", "PREV_STAGE", "NEW_STAGE", "ACTION",
            "WOULD_BE_ACTION", "TRACE_ID", "DETAIL");
    private static final String SELECT_COLUMNS = String.join(", ", COLUMNS);

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final DetectionTables tables;
    private final String insertSql;
    private final DetectionIdGenerator ids;

    public EvidenceJdbcRepository(DataSource dataSource, DetectionTables tables) {
        this(dataSource, tables, 10);
    }

    /**
     * Writes run in explicit transactions so a pool with auto-commit=false cannot discard evidence (R17). The
     * transaction manager is private and bound to exactly this DataSource, never a host-provided one.
     */
    public EvidenceJdbcRepository(DataSource dataSource, DetectionTables tables, int queryTimeoutSeconds) {
        this(dataSource, tables, queryTimeoutSeconds, Clock.systemUTC());
    }

    public EvidenceJdbcRepository(DataSource dataSource, DetectionTables tables, int queryTimeoutSeconds,
            Clock clock) {
        this(dataSource, tables, queryTimeoutSeconds, clock, SequenceIdGenerator.defaults(dataSource, tables, clock));
    }

    /** @param ids numbers the BLOCK_ID of re-imported SYSTEM blocks ({@code aegis.jdbc.id}) */
    public EvidenceJdbcRepository(DataSource dataSource, DetectionTables tables, int queryTimeoutSeconds,
            Clock clock, DetectionIdGenerator ids) {
        this.ids = ids;
        this.clock = clock;
        this.tables = tables;
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(queryTimeoutSeconds);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.insertSql = "INSERT INTO " + tables.event() + " (" + SELECT_COLUMNS + ") VALUES ("
                + String.join(",", java.util.Collections.nCopies(COLUMNS.size(), "?")) + ")";
    }

    /** All-or-nothing from the caller's view: any exception means the caller must treat the whole batch as unsaved. */
    public void insertBatch(List<DetectionEvent> events) {
        if (events.isEmpty()) {
            return;
        }
        tx.executeWithoutResult(s -> jdbc.batchUpdate(insertSql, events, events.size(), (ps, e) -> bind(ps, e)));
    }

    /** Row-by-row insert that skips rows whose EVENT_ID already exists. Returns the number of newly inserted rows. */
    public int insertIgnoringDuplicates(List<DetectionEvent> events) {
        int inserted = 0;
        for (DetectionEvent e : events) {
            try {
                tx.executeWithoutResult(s -> jdbc.update(insertSql, ps -> bind(ps, e)));
                inserted++;
            } catch (DuplicateKeyException dup) {
                // already stored
            }
        }
        return inserted;
    }

    /** Two SYSTEM rows of the same subject and type starting this close together are the same block (R37). */
    static final Duration SAME_BLOCK_WINDOW = Duration.ofSeconds(5);

    /**
     * Inserts a SYSTEM BLOCK-table row from a fallback BLOCK line unless an equal SYSTEM row (same dimension,
     * subject and block type, started within {@link #SAME_BLOCK_WINDOW}) already exists, so a retried snapshot or a row
     * that another path wrote meanwhile never duplicates. Returns true when a row was inserted.
     */
    public boolean insertSystemBlockIfAbsent(FallbackBlock b) {
        if (b.dimension() == null || b.subjectHash() == null || b.blockType() == null || b.startedAt() == null) {
            throw new IllegalArgumentException("incomplete BLOCK line");
        }
        Calendar utc = utc();
        Boolean inserted = tx.execute(s -> {
            Long existing = jdbc.query("SELECT COUNT(*) FROM " + tables.block()
                    + " WHERE DIMENSION = ? AND SUBJECT_HASH = ? AND BLOCK_TYPE = ? AND CREATED_BY = 'SYSTEM'"
                    + " AND STARTED_AT >= ? AND STARTED_AT <= ?", ps -> {
                        ps.setString(1, b.dimension().name());
                        ps.setString(2, b.subjectHash());
                        ps.setString(3, b.blockType().name());
                        ps.setTimestamp(4, Timestamp.from(b.startedAt().minus(SAME_BLOCK_WINDOW)), utc);
                        ps.setTimestamp(5, Timestamp.from(b.startedAt().plus(SAME_BLOCK_WINDOW)), utc);
                    }, rs -> rs.next() ? rs.getLong(1) : 0L);
            if (existing != null && existing > 0) {
                return false;
            }
            String key = ids.next(IdTable.BLOCK);
            jdbc.update("INSERT INTO " + tables.block() + " (BLOCK_ID, DIMENSION, SUBJECT_HASH, BLOCK_TYPE, "
                    + "CAUSE_RULE, STARTED_AT, EXPIRES_AT, CREATED_BY, HIT_COUNT) VALUES (?,?,?,?,?,?,?,'SYSTEM',0)",
                    ps -> {
                        ps.setString(1, key);
                        ps.setString(2, b.dimension().name());
                        ps.setString(3, b.subjectHash());
                        ps.setString(4, b.blockType().name());
                        if (b.causeRule() == null) {
                            ps.setNull(5, Types.VARCHAR);
                        } else {
                            ps.setString(5, b.causeRule().name());
                        }
                        ps.setTimestamp(6, Timestamp.from(b.startedAt()), utc);
                        if (b.expiresAt() == null) {
                            ps.setNull(7, Types.TIMESTAMP);
                        } else {
                            ps.setTimestamp(7, Timestamp.from(b.expiresAt()), utc);
                        }
                    });
            return true;
        });
        return Boolean.TRUE.equals(inserted);
    }

    public long countAll() {
        Long n = jdbc.queryForObject("SELECT COUNT(*) FROM " + tables.event(), Long.class);
        return n == null ? 0 : n;
    }

    public Instant findOccurredAt(String eventId) {
        return jdbc.query("SELECT OCCURRED_AT FROM " + tables.event() + " WHERE EVENT_ID = ?", rs -> {
            if (!rs.next()) {
                return null;
            }
            Timestamp ts = rs.getTimestamp(1, utc());
            return ts == null ? null : ts.toInstant();
        }, eventId);
    }

    /** Filter for {@link #search}; every field except page/size is optional. {@code page} is zero-based. */
    public record EventSearch(Instant from, Instant to, RuleId ruleId, Dimension dimension, String subjectHash,
            Action action, int page, int size) {
    }

    public static final int MAX_PAGE_SIZE = 200;
    static final Duration DEFAULT_WINDOW = Duration.ofHours(24);

    /**
     * Newest first. Without {@code from} the window starts 24 hours before {@code to} (or before now); {@code from}
     * is inclusive, {@code to} exclusive. {@code size} above {@value #MAX_PAGE_SIZE} is clamped.
     *
     * @throws IllegalArgumentException for a negative page, a size below 1 or {@code from} not before {@code to}
     */
    public PageResponse<DetectionEvent> search(EventSearch q) {
        if (q.page() < 0 || q.size() < 1) {
            throw new IllegalArgumentException("page must be >= 0 and size >= 1");
        }
        int size = Math.min(q.size(), MAX_PAGE_SIZE);
        Instant to = q.to();
        Instant from = q.from() != null ? q.from() : (to != null ? to : clock.instant()).minus(DEFAULT_WINDOW);
        if (to != null && !from.isBefore(to)) {
            throw new IllegalArgumentException("from must be before to");
        }
        StringBuilder where = new StringBuilder(" WHERE OCCURRED_AT >= ?");
        List<Object> args = new ArrayList<>();
        args.add(Timestamp.from(from));
        if (to != null) {
            where.append(" AND OCCURRED_AT < ?");
            args.add(Timestamp.from(to));
        }
        if (q.ruleId() != null) {
            where.append(" AND RULE_ID = ?");
            args.add(q.ruleId().name());
        }
        if (q.dimension() != null) {
            where.append(" AND DIMENSION = ?");
            args.add(q.dimension().name());
        }
        if (q.subjectHash() != null && !q.subjectHash().isBlank()) {
            where.append(" AND SUBJECT_HASH = ?");
            args.add(q.subjectHash());
        }
        if (q.action() != null) {
            where.append(" AND ACTION = ?");
            args.add(q.action().name());
        }
        Long total = jdbc.query("SELECT COUNT(*) FROM " + tables.event() + where, ps -> bindAll(ps, args),
                rs -> rs.next() ? rs.getLong(1) : 0L);
        List<Object> pageArgs = new ArrayList<>(args);
        long offset = (long) q.page() * size;
        pageArgs.add(offset + size);
        pageArgs.add(offset);
        List<DetectionEvent> items = jdbc.query(DetectionTables.page("SELECT " + SELECT_COLUMNS + " FROM "
                + tables.event() + where + " ORDER BY OCCURRED_AT DESC, EVENT_ID"),
                ps -> bindAll(ps, pageArgs), (rs, i) -> map(rs));
        return new PageResponse<>(items, q.page(), size, total == null ? 0 : total);
    }

    private static void bindAll(PreparedStatement ps, List<Object> args) throws SQLException {
        Calendar utc = utc();
        for (int i = 0; i < args.size(); i++) {
            Object a = args.get(i);
            if (a instanceof Timestamp t) {
                ps.setTimestamp(i + 1, t, utc);
            } else {
                ps.setObject(i + 1, a);
            }
        }
    }

    private static DetectionEvent map(ResultSet rs) throws SQLException {
        return new DetectionEvent(rs.getString("EVENT_ID"), rs.getTimestamp("OCCURRED_AT", utc()).toInstant(),
                rs.getString("SERVER_ID"), enumOf(Dimension.class, rs.getString("DIMENSION")),
                rs.getString("SUBJECT_HASH"), rs.getString("CLIENT_IP"), rs.getString("DEVICE_HASH"),
                ClientHeaders.fromJson(rs.getString("CLIENT_HEADERS")), rs.getString("USER_AGENT"), rs.getString("HTTP_METHOD"), rs.getString("REQUEST_PATH"),
                enumOf(RuleId.class, rs.getString("RULE_ID")), enumOf(RuleMode.class, rs.getString("RULE_MODE")),
                dbl(rs, "OBSERVED"), dbl(rs, "THRESHOLD"), enumOf(Stage.class, rs.getString("PREV_STAGE")),
                enumOf(Stage.class, rs.getString("NEW_STAGE")), enumOf(Action.class, rs.getString("ACTION")),
                enumOf(Action.class, rs.getString("WOULD_BE_ACTION")), rs.getString("TRACE_ID"),
                rs.getString("DETAIL"));
    }

    private static Double dbl(ResultSet rs, String col) throws SQLException {
        double v = rs.getDouble(col);
        return rs.wasNull() ? null : v;
    }

    private static <E extends Enum<E>> E enumOf(Class<E> type, String v) {
        return v == null ? null : Enum.valueOf(type, v);
    }

    private static Calendar utc() {
        return Calendar.getInstance(TimeZone.getTimeZone("UTC"));
    }

    private static void bind(PreparedStatement ps, DetectionEvent e) throws SQLException {
        int i = 1;
        ps.setString(i++, str(e.eventId(), 36));
        ps.setTimestamp(i++, Timestamp.from(e.occurredAt()), utc());
        ps.setString(i++, str(e.serverId(), 64));
        ps.setString(i++, name(e.dimension(), 8));
        ps.setString(i++, str(e.subjectHash(), 64));
        ps.setString(i++, str(e.clientIp(), 45));
        ps.setString(i++, str(e.deviceHash(), 64));
        ps.setString(i++, ClientHeaders.toJson(e.clientHeaders()));
        ps.setString(i++, str(e.userAgent(), 512));
        ps.setString(i++, str(e.method(), 10));
        ps.setString(i++, str(e.path(), 512));
        ps.setString(i++, name(e.ruleId(), 8));
        ps.setString(i++, name(e.ruleMode(), 8));
        num(ps, i++, e.observed());
        num(ps, i++, e.threshold());
        ps.setString(i++, name(e.prevStage(), 16));
        ps.setString(i++, name(e.newStage(), 16));
        ps.setString(i++, name(e.action(), 16));
        ps.setString(i++, name(e.wouldBeAction(), 16));
        ps.setString(i++, str(e.traceId(), 64));
        ps.setString(i, str(e.detail(), 256));
    }

    private static void num(PreparedStatement ps, int idx, Double v) throws SQLException {
        if (v == null || v.isNaN() || v.isInfinite()) {
            ps.setNull(idx, Types.NUMERIC);
        } else {
            ps.setDouble(idx, v);
        }
    }

    private static String name(Enum<?> e, int max) {
        return e == null ? null : str(e.name(), max);
    }

    /** Truncates to at most {@code maxBytes} UTF-8 bytes without splitting a code point. */
    static String str(String s, int maxBytes) {
        if (s == null) {
            return null;
        }
        if (s.length() <= maxBytes / 3 || s.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return s;
        }
        int bytes = 0;
        int end = 0;
        while (end < s.length()) {
            int cp = s.codePointAt(end);
            int len = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
            if (bytes + len > maxBytes) {
                break;
            }
            bytes += len;
            end += Character.charCount(cp);
        }
        return s.substring(0, end);
    }
}
