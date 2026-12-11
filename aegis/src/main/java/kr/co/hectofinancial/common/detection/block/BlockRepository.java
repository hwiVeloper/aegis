package kr.co.hectofinancial.common.detection.block;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.PageResponse;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * JDBC access to the BLOCK table ({@link DetectionTables#block()}). Timestamps are stored and read as UTC irrespective
 * of the JVM zone. Writes run in explicit transactions on a private transaction manager (R17), so a pool with
 * auto-commit=false cannot lose them.
 */
public class BlockRepository {

    public static final int MAX_PAGE_SIZE = 500;

    /**
     * Every BLOCK column the library reads or writes. The startup table check selects exactly these, so a change here
     * is checked automatically.
     */
    public static final List<String> COLUMNS = List.of("BLOCK_ID", "DIMENSION", "SUBJECT_HASH", "BLOCK_TYPE",
            "CAUSE_RULE", "STARTED_AT", "EXPIRES_AT", "RELEASED_AT", "RELEASED_BY", "RELEASE_REASON", "CREATED_BY",
            "CREATE_REASON", "HIT_COUNT");
    private static final String SELECT_COLUMNS = String.join(", ", COLUMNS);
    private static final String ACTIVE = "RELEASED_AT IS NULL AND (EXPIRES_AT IS NULL OR EXPIRES_AT > ?)";

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final String table;

    public BlockRepository(DataSource dataSource, DetectionTables tables) {
        this(dataSource, tables, Clock.systemUTC());
    }

    public BlockRepository(DataSource dataSource, DetectionTables tables, Clock clock) {
        this.table = tables.block();
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.clock = clock;
    }

    /** Inserts the row (the {@code blockId} of the argument is ignored) and returns the generated id. */
    public long insert(BlockRecord r) {
        Calendar utc = utc();
        Number id = tx.execute(s -> {
            KeyHolder keys = new GeneratedKeyHolder();
            jdbc.update(con -> {
                var ps = con.prepareStatement("INSERT INTO " + table + " (DIMENSION, SUBJECT_HASH, BLOCK_TYPE, "
                        + "CAUSE_RULE, STARTED_AT, EXPIRES_AT, RELEASED_AT, RELEASED_BY, RELEASE_REASON, CREATED_BY, "
                        + "CREATE_REASON, HIT_COUNT) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", new String[] {"BLOCK_ID"});
                ps.setString(1, r.dimension().name());
                ps.setString(2, r.subjectHash());
                ps.setString(3, r.blockType().name());
                setString(ps, 4, r.causeRule() == null ? null : r.causeRule().name());
                ps.setTimestamp(5, Timestamp.from(r.startedAt()), utc);
                setTimestamp(ps, 6, r.expiresAt(), utc);
                setTimestamp(ps, 7, r.releasedAt(), utc);
                setString(ps, 8, r.releasedBy());
                setString(ps, 9, r.releaseReason());
                setString(ps, 10, r.createdBy());
                setString(ps, 11, r.createReason());
                ps.setLong(12, r.hitCount());
                return ps;
            }, keys);
            return keys.getKey();
        });
        if (id == null) {
            throw new IllegalStateException(table + " insert returned no key");
        }
        return id.longValue();
    }

    public List<BlockRecord> findActive(Instant now) {
        return query("SELECT " + SELECT_COLUMNS + " FROM " + table + " WHERE " + ACTIVE + " ORDER BY BLOCK_ID",
                ts(now));
    }

    /** Active blocks of one subject. */
    public List<BlockRecord> findActive(Dimension d, String subjectHash, Instant now) {
        return query("SELECT " + SELECT_COLUMNS + " FROM " + table + " WHERE DIMENSION = ? AND SUBJECT_HASH = ? AND "
                + ACTIVE + " ORDER BY BLOCK_ID", d.name(), subjectHash, ts(now));
    }

    /** Blocks released at or after {@code since} (any state of expiry). */
    public List<BlockRecord> findReleasedSince(Instant since) {
        return query("SELECT " + SELECT_COLUMNS + " FROM " + table
                + " WHERE RELEASED_AT IS NOT NULL AND RELEASED_AT >= ? "
                + "ORDER BY BLOCK_ID", ts(since));
    }

    public PageResponse<BlockRecord> search(BlockSearch q) {
        if (q.page() < 0 || q.size() < 1) {
            throw new IllegalArgumentException("page must be >= 0 and size >= 1");
        }
        int size = Math.min(q.size(), MAX_PAGE_SIZE);
        StringBuilder where = new StringBuilder(" WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (q.dimension() != null) {
            where.append(" AND DIMENSION = ?");
            args.add(q.dimension().name());
        }
        if (q.subjectHash() != null && !q.subjectHash().isBlank()) {
            where.append(" AND SUBJECT_HASH = ?");
            args.add(q.subjectHash());
        }
        if (q.activeOnly() != null) {
            where.append(q.activeOnly() ? " AND (" + ACTIVE + ")" : " AND NOT (" + ACTIVE + ")");
            args.add(ts(clock.instant()));
        }
        if (q.from() != null) {
            where.append(" AND STARTED_AT >= ?");
            args.add(ts(q.from()));
        }
        if (q.to() != null) {
            where.append(" AND STARTED_AT < ?");
            args.add(ts(q.to()));
        }
        Long total = jdbc.query("SELECT COUNT(*) FROM " + table + where, ps -> bind(ps, args.toArray()),
                rs -> rs.next() ? rs.getLong(1) : 0L);
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add((long) q.page() * size);
        pageArgs.add(size);
        List<BlockRecord> items = query("SELECT " + SELECT_COLUMNS + " FROM " + table + where
                + " ORDER BY STARTED_AT DESC, BLOCK_ID DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
                pageArgs.toArray());
        return new PageResponse<>(items, q.page(), size, total == null ? 0 : total);
    }

    public Optional<BlockRecord> findById(long id) {
        List<BlockRecord> rows = query("SELECT " + SELECT_COLUMNS + " FROM " + table + " WHERE BLOCK_ID = ?", id);
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    /** @return false when the row does not exist or was already released (nothing changed) */
    public boolean markReleased(long id, Instant at, String by, String reason) {
        Calendar utc = utc();
        Integer n = tx.execute(s -> jdbc.update("UPDATE " + table + " SET RELEASED_AT = ?, RELEASED_BY = ?, "
                + "RELEASE_REASON = ? WHERE BLOCK_ID = ? AND RELEASED_AT IS NULL", ps -> {
                    ps.setTimestamp(1, Timestamp.from(at), utc);
                    ps.setString(2, by);
                    ps.setString(3, reason);
                    ps.setLong(4, id);
                }));
        return n != null && n > 0;
    }

    public void updateHitCount(long id, long hits) {
        tx.executeWithoutResult(s -> jdbc.update("UPDATE " + table
                + " SET HIT_COUNT = ? WHERE BLOCK_ID = ? AND (HIT_COUNT IS NULL "
                + "OR HIT_COUNT < ?)", hits, id, hits));
    }

    private List<BlockRecord> query(String sql, Object... args) {
        return jdbc.query(sql, ps -> bind(ps, args), mapper());
    }

    /** Timestamps are bound in UTC; everything else as-is. */
    private static void bind(java.sql.PreparedStatement ps, Object[] args) throws SQLException {
        Calendar utc = utc();
        for (int i = 0; i < args.length; i++) {
            if (args[i] instanceof Timestamp t) {
                ps.setTimestamp(i + 1, t, utc);
            } else {
                ps.setObject(i + 1, args[i]);
            }
        }
    }

    private static RowMapper<BlockRecord> mapper() {
        Calendar utc = utc();
        return (rs, i) -> new BlockRecord(rs.getLong("BLOCK_ID"), Dimension.valueOf(rs.getString("DIMENSION")),
                rs.getString("SUBJECT_HASH"), Stage.valueOf(rs.getString("BLOCK_TYPE")),
                rs.getString("CAUSE_RULE") == null ? null : RuleId.valueOf(rs.getString("CAUSE_RULE")),
                instant(rs, "STARTED_AT", utc), instant(rs, "EXPIRES_AT", utc), instant(rs, "RELEASED_AT", utc),
                rs.getString("RELEASED_BY"), rs.getString("RELEASE_REASON"), rs.getString("CREATED_BY"),
                rs.getString("CREATE_REASON"), rs.getLong("HIT_COUNT"));
    }

    private static Instant instant(ResultSet rs, String col, Calendar utc) throws SQLException {
        Timestamp t = rs.getTimestamp(col, utc);
        return t == null ? null : t.toInstant();
    }

    private static Timestamp ts(Instant i) {
        return Timestamp.from(i);
    }

    private static Calendar utc() {
        return Calendar.getInstance(TimeZone.getTimeZone("UTC"));
    }

    private static void setString(java.sql.PreparedStatement ps, int idx, String v) throws SQLException {
        if (v == null) {
            ps.setNull(idx, Types.VARCHAR);
        } else {
            ps.setString(idx, v);
        }
    }

    private static void setTimestamp(java.sql.PreparedStatement ps, int idx, Instant v, Calendar utc)
            throws SQLException {
        if (v == null) {
            ps.setNull(idx, Types.TIMESTAMP);
        } else {
            ps.setTimestamp(idx, Timestamp.from(v), utc);
        }
    }
}
