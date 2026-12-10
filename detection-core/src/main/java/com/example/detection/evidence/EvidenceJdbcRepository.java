package com.example.detection.evidence;

import java.nio.charset.StandardCharsets;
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
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * JDBC access to {@code DTC_EVENT}. Timestamps are stored and read as UTC irrespective of the JVM zone. Free-text
 * columns are truncated to their width in <em>bytes</em> (Oracle VARCHAR2 defaults to byte semantics) so one oversized
 * value can never fail a whole batch.
 */
public class EvidenceJdbcRepository {

    static final String INSERT = "INSERT INTO DTC_EVENT (EVENT_ID, OCCURRED_AT, SERVER_ID, DIMENSION, SUBJECT_HASH, "
            + "CLIENT_IP, DEVICE_HASH, APP_VERSION, OS, OS_VERSION, USER_AGENT, HTTP_METHOD, REQUEST_PATH, RULE_ID, "
            + "RULE_MODE, OBSERVED, THRESHOLD, PREV_STAGE, NEW_STAGE, ACTION, WOULD_BE_ACTION, TRACE_ID, DETAIL) "
            + "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;

    public EvidenceJdbcRepository(DataSource dataSource) {
        this(dataSource, new DataSourceTransactionManager(dataSource), 10);
    }

    /** Writes run in explicit transactions so a pool with auto-commit=false cannot discard evidence (R17). */
    public EvidenceJdbcRepository(DataSource dataSource, PlatformTransactionManager txManager,
            int queryTimeoutSeconds) {
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(queryTimeoutSeconds);
        this.tx = new TransactionTemplate(txManager);
    }

    /** All-or-nothing from the caller's view: any exception means the caller must treat the whole batch as unsaved. */
    public void insertBatch(List<DetectionEvent> events) {
        if (events.isEmpty()) {
            return;
        }
        tx.executeWithoutResult(s -> jdbc.batchUpdate(INSERT, events, events.size(), (ps, e) -> bind(ps, e)));
    }

    /** Row-by-row insert that skips rows whose EVENT_ID already exists. Returns the number of newly inserted rows. */
    public int insertIgnoringDuplicates(List<DetectionEvent> events) {
        int inserted = 0;
        for (DetectionEvent e : events) {
            try {
                tx.executeWithoutResult(s -> jdbc.update(INSERT, ps -> bind(ps, e)));
                inserted++;
            } catch (DuplicateKeyException dup) {
                // already stored
            }
        }
        return inserted;
    }

    public long countAll() {
        Long n = jdbc.queryForObject("SELECT COUNT(*) FROM DTC_EVENT", Long.class);
        return n == null ? 0 : n;
    }

    public Instant findOccurredAt(String eventId) {
        return jdbc.query("SELECT OCCURRED_AT FROM DTC_EVENT WHERE EVENT_ID = ?", rs -> {
            if (!rs.next()) {
                return null;
            }
            Timestamp ts = rs.getTimestamp(1, utc());
            return ts == null ? null : ts.toInstant();
        }, eventId);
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
        ps.setString(i++, str(e.appVersion(), 32));
        ps.setString(i++, str(e.os(), 32));
        ps.setString(i++, str(e.osVersion(), 32));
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
