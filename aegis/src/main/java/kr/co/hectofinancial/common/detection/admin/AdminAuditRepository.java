package kr.co.hectofinancial.common.detection.admin;

import kr.co.hectofinancial.common.detection.core.SafeText;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.Calendar;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.evidence.DetectionIdGenerator;
import kr.co.hectofinancial.common.detection.evidence.IdTable;
import kr.co.hectofinancial.common.detection.evidence.SequenceIdGenerator;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Writes the ADMIN_AUDIT table ({@link DetectionTables#adminAudit()}). Each row is committed in its own transaction
 * on a private transaction manager, so it never depends on (or rolls back with) the audited action. A failed write is
 * logged at ERROR and reported to the alert notifier; it never reaches the caller.
 */
public class AdminAuditRepository {

    private static final Logger LOG = LoggerFactory.getLogger(AdminAuditRepository.class);
    public static final String ACCESS_DENIED = "ACCESS_DENIED";
    static final long DENIED_INTERVAL_MS = 10_000;
    static final int DENIED_MAP_MAX = 10_000;
    private static final String OVERFLOW_KEY = "*overflow*";

    /**
     * Every ADMIN_AUDIT column the library writes, in bind order. The startup table check selects exactly these, so a
     * change here is checked automatically.
     */
    public static final List<String> COLUMNS = List.of("AUDIT_ID", "OPERATOR_ID", "ACTION_TYPE", "TARGET", "PARAMS_SUMMARY",
            "RESULT", "CLIENT_IP", "CREATED_AT");

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final DetectionAlertNotifier alert;
    private final Clock clock;
    private final Map<String, Long> deniedLast = new ConcurrentHashMap<>();
    private final String insertSql;
    private final DetectionIdGenerator ids;

    public AdminAuditRepository(DataSource dataSource, DetectionTables tables, DetectionAlertNotifier alert,
            Clock clock) {
        this(dataSource, tables, alert, clock, SequenceIdGenerator.defaults(dataSource, tables, clock));
    }

    /** @param ids numbers the AUDIT_ID of new rows ({@code aegis.jdbc.id}) */
    public AdminAuditRepository(DataSource dataSource, DetectionTables tables, DetectionAlertNotifier alert,
            Clock clock, DetectionIdGenerator ids) {
        this.ids = ids;
        this.insertSql = "INSERT INTO " + tables.adminAudit() + " (" + String.join(", ", COLUMNS)
                + ") VALUES (?,?,?,?,?,?,?,?)";
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        // independent of any surrounding transaction: the audit row must survive a rollback of the audited action
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.alert = alert;
        this.clock = clock;
    }

    /** Never throws. Text columns are cut to their width in UTF-8 bytes; control characters are replaced. */
    public void record(String operatorId, String actionType, String target, String paramsSummary, String result,
            String clientIp) {
        try {
            Timestamp now = Timestamp.from(clock.instant());
            Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
            String[] v = {clean(operatorId, 64), clean(actionType, 32), clean(target, 256),
                    clean(paramsSummary, 1000), clean(result, 16), clean(clientIp, 45)};
            tx.executeWithoutResult(s -> {
                String auditId = ids.next(IdTable.ADMIN_AUDIT);
                jdbc.update(insertSql, ps -> {
                    ps.setString(1, auditId);
                    for (int i = 0; i < v.length; i++) {
                        ps.setString(i + 2, v[i]);
                    }
                    ps.setTimestamp(8, now, utc);
                });
            });
        } catch (RuntimeException e) {
            LOG.error("Admin audit write failed (action={} operator={} client={}): {}", clean(actionType, 32),
                    clean(operatorId, 64), clean(clientIp, 45), e.toString());
            try {
                alert.adminAuditFailed(clean(actionType, 32) + ": " + e.getClass().getSimpleName());
            } catch (RuntimeException ignored) {
                // alerting must not break the request either
            }
        }
    }

    /**
     * Audits a rejected access attempt, at most once per (clientIp, reason) per 10 seconds so a flood of bad requests
     * cannot hammer the database.
     */
    public void recordDenied(String operatorId, String path, String reason, String clientIp) {
        if (!admit(clientIp + "|" + reason)) {
            return;
        }
        record(operatorId, ACCESS_DENIED, path, "reason=" + reason, "DENIED", clientIp);
    }

    private boolean admit(String key) {
        long now = clock.millis();
        if (!deniedLast.containsKey(key) && deniedLast.size() >= DENIED_MAP_MAX) {
            deniedLast.values().removeIf(t -> now - t >= DENIED_INTERVAL_MS);
            if (deniedLast.size() >= DENIED_MAP_MAX) {
                key = OVERFLOW_KEY; // still audited, but all unknown senders share one slot
            }
        }
        boolean[] admitted = {false};
        deniedLast.compute(key, (k, last) -> {
            if (last == null || now - last >= DENIED_INTERVAL_MS) {
                admitted[0] = true;
                return now;
            }
            return last;
        });
        return admitted[0];
    }

    /** At most {@code maxBytes} UTF-8 bytes; every character {@link SafeText} would strip becomes {@code '?'}. */
    static String clean(String s, int maxBytes) {
        if (s == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(Math.min(s.length(), maxBytes));
        int bytes = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (SafeText.unsafe(cp)) { // control, U+2028/U+2029, bidi and zero-width characters
                cp = '?';
            }
            int len = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8).length;
            if (bytes + len > maxBytes) {
                break;
            }
            bytes += len;
            sb.appendCodePoint(cp);
        }
        return sb.toString();
    }
}
