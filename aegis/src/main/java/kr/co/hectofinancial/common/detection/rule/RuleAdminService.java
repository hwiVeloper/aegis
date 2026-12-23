package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;
import kr.co.hectofinancial.common.detection.evidence.DetectionIdGenerator;
import kr.co.hectofinancial.common.detection.evidence.IdTable;
import kr.co.hectofinancial.common.detection.evidence.SequenceIdGenerator;
import java.time.Clock;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Changes a rule and records who changed what and why. The rule UPDATE and the RULE_HIST INSERT (before/after JSON)
 * happen in one transaction on a private transaction manager, so a change can never exist without its history.
 */
public class RuleAdminService {

    private static final Logger LOG = LoggerFactory.getLogger(RuleAdminService.class);

    /** The stored rule before and after one update. */
    private record Change(RuleDefinition before, RuleDefinition after) {
    }

    private final DetectionIdGenerator ids;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final JdbcRuleProvider provider;
    private final DetectionAlertNotifier alert;
    private final RuleJson json;
    private final DetectionTables tables;

    /**
     * Every RULE_HIST column the library writes. The startup table check selects exactly these, so a change here is
     * checked automatically.
     */
    public static final List<String> HIST_COLUMNS = List.of("HIST_ID", "RULE_ID", "BEFORE_JSON", "AFTER_JSON", "CHANGED_BY",
            "REASON", "CHANGED_AT");

    public RuleAdminService(DataSource dataSource, DetectionTables tables, JdbcRuleProvider provider,
            DetectionAlertNotifier alert) {
        this(dataSource, tables, provider, alert, SequenceIdGenerator.defaults(dataSource, tables, Clock.systemUTC()));
    }

    /** @param ids numbers the HIST_ID of new history rows ({@code aegis.jdbc.id}) */
    public RuleAdminService(DataSource dataSource, DetectionTables tables, JdbcRuleProvider provider,
            DetectionAlertNotifier alert, DetectionIdGenerator ids) {
        this.ids = ids;
        this.tables = tables;
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.provider = provider;
        this.alert = alert;
        this.json = new RuleJson();
    }

    /** @throws IllegalArgumentException when the reason is blank or the resulting rule would be invalid */
    public RuleDefinition update(RuleId id, RuleUpdate u, String operatorId, String reason) {
        if (id == null || u == null) {
            throw new IllegalArgumentException("rule id and update are required");
        }
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("reason is required");
        }
        if (operatorId == null || operatorId.isBlank()) {
            throw new IllegalArgumentException("operatorId is required");
        }
        checkBytes("reason", reason, 512);
        checkBytes("operatorId", operatorId, 64);
        Change change = tx.execute(s -> {
            RuleDefinition before = load(id);
            if (before == null) {
                provider.seedIfMissing();
                before = load(id);
            }
            if (before == null) {
                throw new IllegalArgumentException("unknown rule " + id);
            }
            RuleDefinition after = merge(before, u);
            RuleValidator.validate(after);
            Timestamp now = new Timestamp(System.currentTimeMillis());
            Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
            String paramsJson = json.params(after.params());
            String beforeJson = json.snapshot(before);
            String afterJson = json.snapshot(after);
            checkColumn("params", paramsJson, "PARAMS_JSON");
            checkColumn("rule history snapshot (before)", beforeJson, tables.ruleHist() + ".BEFORE_JSON");
            checkColumn("rule history snapshot (after)", afterJson, tables.ruleHist() + ".AFTER_JSON");
            jdbc.update("UPDATE " + tables.rule() + " SET ENABLED=?, RULE_MODE=?, THRESHOLD=?, WINDOW_SECONDS=?, "
                    + "PARAMS_JSON=?, UPDATED_BY=?, UPDATED_AT=? WHERE RULE_ID=?", ps -> {
                        ps.setInt(1, after.enabled() ? 1 : 0);
                        ps.setString(2, after.mode().name());
                        ps.setLong(3, after.threshold());
                        ps.setLong(4, after.windowSeconds());
                        if (paramsJson == null) {
                            ps.setNull(5, Types.VARCHAR);
                        } else {
                            ps.setString(5, paramsJson);
                        }
                        ps.setString(6, operatorId);
                        ps.setTimestamp(7, now, utc);
                        ps.setString(8, id.name());
                    });
            String histId = ids.next(IdTable.RULE_HIST);
            jdbc.update("INSERT INTO " + tables.ruleHist() + " (" + String.join(", ", HIST_COLUMNS)
                    + ") VALUES (?,?,?,?,?,?,?)", ps -> {
                        ps.setString(1, histId);
                        ps.setString(2, id.name());
                        ps.setString(3, beforeJson);
                        ps.setString(4, afterJson);
                        ps.setString(5, operatorId);
                        ps.setString(6, reason);
                        ps.setTimestamp(7, now, utc);
                    });
            return new Change(before, after);
        });
        provider.refresh();
        try {
            alert.ruleChanged(change.before(), change.after(), operatorId, reason);
        } catch (RuntimeException e) {
            LOG.warn("ruleChanged alert failed: {}", e.toString());
        }
        return change.after();
    }

    private RuleDefinition load(RuleId id) {
        List<RuleDefinition> rows = jdbc.query("SELECT ENABLED, RULE_MODE, THRESHOLD, WINDOW_SECONDS, PARAMS_JSON "
                + "FROM " + tables.rule() + " WHERE RULE_ID = ? FOR UPDATE", (rs, i) -> new RuleDefinition(id,
                        rs.getInt(1) != 0, RuleMode.valueOf(rs.getString(2)), rs.getLong(3), rs.getLong(4),
                        json.params(rs.getString(5))), id.name());
        return rows.isEmpty() ? null : rows.get(0);
    }

    private static RuleDefinition merge(RuleDefinition b, RuleUpdate u) {
        return new RuleDefinition(b.id(), u.enabled() != null ? u.enabled() : b.enabled(),
                u.mode() != null ? u.mode() : b.mode(), u.threshold() != null ? u.threshold() : b.threshold(),
                u.windowSeconds() != null ? u.windowSeconds() : b.windowSeconds(), mergeParams(b.params(), u.params()));
    }

    private static RuleParams mergeParams(RuleParams b, RuleParams u) {
        if (u == null) {
            return b;
        }
        if (b == null) {
            return u;
        }
        return new RuleParams(pick(u.pathPatterns(), b.pathPatterns()), pick(u.idVariable(), b.idVariable()),
                pick(u.seqThreshold(), b.seqThreshold()), pick(u.samples(), b.samples()),
                pick(u.cvThreshold(), b.cvThreshold()), pick(u.maxMeanMs(), b.maxMeanMs()),
                pick(u.userAgentPatterns(), b.userAgentPatterns()), pick(u.headerExemptPaths(), b.headerExemptPaths()));
    }

    private static <T> T pick(T update, T base) {
        return update != null ? update : base;
    }

    /** Width in bytes of RULE.PARAMS_JSON and RULE_HIST.BEFORE_JSON/AFTER_JSON (VARCHAR2(4000), byte semantics). */
    static final int MAX_JSON_BYTES = 4000;

    /** M9: an oversized rule must be a 400 for the operator, never an Oracle error (500) or a change without history. */
    private static void checkColumn(String what, String json, String column) {
        if (json == null) {
            return;
        }
        int bytes = json.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (bytes > MAX_JSON_BYTES) {
            throw new IllegalArgumentException(what + " is too large: " + bytes + " bytes in UTF-8, " + column
                    + " holds at most " + MAX_JSON_BYTES + " bytes (shorten the lists)");
        }
    }

    private static void checkBytes(String field, String value, int maxBytes) {
        int bytes = value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (bytes > maxBytes) {
            throw new IllegalArgumentException(field + " is too long: " + bytes + " bytes (max " + maxBytes
                    + " bytes in UTF-8)");
        }
    }
}
