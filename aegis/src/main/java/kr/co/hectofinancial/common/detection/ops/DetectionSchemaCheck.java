package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.admin.AdminAuditRepository;
import kr.co.hectofinancial.common.detection.block.BlockRepository;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.rule.JdbcRuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import java.sql.ResultSetMetaData;
import java.sql.SQLSyntaxErrorException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.BadSqlGrammarException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Startup check of the library tables (design 3.2): before any detection hook, job or library DB write runs, each
 * table is queried with {@code SELECT <every column the library uses> FROM <table> WHERE 1=0}. The column lists come
 * from the repositories that build the SQL, so the check follows any change there.
 *
 * <ul>
 * <li>A missing table or column (SQL grammar error, e.g. ORA-00942 / ORA-00904) is definite: aegis is switched off
 * ({@link DetectionActivation}), the scheduler is disabled, one ERROR names the missing tables/columns and the alert
 * {@code detectionInactive} is raised once. Startup itself succeeds; only a restart (with the tables in place)
 * switches aegis on again.</li>
 * <li>Any other failure (database unreachable, timeout, ...) cannot decide: aegis stays active (fail-open, evidence
 * goes to the fallback file), a WARN is logged and the check repeats every {@code aegis.jdbc.schema-recheck-ms}
 * on the {@link DetectionScheduler} until it is definite either way.</li>
 * <li>All present: nothing to do (and a pending re-check is cancelled).</li>
 * </ul>
 */
public class DetectionSchemaCheck {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionSchemaCheck.class);
    static final String RECHECK_TASK = "schema-recheck";
    private static final int QUERY_TIMEOUT_SECONDS = 10;

    public enum Outcome { PRESENT, MISSING, UNDECIDED }

    private final DetectionDatabase db;
    private final DetectionActivation activation;
    private final DetectionAlertNotifier alert;
    private final DetectionScheduler scheduler;
    private final long recheckMs;
    private final JdbcTemplate jdbc;
    private boolean recheckScheduled; // guarded by this

    /** @param scheduler runs the re-checks; may be null (no re-check) */
    public DetectionSchemaCheck(DetectionDatabase db, DetectionActivation activation, DetectionAlertNotifier alert,
            DetectionScheduler scheduler, long recheckMs) {
        if (recheckMs < 1) {
            throw new IllegalArgumentException("aegis.jdbc.schema-recheck-ms must be >= 1 but was " + recheckMs);
        }
        this.db = db;
        this.activation = activation;
        this.alert = alert;
        this.scheduler = scheduler;
        this.recheckMs = recheckMs;
        this.jdbc = new JdbcTemplate(db.dataSource());
        this.jdbc.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
    }

    public DetectionActivation activation() {
        return activation;
    }

    /** Every column the library uses, per table (same lists the repositories build their SQL from). */
    public static Map<String, List<String>> requiredColumns(DetectionTables t) {
        Map<String, List<String>> m = new LinkedHashMap<>();
        m.put(t.event(), EvidenceJdbcRepository.COLUMNS);
        m.put(t.block(), BlockRepository.COLUMNS);
        m.put(t.rule(), JdbcRuleProvider.COLUMNS);
        m.put(t.ruleHist(), RuleAdminService.HIST_COLUMNS);
        m.put(t.adminAudit(), AdminAuditRepository.COLUMNS);
        return m;
    }

    /** The key columns aegis fills with string keys ({@code aegis.jdbc.id}), per table. */
    static Map<String, String> keyColumns(DetectionTables t) {
        return Map.of(t.block(), "BLOCK_ID", t.ruleHist(), "HIST_ID", t.adminAudit(), "AUDIT_ID");
    }

    /** The database type name of {@code column} when it is not a character type, else null. */
    private static String nonCharacterKey(ResultSetMetaData md, String column) throws java.sql.SQLException {
        for (int i = 1; i <= md.getColumnCount(); i++) {
            if (md.getColumnName(i).equalsIgnoreCase(column)) {
                return switch (md.getColumnType(i)) {
                    case java.sql.Types.VARCHAR, java.sql.Types.CHAR, java.sql.Types.NVARCHAR, java.sql.Types.NCHAR,
                            java.sql.Types.LONGVARCHAR, java.sql.Types.LONGNVARCHAR -> null;
                    default -> md.getColumnTypeName(i);
                };
            }
        }
        return null;
    }

    /** The startup check: decides now, or schedules re-checks when it cannot. */
    public synchronized Outcome checkAtStartup() {
        Outcome o = check();
        if (o == Outcome.UNDECIDED && scheduler != null && activation.isActive() && !recheckScheduled) {
            recheckScheduled = true;
            scheduler.scheduleWithFixedDelay(RECHECK_TASK, this::recheck, recheckMs);
        }
        return o;
    }

    private synchronized void recheck() {
        if (!activation.isActive()) {
            return;
        }
        Outcome o = check();
        if (o == Outcome.PRESENT && recheckScheduled) {
            recheckScheduled = false;
            LOG.info("aegis 테이블 확인 완료: 필요한 테이블·컬럼이 모두 있음 (재확인 중단)");
            scheduler.cancel(RECHECK_TASK);
        }
    }

    /** One check; applies a definite "missing" (switch off) and logs an undecided one. */
    public synchronized Outcome check() {
        List<String> missing = new ArrayList<>();
        String undecided = null;
        for (Map.Entry<String, List<String>> t : requiredColumns(db.tables()).entrySet()) {
            String table = t.getKey();
            String key = keyColumns(db.tables()).get(table);
            try {
                String wrongKey = jdbc.query("SELECT " + String.join(", ", t.getValue()) + " FROM " + table
                        + " WHERE 1=0", rs -> key == null ? null : nonCharacterKey(rs.getMetaData(), key));
                if (wrongKey != null) {
                    missing.add("table " + table + " column " + key + " is " + wrongKey
                            + ", not VARCHAR2 (made from an older template): recreate the table and its sequence"
                            + " from the current detection/schema-oracle.sql");
                }
            } catch (DataAccessException e) {
                String problem = isGrammarError(e) ? diagnose(table, t.getValue(), e) : null;
                if (problem == null) {
                    // e.g. unreachable database: the other tables would only repeat the wait, stop here
                    undecided = table + " (" + e.getMostSpecificCause() + ")";
                    break;
                }
                missing.add(problem);
            }
        }
        if (!missing.isEmpty()) {
            switchOff(String.join("; ", missing));
            return Outcome.MISSING;
        }
        if (undecided != null) {
            LOG.warn("aegis 테이블 확인 불가, 탐지는 활성 유지(fail-open)하고 {} ms 후 다시 확인: {}", recheckMs,
                    undecided);
            return Outcome.UNDECIDED;
        }
        return Outcome.PRESENT;
    }

    /**
     * Names what is missing after a grammar error: the table, or the columns absent from {@code SELECT *}. Null when
     * that cannot be determined (the caller then treats the result as undecided).
     */
    private String diagnose(String table, List<String> columns, DataAccessException original) {
        Set<String> present = new HashSet<>();
        try {
            jdbc.query("SELECT * FROM " + table + " WHERE 1=0", rs -> {
                ResultSetMetaData md = rs.getMetaData();
                for (int i = 1; i <= md.getColumnCount(); i++) {
                    present.add(md.getColumnName(i).toUpperCase(Locale.ROOT));
                }
                return null;
            });
        } catch (DataAccessException e) {
            return isGrammarError(e) ? "table " + table + " does not exist" : null;
        }
        List<String> absent = columns.stream().filter(c -> !present.contains(c.toUpperCase(Locale.ROOT))).toList();
        if (absent.isEmpty()) {
            // the table and every column are there, yet the query is rejected: report the database's own words
            return "table " + table + " rejected the column query: " + original.getMostSpecificCause().getMessage();
        }
        return "table " + table + " lacks columns " + absent;
    }

    static boolean isGrammarError(Throwable e) {
        if (e instanceof BadSqlGrammarException) {
            return true;
        }
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SQLSyntaxErrorException) {
                return true;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }

    private void switchOff(String reason) {
        if (!activation.deactivate(reason)) {
            return;
        }
        LOG.error("aegis 비활성: 탐지용 테이블/컬럼이 없음 ({}). 탐지·증적·스케줄 작업이 모두 꺼졌고 서비스는 그대로 동작함. "
                + "테이블을 만든 뒤 재기동하면 활성화됨", reason);
        try {
            alert.detectionInactive(reason);
        } catch (RuntimeException e) {
            LOG.warn("detectionInactive alert failed: {}", e.toString());
        }
        if (scheduler != null) {
            scheduler.disable(); // last: may interrupt the calling re-check itself
        }
    }
}
