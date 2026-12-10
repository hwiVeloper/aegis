package com.example.detection.rule;

import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.ops.DetectionAlertNotifier;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.pattern.PathPatternParser;

/**
 * Changes a rule and records who changed what and why. The rule UPDATE and the DTC_RULE_HIST INSERT (before/after
 * JSON) happen in one transaction on a private transaction manager, so a change can never exist without its history.
 */
public class RuleAdminService {

    private static final Logger LOG = LoggerFactory.getLogger(RuleAdminService.class);

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final JdbcRuleProvider provider;
    private final DetectionAlertNotifier alert;
    private final RuleJson json;

    public RuleAdminService(DataSource dataSource, JdbcRuleProvider provider, ObjectMapper mapper,
            DetectionAlertNotifier alert) {
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.provider = provider;
        this.alert = alert;
        this.json = new RuleJson(mapper);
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
        RuleDefinition updated = tx.execute(s -> {
            RuleDefinition before = load(id);
            if (before == null) {
                provider.seedIfMissing();
                before = load(id);
            }
            if (before == null) {
                throw new IllegalArgumentException("unknown rule " + id);
            }
            RuleDefinition after = merge(before, u);
            validate(after);
            Timestamp now = new Timestamp(System.currentTimeMillis());
            Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
            String paramsJson = json.params(after.params());
            jdbc.update("UPDATE DTC_RULE SET ENABLED=?, RULE_MODE=?, THRESHOLD=?, WINDOW_SECONDS=?, PARAMS_JSON=?, "
                    + "UPDATED_BY=?, UPDATED_AT=? WHERE RULE_ID=?", ps -> {
                        ps.setInt(1, after.enabled() ? 1 : 0);
                        ps.setString(2, after.mode().name());
                        ps.setLong(3, after.threshold());
                        ps.setLong(4, after.windowSeconds());
                        if (paramsJson == null) {
                            ps.setNull(5, Types.VARCHAR);
                        } else {
                            ps.setString(5, paramsJson);
                        }
                        ps.setString(6, truncate(operatorId, 64));
                        ps.setTimestamp(7, now, utc);
                        ps.setString(8, id.name());
                    });
            RuleDefinition b = before;
            jdbc.update("INSERT INTO DTC_RULE_HIST (RULE_ID, BEFORE_JSON, AFTER_JSON, CHANGED_BY, REASON, CHANGED_AT) "
                    + "VALUES (?,?,?,?,?,?)", ps -> {
                        ps.setString(1, id.name());
                        ps.setString(2, json.snapshot(b));
                        ps.setString(3, json.snapshot(after));
                        ps.setString(4, truncate(operatorId, 64));
                        ps.setString(5, truncate(reason, 512));
                        ps.setTimestamp(6, now, utc);
                    });
            return after;
        });
        provider.refresh();
        try {
            alert.ruleChanged(id, operatorId);
        } catch (RuntimeException e) {
            LOG.warn("ruleChanged alert failed: {}", e.toString());
        }
        return updated;
    }

    private RuleDefinition load(RuleId id) {
        List<RuleDefinition> rows = jdbc.query("SELECT ENABLED, RULE_MODE, THRESHOLD, WINDOW_SECONDS, PARAMS_JSON "
                + "FROM DTC_RULE WHERE RULE_ID = ? FOR UPDATE", (rs, i) -> new RuleDefinition(id, rs.getInt(1) != 0,
                        RuleMode.valueOf(rs.getString(2)), rs.getLong(3), rs.getLong(4), json.params(rs.getString(5))),
                id.name());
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

    static void validate(RuleDefinition d) {
        if (d.threshold() < 0) {
            throw new IllegalArgumentException("threshold must be >= 0");
        }
        if (d.windowSeconds() < 1) {
            throw new IllegalArgumentException("windowSeconds must be >= 1");
        }
        RuleParams p = d.params();
        if (p == null) {
            return;
        }
        PathPatternParser parser = new PathPatternParser();
        checkPatterns(parser, "pathPatterns", p.pathPatterns());
        checkPatterns(parser, "headerExemptPaths", p.headerExemptPaths());
        if (d.id() == RuleId.R05 && p.pathPatterns() != null && !p.pathPatterns().isEmpty()
                && (p.idVariable() == null || p.idVariable().isBlank())) {
            throw new IllegalArgumentException("idVariable must not be blank for R05 when pathPatterns are set");
        }
        if (d.id() == RuleId.R06) {
            if (p.samples() != null && p.samples() < 2) {
                throw new IllegalArgumentException("samples must be >= 2");
            }
            if (p.cvThreshold() != null && !(p.cvThreshold() > 0)) {
                throw new IllegalArgumentException("cvThreshold must be > 0");
            }
            if (p.maxMeanMs() != null && p.maxMeanMs() <= 0) {
                throw new IllegalArgumentException("maxMeanMs must be > 0");
            }
        }
    }

    private static void checkPatterns(PathPatternParser parser, String field, List<String> patterns) {
        if (patterns == null) {
            return;
        }
        for (String p : patterns) {
            try {
                parser.parse(p);
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("invalid path pattern in " + field + ": '" + p + "' ("
                        + e.getMessage() + ")");
            }
        }
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
