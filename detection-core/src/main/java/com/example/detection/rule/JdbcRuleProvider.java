package com.example.detection.rule;

import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.ops.DetectionScheduler;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.Calendar;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Rules held in {@code DTC_RULE}. The properties-based provider only supplies seed values: it is used (a) to insert
 * missing rows and (b) as the in-memory starting point, so the engine has rules even when the DB is unreachable at
 * startup. A periodic refresh (private {@link DetectionScheduler}) picks up changes made by other servers.
 */
public class JdbcRuleProvider implements RuleProvider, InitializingBean {

    private static final Logger LOG = LoggerFactory.getLogger(JdbcRuleProvider.class);

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final RuleProvider seed;
    private final RuleJson json;
    private final DetectionScheduler scheduler;
    private final long refreshMs;
    private volatile Map<RuleId, RuleDefinition> rules;
    private volatile boolean seeded;

    public JdbcRuleProvider(DataSource dataSource, RuleProvider seed, ObjectMapper mapper,
            DetectionScheduler scheduler, long refreshMs) {
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.seed = seed;
        this.json = new RuleJson(mapper);
        this.scheduler = scheduler;
        this.refreshMs = refreshMs;
        this.rules = seedMap();
    }

    private Map<RuleId, RuleDefinition> seedMap() {
        Map<RuleId, RuleDefinition> m = new EnumMap<>(RuleId.class);
        seed.all().forEach(d -> m.put(d.id(), d));
        return m;
    }

    /** Seeds missing rows and loads the DB state; never fails startup (WARN, retried by the schedule). */
    @Override
    public void afterPropertiesSet() {
        sync();
        if (scheduler != null) {
            scheduler.scheduleWithFixedDelay("rule-refresh", this::sync, refreshMs);
        }
    }

    private void sync() {
        try {
            if (!seeded) {
                seedIfMissing();
            }
            refresh();
        } catch (RuntimeException e) {
            LOG.warn("rule sync failed, keeping last known rules: {}", e.toString());
        }
    }

    /** Inserts seed rules whose RULE_ID is not in the table yet; existing rows are never touched. */
    public void seedIfMissing() {
        tx.executeWithoutResult(s -> {
            Set<String> existing = new HashSet<>(jdbc.queryForList("SELECT RULE_ID FROM DTC_RULE", String.class));
            for (RuleDefinition d : seed.all()) {
                if (!existing.contains(d.id().name())) {
                    jdbc.update("INSERT INTO DTC_RULE (RULE_ID, ENABLED, RULE_MODE, THRESHOLD, WINDOW_SECONDS, "
                            + "PARAMS_JSON, UPDATED_BY, UPDATED_AT) VALUES (?,?,?,?,?,?,?,?)", ps -> bind(ps, d));
                }
            }
        });
        seeded = true;
    }

    private void bind(PreparedStatement ps, RuleDefinition d) throws SQLException {
        ps.setString(1, d.id().name());
        ps.setInt(2, d.enabled() ? 1 : 0);
        ps.setString(3, d.mode().name());
        ps.setLong(4, d.threshold());
        ps.setLong(5, d.windowSeconds());
        String p = json.params(d.params());
        if (p == null) {
            ps.setNull(6, Types.VARCHAR);
        } else {
            ps.setString(6, p);
        }
        ps.setString(7, "SYSTEM");
        ps.setTimestamp(8, new Timestamp(System.currentTimeMillis()), Calendar.getInstance(TimeZone.getTimeZone("UTC")));
    }

    /** Replaces the in-memory rules with the table contents; on failure the previous rules stay (WARN). */
    public void refresh() {
        try {
            Map<RuleId, RuleDefinition> next = new EnumMap<>(RuleId.class);
            next.putAll(seedMap());
            Map<RuleId, RuleDefinition> current = rules;
            jdbc.query("SELECT RULE_ID, ENABLED, RULE_MODE, THRESHOLD, WINDOW_SECONDS, PARAMS_JSON FROM DTC_RULE",
                    rs -> {
                        String rid = rs.getString(1);
                        try {
                            RuleId id = RuleId.valueOf(rid);
                            next.put(id, new RuleDefinition(id, rs.getInt(2) != 0, RuleMode.valueOf(rs.getString(3)),
                                    rs.getLong(4), rs.getLong(5), json.params(rs.getString(6))));
                        } catch (RuntimeException e) {
                            RuleDefinition keep = current.get(parseId(rid));
                            LOG.warn("ignoring invalid DTC_RULE row {} ({}), keeping previous value", rid, e.toString());
                            if (keep != null) {
                                next.put(keep.id(), keep);
                            }
                        }
                    });
            this.rules = next;
        } catch (RuntimeException e) {
            LOG.warn("rule refresh failed, keeping last known rules: {}", e.toString());
        }
    }

    private static RuleId parseId(String s) {
        try {
            return RuleId.valueOf(s);
        } catch (RuntimeException e) {
            return null;
        }
    }

    @Override
    public RuleDefinition get(RuleId id) {
        return rules.get(id);
    }

    @Override
    public List<RuleDefinition> all() {
        return List.copyOf(rules.values());
    }
}
