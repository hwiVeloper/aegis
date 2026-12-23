package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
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
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Rules held in the RULE table ({@link DetectionTables#rule()}). The properties-based provider only supplies seed
 * values: it is used (a) to insert missing rows and (b) as the in-memory starting point, so the engine has rules even
 * when the DB is unreachable at startup. A periodic refresh (private {@link DetectionScheduler}) picks up changes made
 * by other servers.
 */
public class JdbcRuleProvider implements RuleProvider, InitializingBean {

    private static final Logger LOG = LoggerFactory.getLogger(JdbcRuleProvider.class);

    /**
     * Every RULE column the library reads or writes, in insert order. The startup table check selects exactly these,
     * so a change here is checked automatically.
     */
    public static final List<String> COLUMNS = List.of("RULE_ID", "ENABLED", "RULE_MODE", "THRESHOLD",
            "WINDOW_SECONDS", "PARAMS_JSON", "UPDATED_BY", "UPDATED_AT");

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final RuleProvider seed;
    private final RuleJson json;
    private final DetectionScheduler scheduler;
    private final long refreshMs;
    private volatile Map<RuleId, RuleDefinition> rules;
    private volatile boolean seeded;
    private final String table;
    private final DetectionActivation activation;

    /** @param activation while inactive nothing is read, seeded or scheduled (rules stay the seed values) */
    public JdbcRuleProvider(DataSource dataSource, DetectionTables tables, RuleProvider seed,
            DetectionScheduler scheduler, long refreshMs, DetectionActivation activation) {
        this.activation = activation;
        this.table = tables.rule();
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        this.seed = seed;
        this.json = new RuleJson();
        this.scheduler = scheduler;
        this.refreshMs = refreshMs;
        this.rules = seedMap();
    }

    private Map<RuleId, RuleDefinition> seedMap() {
        Map<RuleId, RuleDefinition> m = new EnumMap<>(RuleId.class);
        seed.all().forEach(d -> m.put(d.id(), d));
        return m;
    }

    /**
     * Seeds missing rows and loads the DB state; never fails startup (WARN, retried by the schedule). Does nothing
     * when aegis is inactive (tables missing).
     */
    @Override
    public void afterPropertiesSet() {
        if (!activation.isActive()) {
            return;
        }
        sync();
        if (scheduler != null) {
            scheduler.scheduleWithFixedDelay("rule-refresh", this::sync, refreshMs);
        }
    }

    private void sync() {
        if (!activation.isActive()) {
            return;
        }
        if (!seeded) {
            try {
                seedIfMissing();
            } catch (RuntimeException e) {
                LOG.warn("rule seeding failed, will retry: {}", e.toString());
            }
        }
        refresh();
    }

    /** Inserts seed rules whose RULE_ID is not in the table yet; existing rows are never touched. */
    public void seedIfMissing() {
        Set<String> existing = new HashSet<>(jdbc.queryForList("SELECT RULE_ID FROM " + table, String.class));
        afterExistenceCheck();
        for (RuleDefinition d : seed.all()) {
            if (existing.contains(d.id().name())) {
                continue;
            }
            try {
                tx.executeWithoutResult(s -> jdbc.update("INSERT INTO " + table + " (" + String.join(", ", COLUMNS)
                        + ") VALUES (?,?,?,?,?,?,?,?)", ps -> bind(ps, d)));
            } catch (DuplicateKeyException e) {
                // another server seeded this rule first; its row wins
            }
        }
        seeded = true;
    }

    /** Test hook between the existence check and the inserts (to simulate a seeding race). */
    void afterExistenceCheck() {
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

    /**
     * Replaces the in-memory rules with the table contents; on failure the previous rules stay (WARN). One at a time:
     * a refresh that read older rows must not finish after, and overwrite, a newer one.
     */
    public synchronized void refresh() {
        try {
            Map<RuleId, RuleDefinition> next = new EnumMap<>(RuleId.class);
            next.putAll(seedMap());
            Map<RuleId, RuleDefinition> current = rules;
            jdbc.query("SELECT RULE_ID, ENABLED, RULE_MODE, THRESHOLD, WINDOW_SECONDS, PARAMS_JSON FROM " + table,
                    rs -> {
                        String rid = rs.getString(1);
                        RuleId id = parseId(rid);
                        try {
                            if (id == null) {
                                throw new IllegalArgumentException("unknown RULE_ID");
                            }
                            RuleDefinition def = new RuleDefinition(id, rs.getInt(2) != 0,
                                    RuleMode.valueOf(rs.getString(3)), rs.getLong(4), rs.getLong(5),
                                    json.params(rs.getString(6)));
                            RuleValidator.validate(def);
                            next.put(id, def);
                        } catch (RuntimeException e) {
                            warnInvalidRow(rid, e);
                            RuleDefinition keep = id == null ? null : current.get(id);
                            if (keep != null) {
                                next.put(id, keep);
                            }
                        }
                    });
            this.rules = next;
        } catch (RuntimeException e) {
            LOG.warn("rule refresh failed, keeping last known rules: {}", e.toString());
        }
    }

    private final java.util.concurrent.ConcurrentHashMap<String, Long> lastRowWarn =
            new java.util.concurrent.ConcurrentHashMap<>();

    private void warnInvalidRow(String rid, RuntimeException e) {
        long now = System.currentTimeMillis();
        Long prev = lastRowWarn.get(String.valueOf(rid));
        if (prev == null || now - prev >= 60_000) {
            lastRowWarn.put(String.valueOf(rid), now);
            LOG.warn("ignoring invalid {} row {} ({}), keeping previous value", table, rid, e.toString());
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

    /** Reads the table first, so a change made through another server is visible at once. */
    @Override
    public List<RuleDefinition> latest() {
        if (activation.isActive()) {
            refresh();
        }
        return all();
    }
}
