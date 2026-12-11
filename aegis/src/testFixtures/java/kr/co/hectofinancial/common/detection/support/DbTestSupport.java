package kr.co.hectofinancial.common.detection.support;

import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.sql.DataSource;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.springframework.core.io.support.EncodedResource;

/**
 * Shared in-memory H2 (Oracle mode). The DDL template {@code detection/schema-oracle.sql} is rendered and applied once
 * per JVM for every (schema, prefix) combination asked for; all combinations live in the same database, so a test can
 * check that one set of tables is left untouched while another is used.
 */
public final class DbTestSupport {

    public static final String URL =
            "jdbc:h2:mem:detection;MODE=Oracle;DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=TRUE";
    /** The library default. */
    public static final String DEFAULT_PREFIX = "DTC_";
    private static final DataSource DATA_SOURCE = new DriverManagerDataSource(URL, "sa", "");
    private static final Set<String> APPLIED = new HashSet<>();

    private DbTestSupport() {
    }

    /** The default tables ({@code DTC_*}, no schema). */
    public static DataSource dataSource() {
        return dataSource("", DEFAULT_PREFIX);
    }

    /** Tables matching the library default configuration. */
    public static DetectionTables tables() {
        return DetectionTables.of("", DEFAULT_PREFIX);
    }

    /**
     * The shared database with the tables of {@code schema}/{@code prefix} created (schema created too when given).
     * Same DataSource instance for every combination.
     */
    public static synchronized DataSource dataSource(String schema, String prefix) {
        DetectionTables.of(schema, prefix); // validates both: safe to use in SQL below
        String key = (schema == null ? "" : schema) + "|" + prefix;
        if (!APPLIED.contains(key)) {
            try (Connection c = DATA_SOURCE.getConnection()) {
                if (schema != null && !schema.isBlank()) {
                    try (Statement st = c.createStatement()) {
                        st.execute("CREATE SCHEMA IF NOT EXISTS " + schema);
                    }
                }
                ScriptUtils.executeSqlScript(c, new EncodedResource(new ByteArrayResource(
                        renderedDdl(schema, prefix).getBytes(StandardCharsets.UTF_8)), "UTF-8"));
            } catch (Exception e) {
                throw new IllegalStateException("cannot apply schema-oracle.sql for " + key, e);
            }
            APPLIED.add(key);
        }
        return DATA_SOURCE;
    }

    /** The DDL template rendered for {@code schema}/{@code prefix}. */
    public static String renderedDdl(String schema, String prefix) {
        try {
            String template = new ClassPathResource("detection/schema-oracle.sql")
                    .getContentAsString(StandardCharsets.UTF_8);
            return DetectionTables.renderDdl(template, schema, prefix);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("cannot read detection/schema-oracle.sql", e);
        }
    }

    /** Deletes all rows of the default tables. */
    public static void truncateAll() {
        truncateAll("", DEFAULT_PREFIX);
    }

    /** Deletes all rows of the tables of {@code schema}/{@code prefix}. */
    public static void truncateAll(String schema, String prefix) {
        DetectionTables t = DetectionTables.of(schema, prefix);
        try (Connection c = dataSource(schema, prefix).getConnection(); Statement st = c.createStatement()) {
            for (String table : List.of(t.event(), t.block(), t.rule(), t.ruleHist(), t.adminAudit())) {
                st.execute("DELETE FROM " + table);
            }
        } catch (Exception e) {
            throw new IllegalStateException("truncate failed", e);
        }
    }

    /** Hands out auto-commit=false connections that roll back uncommitted work on close (strict pool). */
    public static DataSource strictPool(DataSource target) {
        return new org.springframework.jdbc.datasource.DelegatingDataSource(target) {
            @Override
            public java.sql.Connection getConnection() throws java.sql.SQLException {
                java.sql.Connection real = super.getConnection();
                real.setAutoCommit(false);
                return (java.sql.Connection) java.lang.reflect.Proxy.newProxyInstance(
                        getClass().getClassLoader(), new Class<?>[] {java.sql.Connection.class}, (p, m, a) -> {
                            try {
                                if (m.getName().equals("close")) {
                                    real.rollback();
                                    real.setAutoCommit(true);
                                }
                                return m.invoke(real, a);
                            } catch (java.lang.reflect.InvocationTargetException e) {
                                throw e.getCause();
                            }
                        });
            }
        };
    }
}
