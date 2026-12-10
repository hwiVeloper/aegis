package com.example.detection.support;

import java.sql.Connection;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.springframework.core.io.support.EncodedResource;

/** Shared in-memory H2 (Oracle mode) with {@code detection/schema-oracle.sql} applied once per JVM. */
public final class DbTestSupport {

    private static final String URL =
            "jdbc:h2:mem:detection;MODE=Oracle;DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=TRUE";
    private static final List<String> TABLES =
            List.of("DTC_EVENT", "DTC_BLOCK", "DTC_RULE", "DTC_RULE_HIST", "DTC_ADMIN_AUDIT");
    private static DataSource dataSource;

    private DbTestSupport() {
    }

    public static synchronized DataSource dataSource() {
        if (dataSource == null) {
            DriverManagerDataSource ds = new DriverManagerDataSource(URL, "sa", "");
            try (Connection c = ds.getConnection()) {
                ScriptUtils.executeSqlScript(c,
                        new EncodedResource(new ClassPathResource("detection/schema-oracle.sql"), "UTF-8"));
            } catch (Exception e) {
                throw new IllegalStateException("cannot apply schema-oracle.sql", e);
            }
            dataSource = ds;
        }
        return dataSource;
    }

    public static void truncateAll() {
        try (Connection c = dataSource().getConnection(); Statement st = c.createStatement()) {
            for (String t : new ArrayList<>(TABLES)) {
                st.execute("DELETE FROM " + t);
            }
        } catch (Exception e) {
            throw new IllegalStateException("truncate failed", e);
        }
    }
}
