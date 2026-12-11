package kr.co.hectofinancial.common.detection.evidence;

import java.util.Objects;
import javax.sql.DataSource;

/**
 * The database the library works on: the selected {@link DataSource} (see {@code detection.jdbc.data-source}) and
 * the names of its tables. Every JDBC component of the library is built from this bean.
 */
public record DetectionDatabase(DataSource dataSource, DetectionTables tables) {

    public DetectionDatabase {
        Objects.requireNonNull(dataSource, "dataSource");
        Objects.requireNonNull(tables, "tables");
    }
}
