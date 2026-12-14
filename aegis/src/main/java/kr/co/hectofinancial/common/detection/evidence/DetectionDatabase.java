package kr.co.hectofinancial.common.detection.evidence;

import java.time.Clock;
import java.util.Objects;
import javax.sql.DataSource;

/**
 * The database the library works on: the selected {@link DataSource} (see {@code aegis.jdbc.data-source}), the
 * names of its tables, and how the keys of new rows are numbered ({@code aegis.jdbc.id}). Every JDBC component of
 * the library is built from this bean.
 */
public record DetectionDatabase(DataSource dataSource, DetectionTables tables, DetectionIdGenerator ids) {

    public DetectionDatabase {
        Objects.requireNonNull(dataSource, "dataSource");
        Objects.requireNonNull(tables, "tables");
        Objects.requireNonNull(ids, "ids");
    }

    /** With the default key numbering ({@link SequenceIdGenerator#defaults}). */
    public DetectionDatabase(DataSource dataSource, DetectionTables tables) {
        this(dataSource, tables, SequenceIdGenerator.defaults(dataSource, tables, Clock.systemUTC()));
    }
}
