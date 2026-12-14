package kr.co.hectofinancial.common.detection.evidence;

import java.time.Clock;
import java.util.EnumMap;
import java.util.Map;
import javax.sql.DataSource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Default {@link DetectionIdGenerator}: takes {@code <sequence>.NEXTVAL} and formats it with the table's
 * {@link IdFormat}. Runs on the library DataSource, so inside a transaction it uses that transaction's connection. A
 * rolled-back insert loses its number, as with any Oracle sequence.
 */
public final class SequenceIdGenerator implements DetectionIdGenerator {

    private final JdbcTemplate jdbc;
    private final Map<IdTable, IdFormat> formats;
    private final Map<IdTable, String> sql = new EnumMap<>(IdTable.class);
    private final Clock clock;

    /** @throws IllegalArgumentException when a table has no format */
    public SequenceIdGenerator(DataSource dataSource, Map<IdTable, IdFormat> formats, Clock clock) {
        this.formats = new EnumMap<>(IdTable.class);
        for (IdTable t : IdTable.values()) {
            IdFormat f = formats.get(t);
            if (f == null) {
                throw new IllegalArgumentException("no id format for " + t);
            }
            this.formats.put(t, f);
            // the sequence name is a validated identifier (IdFormat), so it is safe to put into SQL
            sql.put(t, "SELECT " + f.sequence() + ".NEXTVAL FROM DUAL");
        }
        this.jdbc = new JdbcTemplate(dataSource);
        this.jdbc.setQueryTimeout(10);
        this.clock = clock;
    }

    /** No prefix or date, 10 digits, the default sequences of {@code tables} ({@link DetectionTables#sequence}). */
    public static SequenceIdGenerator defaults(DataSource dataSource, DetectionTables tables, Clock clock) {
        Map<IdTable, IdFormat> f = new EnumMap<>(IdTable.class);
        for (IdTable t : IdTable.values()) {
            f.put(t, IdFormat.of("aegis.jdbc.id", "", "", 10, tables.sequence(t)));
        }
        return new SequenceIdGenerator(dataSource, f, clock);
    }

    /** @throws IdGenerationException when the sequence cannot be read or its value does not fit the format */
    @Override
    public String next(IdTable table) {
        IdFormat f = formats.get(table);
        Long n;
        try {
            n = jdbc.queryForObject(sql.get(table), Long.class);
        } catch (DataAccessException e) {
            throw new IdGenerationException("cannot read sequence " + f.sequence() + " for the " + table
                    + " key (is it created? see detection/schema-oracle.sql): " + e.getMostSpecificCause(), e);
        }
        if (n == null) {
            throw new IdGenerationException("sequence " + f.sequence() + " returned no value");
        }
        return f.format(n, clock.instant());
    }
}
