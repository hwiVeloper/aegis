package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.EnumMap;
import java.util.Map;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import org.junit.jupiter.api.Test;

class SequenceIdGeneratorIT {

    private final DataSource ds = DbTestSupport.dataSource("", "SQ_");
    private final DetectionTables tables = DetectionTables.of("", "SQ_");

    @Test
    void numbersIncreasePerTableIndependently() {
        var gen = SequenceIdGenerator.defaults(ds, tables, Clock.systemUTC());
        String b1 = gen.next(IdTable.BLOCK);
        gen.next(IdTable.ADMIN_AUDIT); // another sequence does not move the BLOCK numbers
        String b2 = gen.next(IdTable.BLOCK);
        assertThat(b1).matches("\\d{10}");
        assertThat(Long.parseLong(b2)).isEqualTo(Long.parseLong(b1) + 1);
    }

    @Test
    void usesConfiguredFormat() {
        Clock fixed = Clock.fixed(Instant.parse("2026-12-14T01:00:00Z"), ZoneOffset.UTC);
        Map<IdTable, IdFormat> f = Map.of(
                IdTable.BLOCK, IdFormat.of("b", "BLK", "yyyyMMdd", 6, tables.sequence(IdTable.BLOCK)),
                IdTable.RULE_HIST, IdFormat.of("r", "", "", 10, tables.sequence(IdTable.RULE_HIST)),
                IdTable.ADMIN_AUDIT, IdFormat.of("a", "", "", 10, tables.sequence(IdTable.ADMIN_AUDIT)));
        assertThat(new SequenceIdGenerator(ds, f, fixed).next(IdTable.BLOCK)).matches("BLK20261214\\d{6}");
    }

    @Test
    void missingSequenceNamesIt() {
        Map<IdTable, IdFormat> f = new EnumMap<>(IdTable.class);
        for (IdTable id : IdTable.values()) {
            f.put(id, IdFormat.of("x", "", "", 10, "NO_SUCH_SQ"));
        }
        assertThatThrownBy(() -> new SequenceIdGenerator(ds, f, Clock.systemUTC()).next(IdTable.BLOCK))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("NO_SUCH_SQ");
    }

    @Test
    void everyTableNeedsAFormat() {
        Map<IdTable, IdFormat> f = Map.of(IdTable.BLOCK, IdFormat.of("b", "", "", 10, "S"));
        assertThatThrownBy(() -> new SequenceIdGenerator(ds, f, Clock.systemUTC()))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
