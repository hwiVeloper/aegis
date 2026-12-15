package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLSyntaxErrorException;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.block.BlockRepository;
import kr.co.hectofinancial.common.detection.block.BlockSearch;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DelegatingDataSource;

/**
 * Oracle 11g, and 12c with COMPATIBLE below 12, reject the row-limiting clause ({@code OFFSET .. FETCH NEXT ..})
 * with ORA-00933. The admin searches must page without it.
 */
class RownumPagingIT {

    /** Answers like such a database: any statement with a row-limiting clause fails to parse. */
    static DataSource withoutRowLimitingClause(DataSource target) {
        return new DelegatingDataSource(target) {
            @Override
            public Connection getConnection() throws SQLException {
                Connection c = super.getConnection();
                return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                        new Class<?>[] {Connection.class}, (p, m, a) -> {
                            if (m.getName().startsWith("prepare") && a != null && a[0] instanceof String sql) {
                                String u = sql.toUpperCase(Locale.ROOT);
                                if (u.contains(" FETCH ") || u.contains(" OFFSET ")) {
                                    throw new SQLSyntaxErrorException("ORA-00933: SQL command not properly ended",
                                            "42000", 933);
                                }
                            }
                            try {
                                return m.invoke(c, a);
                            } catch (InvocationTargetException e) {
                                throw e.getCause();
                            }
                        });
            }
        };
    }

    private final DataSource ds = withoutRowLimitingClause(DbTestSupport.dataSource());

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    @Test
    void eventSearchPagesWithoutRowLimitingClause() {
        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(DbTestSupport.dataSource(), DbTestSupport.tables());
        repo.insertBatch(List.of(EvidenceTestData.event("e1"), EvidenceTestData.event("e2"),
                EvidenceTestData.event("e3"), EvidenceTestData.event("e4"), EvidenceTestData.event("e5")));
        EvidenceJdbcRepository old = new EvidenceJdbcRepository(ds, DbTestSupport.tables());

        var page = old.search(new EvidenceJdbcRepository.EventSearch(Instant.parse("2026-12-10T00:00:00Z"),
                Instant.parse("2026-12-11T00:00:00Z"), null, null, null, null, 1, 2));

        assertThat(page.total()).isEqualTo(5);
        assertThat(page.items()).extracting(DetectionEvent::eventId).containsExactly("e3", "e4");
    }

    @Test
    void blockSearchPagesWithoutRowLimitingClause() {
        BlockRepository repo = new BlockRepository(ds, DbTestSupport.tables());
        Instant t0 = Instant.parse("2026-12-10T00:00:00Z");
        for (int i = 0; i < 5; i++) {
            repo.insert(new BlockRecord(null, Dimension.USER, "s" + i, Stage.MANUAL_BLOCK, null, t0.plusSeconds(i),
                    null, null, null, null, "op", "r", 0));
        }

        var page = repo.search(new BlockSearch(null, null, null, null, null, 1, 2));

        assertThat(page.total()).isEqualTo(5);
        assertThat(page.items()).extracting(BlockRecord::subjectHash).containsExactly("s2", "s1");
    }
}
