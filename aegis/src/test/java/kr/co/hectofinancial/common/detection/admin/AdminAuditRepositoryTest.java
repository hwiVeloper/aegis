package kr.co.hectofinancial.common.detection.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class AdminAuditRepositoryTest {

    private final JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource());
    private final DetectionAlertNotifier alert = mock(DetectionAlertNotifier.class);

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    /** A clock the test can move. */
    private static final class MovingClock extends Clock {
        final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-10T00:00:00Z"));

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    }

    @Test
    void clean_masksControlLineSeparatorAndBidiCharacters() {
        assertThat(AdminAuditRepository.clean("a\r\nb\u2028c\u202Ed\u001b", 64)).isEqualTo("a??b?c?d?");
    }

    @Test
    void writeFailure_isSwallowed_loggedAndAlerted() {
        DataSource broken = mock(DataSource.class);
        try {
            org.mockito.Mockito.when(broken.getConnection()).thenThrow(new SQLException("db down"));
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        AdminAuditRepository repo = new AdminAuditRepository(broken, DbTestSupport.tables(), alert, Clock.systemUTC());
        assertThatCode(() -> repo.record("op", "RULE_LIST", "/rules", null, "OK", "1.2.3.4")).doesNotThrowAnyException();
        verify(alert).adminAuditFailed(anyString());
    }

    @Test
    void deniedRows_throttledPerClientAndReason_thenAdmittedAgainAfterInterval() {
        MovingClock clock = new MovingClock();
        AdminAuditRepository repo = new AdminAuditRepository(DbTestSupport.dataSource(), DbTestSupport.tables(), alert, clock);
        repo.recordDenied("a", "/p", "UNAUTHORIZED", "1.1.1.1");
        repo.recordDenied("a", "/p", "UNAUTHORIZED", "1.1.1.1");
        repo.recordDenied("a", "/p", "FORBIDDEN", "1.1.1.1");
        repo.recordDenied("a", "/p", "UNAUTHORIZED", "2.2.2.2");
        assertThat(count()).isEqualTo(3);
        clock.now.set(clock.now.get().plusSeconds(11));
        repo.recordDenied("a", "/p", "UNAUTHORIZED", "1.1.1.1");
        assertThat(count()).isEqualTo(4);
    }

    @Test
    void throttleMapIsBounded_unknownSendersShareOneOverflowSlot() {
        MovingClock clock = new MovingClock();
        AdminAuditRepository repo = new AdminAuditRepository(DbTestSupport.dataSource(), DbTestSupport.tables(), alert, clock);
        for (int i = 0; i < AdminAuditRepository.DENIED_MAP_MAX; i++) {
            repo.recordDenied(null, "/p", "X", "k" + i); // fills the map (rows are cleaned right after)
        }
        jdbc.update("DELETE FROM DTC_ADMIN_AUDIT");
        repo.recordDenied(null, "/p", "X", "new-1");
        repo.recordDenied(null, "/p", "X", "new-2");
        assertThat(count()).isEqualTo(1); // overflow slot: audited once per interval, memory stays bounded
    }

    @Test
    void textIsCutByBytesAndControlCharsReplaced() {
        AdminAuditRepository repo = new AdminAuditRepository(DbTestSupport.dataSource(), DbTestSupport.tables(), alert, Clock.systemUTC());
        repo.record("가".repeat(40) + "\r\nX", "RULE_LIST", "t", "p", "OK", "ip");
        String op = jdbc.queryForObject("SELECT OPERATOR_ID FROM DTC_ADMIN_AUDIT", String.class);
        assertThat(op.getBytes(java.nio.charset.StandardCharsets.UTF_8).length).isLessThanOrEqualTo(64);
        assertThat(op).doesNotContain("\r").doesNotContain("\n");
        assertThat(jdbc.queryForObject("SELECT AUDIT_ID FROM DTC_ADMIN_AUDIT", String.class)).matches("\\d{10}");
    }

    @Test
    void auditRowSurvivesRollbackOfSurroundingTransaction() {
        AdminAuditRepository repo = new AdminAuditRepository(DbTestSupport.dataSource(), DbTestSupport.tables(), alert, Clock.systemUTC());
        var outer = new org.springframework.transaction.support.TransactionTemplate(
                new org.springframework.jdbc.datasource.DataSourceTransactionManager(DbTestSupport.dataSource()));
        outer.executeWithoutResult(st -> {
            jdbc.update("DELETE FROM DTC_RULE_HIST");
            repo.record("op", "RULE_LIST", "/rules", null, "OK", "1.1.1.1");
            st.setRollbackOnly();
        });
        assertThat(count()).isEqualTo(1);
    }

    private long count() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM DTC_ADMIN_AUDIT", Long.class);
    }
}
