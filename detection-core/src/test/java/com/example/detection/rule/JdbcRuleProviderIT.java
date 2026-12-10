package com.example.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.ops.DetectionScheduler;
import com.example.detection.support.DbTestSupport;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DelegatingDataSource;

class JdbcRuleProviderIT {

    private final DataSource ds = DbTestSupport.dataSource();
    private final JdbcTemplate jdbc = new JdbcTemplate(ds);

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    @Test
    void seedsSevenRulesOnEmptyTable() {
        JdbcRuleProvider p = RuleTestSupport.provider(ds, null, 1000);
        p.afterPropertiesSet();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE", Integer.class)).isEqualTo(7);
        assertThat(jdbc.queryForObject("SELECT UPDATED_BY FROM DTC_RULE WHERE RULE_ID='R01'", String.class))
                .isEqualTo("SYSTEM");
        assertThat(p.all()).hasSize(7);
        assertThat(p.get(RuleId.R01).threshold()).isEqualTo(10);
    }

    @Test
    void paramsRoundTripThroughJson() {
        JdbcRuleProvider p = RuleTestSupport.provider(ds, null, 1000);
        p.afterPropertiesSet();
        RuleParams expected = new PropertiesRuleProvider(RuleTestSupport.props()).get(RuleId.R06).params();
        assertThat(p.get(RuleId.R06).params()).isEqualTo(expected);
        assertThat(p.get(RuleId.R07).params()).isEqualTo(
                new PropertiesRuleProvider(RuleTestSupport.props()).get(RuleId.R07).params());
        String stored = jdbc.queryForObject("SELECT PARAMS_JSON FROM DTC_RULE WHERE RULE_ID='R06'", String.class);
        assertThat(stored).doesNotContain("null");
    }

    @Test
    void seedDoesNotOverwriteExisting() {
        JdbcRuleProvider p = RuleTestSupport.provider(ds, null, 1000);
        p.seedIfMissing();
        jdbc.update("UPDATE DTC_RULE SET THRESHOLD=50 WHERE RULE_ID='R01'");
        p.seedIfMissing();
        p.refresh();
        assertThat(p.get(RuleId.R01).threshold()).isEqualTo(50);
    }

    @Test
    void refresh_picksUpExternalChange() {
        JdbcRuleProvider p = RuleTestSupport.provider(ds, null, 1000);
        p.afterPropertiesSet();
        jdbc.update("UPDATE DTC_RULE SET THRESHOLD=77, RULE_MODE='ENFORCE', ENABLED=0 WHERE RULE_ID='R03'");
        p.refresh();
        RuleDefinition d = p.get(RuleId.R03);
        assertThat(d.threshold()).isEqualTo(77);
        assertThat(d.mode()).isEqualTo(RuleMode.ENFORCE);
        assertThat(d.enabled()).isFalse();
    }

    @Test
    void refreshFailure_keepsLastKnown() {
        AtomicBoolean down = new AtomicBoolean();
        DataSource flaky = flaky(down);
        JdbcRuleProvider p = RuleTestSupport.provider(flaky, null, 1000);
        p.afterPropertiesSet();
        jdbc.update("UPDATE DTC_RULE SET THRESHOLD=55 WHERE RULE_ID='R01'");
        p.refresh();
        assertThat(p.get(RuleId.R01).threshold()).isEqualTo(55);
        down.set(true);
        p.refresh();
        assertThat(p.get(RuleId.R01).threshold()).isEqualTo(55);
    }

    @Test
    void dbUnreachableAtStartup_usesSeedThenRecoversViaSchedule() throws Exception {
        AtomicBoolean down = new AtomicBoolean(true);
        DetectionScheduler scheduler = new DetectionScheduler();
        try {
            JdbcRuleProvider p = RuleTestSupport.provider(flaky(down), scheduler, 20);
            p.afterPropertiesSet(); // must not throw
            assertThat(p.get(RuleId.R01).threshold()).isEqualTo(10);
            assertThat(p.all()).hasSize(7);
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE", Integer.class)).isZero();

            down.set(false);
            long end = System.currentTimeMillis() + 5000;
            while (jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE", Integer.class) < 7
                    && System.currentTimeMillis() < end) {
                Thread.sleep(20);
            }
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE", Integer.class)).isEqualTo(7);
            jdbc.update("UPDATE DTC_RULE SET THRESHOLD=99 WHERE RULE_ID='R02'");
            end = System.currentTimeMillis() + 5000;
            while (p.get(RuleId.R02).threshold() != 99 && System.currentTimeMillis() < end) {
                Thread.sleep(20);
            }
            assertThat(p.get(RuleId.R02).threshold()).isEqualTo(99);
        } finally {
            scheduler.stop();
        }
    }

    static DataSource flaky(AtomicBoolean down) {
        return new DelegatingDataSource(DbTestSupport.dataSource()) {
            @Override
            public Connection getConnection() throws SQLException {
                if (down.get()) {
                    throw new SQLException("db down");
                }
                return super.getConnection();
            }
        };
    }
}
