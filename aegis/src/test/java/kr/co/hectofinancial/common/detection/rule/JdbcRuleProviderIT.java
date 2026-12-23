package kr.co.hectofinancial.common.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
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

    /** A refresh that read the old row but finishes late must not put the old value back. */
    @Test
    void slowRefresh_neverOverwritesANewerOne() throws Exception {
        AtomicBoolean pause = new AtomicBoolean();
        CountDownLatch oldRowRead = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        DataSource slow = new DelegatingDataSource(ds) {
            @Override
            public Connection getConnection() throws SQLException {
                Connection c = super.getConnection();
                boolean hold = pause.compareAndSet(true, false);
                return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {Connection.class},
                        (x, m, args) -> {
                            if (hold && m.getName().equals("close")) {
                                oldRowRead.countDown();
                                goOn.await(10, TimeUnit.SECONDS);
                            }
                            try {
                                return m.invoke(c, args);
                            } catch (InvocationTargetException e) {
                                throw e.getCause();
                            }
                        });
            }
        };
        JdbcRuleProvider p = RuleTestSupport.provider(slow, null, 1000);
        p.afterPropertiesSet();
        pause.set(true);
        Thread scheduled = new Thread(p::refresh);
        scheduled.start();
        assertThat(oldRowRead.await(10, TimeUnit.SECONDS)).isTrue();
        jdbc.update("UPDATE DTC_RULE SET THRESHOLD=88 WHERE RULE_ID='R01'");
        Thread afterUpdate = new Thread(p::refresh);
        afterUpdate.start();
        afterUpdate.join(500);
        goOn.countDown();
        scheduled.join(10_000);
        afterUpdate.join(10_000);
        assertThat(p.get(RuleId.R01).threshold()).isEqualTo(88);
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
        scheduler.start();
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

    @Test
    void seedRace_duplicateIsIgnoredAndDbValuesApplied() {
        JdbcRuleProvider p = new JdbcRuleProvider(ds, DbTestSupport.tables(), new PropertiesRuleProvider(RuleTestSupport.props()), null, 1000,
                new kr.co.hectofinancial.common.detection.ops.DetectionActivation()) {
            @Override
            void afterExistenceCheck() {
                // another server wins the race for R01 with an operator-tuned value
                jdbc.update("INSERT INTO DTC_RULE (RULE_ID, ENABLED, RULE_MODE, THRESHOLD, WINDOW_SECONDS, UPDATED_BY) "
                        + "VALUES ('R01', 1, 'ENFORCE', 50, 1, 'other')");
            }
        };
        p.afterPropertiesSet();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE", Integer.class)).isEqualTo(7);
        assertThat(p.get(RuleId.R01).threshold()).isEqualTo(50);
        assertThat(p.get(RuleId.R01).mode()).isEqualTo(RuleMode.ENFORCE);
    }

    private void assertBadRowKeepsPrevious(String badUpdate) {
        JdbcRuleProvider p = RuleTestSupport.provider(ds, null, 1000);
        p.afterPropertiesSet();
        jdbc.update("UPDATE DTC_RULE SET THRESHOLD=61 WHERE RULE_ID='R02'");
        jdbc.update(badUpdate);
        p.refresh();
        assertThat(p.get(RuleId.R02).threshold()).isEqualTo(61);
        assertThat(p.get(RuleId.R04).threshold()).isEqualTo(2000); // bad row keeps previous (seed) value
        assertThat(p.get(RuleId.R04).params().pathPatterns()).isEmpty();
    }

    @Test
    void invalidParamsJsonRow_keepsPrevious() {
        assertBadRowKeepsPrevious("UPDATE DTC_RULE SET THRESHOLD=1, PARAMS_JSON='{not json' WHERE RULE_ID='R04'");
    }

    @Test
    void unknownPropertyRow_keepsPrevious() {
        assertBadRowKeepsPrevious("UPDATE DTC_RULE SET THRESHOLD=1, PARAMS_JSON='{\"pathPattern\":[\"/a\"]}' "
                + "WHERE RULE_ID='R04'");
    }

    @Test
    void badPathPatternRow_keepsPrevious() {
        assertBadRowKeepsPrevious("UPDATE DTC_RULE SET THRESHOLD=1, PARAMS_JSON='{\"pathPatterns\":[\"/a/{\"]}' "
                + "WHERE RULE_ID='R04'");
    }

    @Test
    void badModeRow_keepsPrevious() {
        assertBadRowKeepsPrevious("UPDATE DTC_RULE SET THRESHOLD=1, RULE_MODE='BOGUS' WHERE RULE_ID='R04'");
    }

    @Test
    void negativeThresholdRow_keepsPrevious() {
        assertBadRowKeepsPrevious("UPDATE DTC_RULE SET THRESHOLD=-5 WHERE RULE_ID='R04'");
    }
}
