package com.example.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.detection.core.Dimension;
import com.example.detection.core.RuleId;
import com.example.detection.core.RuleMode;
import com.example.detection.core.Stage;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.support.DbTestSupport;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class RuleAdminServiceIT {

    private final DataSource ds = DbTestSupport.dataSource();
    private final JdbcTemplate jdbc = new JdbcTemplate(ds);
    private final List<String> alerts = new ArrayList<>();
    private JdbcRuleProvider provider;
    private RuleAdminService svc;

    @BeforeEach
    void setUp() {
        DbTestSupport.truncateAll();
        provider = RuleTestSupport.provider(ds, null, 1000);
        provider.afterPropertiesSet();
        svc = new RuleAdminService(ds, provider, new DetectionAlertNotifier() {
            public void blockStarted(Dimension d, String s, Stage st, RuleId c) { }
            public void redisUnavailable(String d) { }
            public void evidenceFallback(int c, String r) { }
            public void ruleChanged(RuleId id, String op) { alerts.add(id + ":" + op); }
        });
    }

    private int histCount() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE_HIST", Integer.class);
    }

    @Test
    void update_writesHistoryWithBeforeAfter() {
        RuleDefinition r = svc.update(RuleId.R02, new RuleUpdate(null, RuleMode.ENFORCE, null, null, null),
                "op1", "go live");
        assertThat(r.mode()).isEqualTo(RuleMode.ENFORCE);
        assertThat(histCount()).isEqualTo(1);
        Map<String, Object> h = jdbc.queryForMap("SELECT * FROM DTC_RULE_HIST");
        assertThat((String) h.get("BEFORE_JSON")).contains("MONITOR").doesNotContain("ENFORCE");
        assertThat((String) h.get("AFTER_JSON")).contains("ENFORCE");
        assertThat(h.get("CHANGED_BY")).isEqualTo("op1");
        assertThat(h.get("REASON")).isEqualTo("go live");
        assertThat(h.get("RULE_ID")).isEqualTo("R02");
        assertThat(jdbc.queryForObject("SELECT UPDATED_BY FROM DTC_RULE WHERE RULE_ID='R02'", String.class))
                .isEqualTo("op1");
        assertThat(alerts).containsExactly("R02:op1");
    }

    @Test
    void update_requiresReason() {
        assertThatThrownBy(() -> svc.update(RuleId.R02, new RuleUpdate(false, null, null, null, null), "op", "  "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> svc.update(RuleId.R02, new RuleUpdate(false, null, null, null, null), "op", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertNothingWritten();
    }

    @Test
    void update_appliesImmediatelyToProvider() {
        svc.update(RuleId.R01, new RuleUpdate(null, null, 5L, 2L, null), "op", "tune");
        assertThat(provider.get(RuleId.R01).threshold()).isEqualTo(5);
        assertThat(provider.get(RuleId.R01).windowSeconds()).isEqualTo(2);
    }

    @Test
    void update_paramsMergeAndRoundTrip() {
        RuleParams patch = new RuleParams(List.of("/api/items/{id}"), null, 30, null, null, null, null, null);
        svc.update(RuleId.R05, new RuleUpdate(null, null, null, null, patch), "op", "paths");
        RuleParams p = provider.get(RuleId.R05).params();
        assertThat(p.pathPatterns()).containsExactly("/api/items/{id}");
        assertThat(p.seqThreshold()).isEqualTo(30);
        assertThat(p.idVariable()).isEqualTo("id");
    }

    @Test
    void update_validation() {
        RuleUpdate[] bad = {
            new RuleUpdate(null, null, -1L, null, null),
            new RuleUpdate(null, null, null, 0L, null),
        };
        for (RuleUpdate u : bad) {
            assertThatThrownBy(() -> svc.update(RuleId.R01, u, "op", "r")).isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> svc.update(RuleId.R04,
                new RuleUpdate(null, null, null, null, new RuleParams(List.of("/a/{"), null, null, null, null, null,
                        null, null)), "op", "r"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("/a/{");
        assertThatThrownBy(() -> svc.update(RuleId.R07,
                new RuleUpdate(null, null, null, null, new RuleParams(null, null, null, null, null, null, null,
                        List.of("/x/{"))), "op", "r"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> svc.update(RuleId.R05,
                new RuleUpdate(null, null, null, null, new RuleParams(List.of("/a/{id}"), " ", null, null, null, null, null, null)),
                "op", "r")).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("idVariable");
        assertThatThrownBy(() -> svc.update(RuleId.R06,
                new RuleUpdate(null, null, null, null, new RuleParams(null, null, null, 1, null, null, null, null)),
                "op", "r")).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("samples");
        assertThatThrownBy(() -> svc.update(RuleId.R06,
                new RuleUpdate(null, null, null, null, new RuleParams(null, null, null, null, 0.0, null, null, null)),
                "op", "r")).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("cvThreshold");
        assertThatThrownBy(() -> svc.update(RuleId.R06,
                new RuleUpdate(null, null, null, null, new RuleParams(null, null, null, null, null, 0L, null, null)),
                "op", "r")).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("maxMeanMs");
        assertNothingWritten();
    }

    private void assertNothingWritten() {
        assertThat(histCount()).isZero();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE WHERE UPDATED_BY <> 'SYSTEM'", Integer.class))
                .isZero();
        assertThat(alerts).isEmpty();
    }

    @Test
    void reasonAndOperator_validatedByUtf8Bytes() {
        String korean = "\uac00".repeat(200); // 200 chars, 600 bytes
        assertThat(korean.length()).isLessThan(512);
        assertThatThrownBy(() -> svc.update(RuleId.R01, new RuleUpdate(false, null, null, null, null), "op", korean))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("reason");
        assertThatThrownBy(() -> svc.update(RuleId.R01, new RuleUpdate(false, null, null, null, null),
                "\uad00".repeat(30), "ok")).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("operatorId");
        String fits = "\uac00".repeat(170); // 510 bytes
        svc.update(RuleId.R01, new RuleUpdate(false, null, null, null, null), "\uc6b4\uc601\uc790", fits);
        assertThat(jdbc.queryForObject("SELECT REASON FROM DTC_RULE_HIST", String.class)).isEqualTo(fits);
    }

    @Test
    void histFailure_rollsBackRuleUpdateToo() {
        java.util.concurrent.atomic.AtomicBoolean failHist = new java.util.concurrent.atomic.AtomicBoolean(true);
        DataSource failing = new org.springframework.jdbc.datasource.DelegatingDataSource(ds) {
            @Override
            public java.sql.Connection getConnection() throws java.sql.SQLException {
                java.sql.Connection real = super.getConnection();
                return (java.sql.Connection) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(),
                        new Class<?>[] {java.sql.Connection.class}, (p, m, a) -> {
                            if (failHist.get() && m.getName().equals("prepareStatement")
                                    && ((String) a[0]).startsWith("INSERT INTO DTC_RULE_HIST")) {
                                throw new java.sql.SQLException("hist insert failed");
                            }
                            try {
                                return m.invoke(real, a);
                            } catch (java.lang.reflect.InvocationTargetException e) {
                                throw e.getCause();
                            }
                        });
            }
        };
        RuleAdminService failingSvc = new RuleAdminService(failing, provider, new DetectionAlertNotifier() {
            public void blockStarted(Dimension d, String s, Stage st, RuleId c) { }
            public void redisUnavailable(String d) { }
            public void evidenceFallback(int c, String r) { }
            public void ruleChanged(RuleId id, String op) { alerts.add("x"); }
        });
        assertThatThrownBy(() -> failingSvc.update(RuleId.R01, new RuleUpdate(null, null, 999L, null, null), "op", "r"))
                .isInstanceOf(RuntimeException.class);
        assertThat(jdbc.queryForObject("SELECT THRESHOLD FROM DTC_RULE WHERE RULE_ID='R01'", Long.class))
                .isEqualTo(10);
        assertThat(histCount()).isZero();
        assertThat(provider.get(RuleId.R01).threshold()).isEqualTo(10);
        assertThat(alerts).isEmpty();
    }

    @Test
    void clearList_persistsEmptyAndShowsInHistory() {
        svc.update(RuleId.R04, new RuleUpdate(null, null, null, null,
                new RuleParams(List.of("/a/{id}"), null, null, null, null, null, null, null)), "op", "set");
        svc.update(RuleId.R04, new RuleUpdate(null, null, null, null,
                new RuleParams(List.of(), null, null, null, null, null, null, null)), "op", "clear");
        assertThat(provider.get(RuleId.R04).params().pathPatterns()).isEmpty();
        assertThat(jdbc.queryForObject("SELECT PARAMS_JSON FROM DTC_RULE WHERE RULE_ID='R04'", String.class))
                .contains("\"pathPatterns\":[]");
        List<String> after = jdbc.queryForList("SELECT AFTER_JSON FROM DTC_RULE_HIST ORDER BY HIST_ID", String.class);
        assertThat(after.get(1)).contains("\"pathPatterns\":[]");
        assertThat(after.get(0)).contains("/a/{id}");
    }
}
