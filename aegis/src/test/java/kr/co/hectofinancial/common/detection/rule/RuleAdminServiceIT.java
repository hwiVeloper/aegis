package kr.co.hectofinancial.common.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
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
        svc = new RuleAdminService(ds, DbTestSupport.tables(), provider, new DetectionAlertNotifier() {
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
        assertThat((String) h.get("HIST_ID")).matches("\\d{10}");
        assertThat(jdbc.queryForObject("SELECT UPDATED_BY FROM DTC_RULE WHERE RULE_ID='R02'", String.class))
                .isEqualTo("op1");
        assertThat(alerts).containsExactly("R02:op1");
    }

    @Test
    void update_alertCarriesBeforeAfterOperatorAndReason() {
        List<Object> seen = new ArrayList<>();
        RuleAdminService detailed = new RuleAdminService(ds, DbTestSupport.tables(), provider,
                new DetectionAlertNotifier() {
                    @Override
                    public void ruleChanged(RuleDefinition before, RuleDefinition after, String op, String reason) {
                        seen.addAll(List.of(before, after, op, reason));
                    }
                });
        RuleDefinition before = provider.get(RuleId.R02);
        RuleDefinition after = detailed.update(RuleId.R02, new RuleUpdate(null, RuleMode.ENFORCE, 77L, null, null),
                "op1", "go live");
        assertThat(after).isNotEqualTo(before);
        assertThat(seen).containsExactly(before, after, "op1", "go live");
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
        RuleAdminService failingSvc = new RuleAdminService(failing, DbTestSupport.tables(), provider, new DetectionAlertNotifier() {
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

    /** M9: PARAMS_JSON and the DTC_RULE_HIST snapshots are VARCHAR2(4000) bytes; oversized input is a 400, not a 500. */
    @Test
    void oversizedParams_rejectedBeforeWriting() {
        List<String> many = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            many.add("/api/very/long/path/segment/number/" + i + "/**");
        }
        RuleParams huge = new RuleParams(many, null, null, null, null, null, null, null);
        assertThatThrownBy(() -> svc.update(RuleId.R04, new RuleUpdate(null, null, null, null, huge), "op", "x"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("4000 bytes");
        assertNothingWritten();
    }

    /** Korean text counts 3 bytes per character in UTF-8: a params JSON under 4000 chars can exceed 4000 bytes. */
    @Test
    void params_measuredInUtf8Bytes() {
        List<String> ua = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            ua.add("한글에이전트" + i); // 6 Korean chars = 18 bytes each
        }
        RuleParams p = new RuleParams(null, null, null, null, null, null, ua, null);
        assertThatThrownBy(() -> svc.update(RuleId.R07, new RuleUpdate(null, null, null, null, p), "op", "x"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("bytes");
        assertNothingWritten();
    }

    /** Just under the limit for PARAMS_JSON but over it once wrapped in the history snapshot. */
    @Test
    void snapshotOverflow_rejectedEvenWhenParamsFit() {
        List<String> ua = new ArrayList<>();
        // each entry "aaaa...": 3950-byte params JSON in total, below 4000; the snapshot adds ~80 bytes
        String entry = "x".repeat(95);
        for (int i = 0; i < 40; i++) {
            ua.add(entry);
        }
        RuleParams p = new RuleParams(null, null, null, null, null, null, ua, null);
        int paramsBytes = new RuleJson().params(p).getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        assertThat(paramsBytes).isBetween(3900, 4000);
        assertThatThrownBy(() -> svc.update(RuleId.R07, new RuleUpdate(null, null, null, null, p), "op", "x"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("history");
        assertNothingWritten();
    }
}
